//! Portable open-source `.vmod.json` mod package format and safe atomic installer/uninstaller.
//!
//! `.vmod.json` files can be shared publicly on GitHub/Thunderstore/Nexus without distributing
//! any copyrighted game assets. They can contain any combination of:
//! - A declarative AngelScript `recipe` (compiled fresh against the player's `PrecompiledScript.Cache`),
//! - Pre-compiled `ModSpec` bytecode sites (for Rust SDK closure mods), and/or
//! - Declarative `pak_patches` that extract assets from the player's own `VHOLUME-Windows.pak`,
//!   apply verified byte/string patches (or package small custom config/assets), and emit a
//!   `VHOLUME_<pak_name>_P.pak` override archive into `VHOLUME/Content/Paks/`.
//!
//! v0.3.0 additions inspired by SMAPI and TerrariaModder:
//! - Manifest dependencies (`dependencies` with SemVer `min_version`), `incompatibilities`,
//!   `load_order`, and `update_keys`.
//! - Persistent declarative user `config` options & rebindable `keybinds` with `{{config.<key>}}`,
//!   `{{keybind.<id>}}`, and `bind_const_site` hot-recompilation.
//! - Multi-mod `_P.pak` asset layering (`VHOLUME_zzz_Merged_P.pak`) when multiple mods patch the
//!   same asset path in `VHOLUME-Windows.pak`.
//! - Game-update detection and automatic `reapply_all` with graceful quarantine of incompatible mods.
//! - Named mod profiles (`vanilla`, custom profiles), rotating save backups, and redacted `doctor`
//!   diagnostics.
//!
//! By default (`uploads_off = true`), every bytecode mod automatically disables official
//! leaderboard and speedrun uploads using ref-counted shared sites so modded runs never pollute
//! official rankings.

use crate::edits::{atomic_write, FileEdits};
use crate::builder::{
    apply_sites_in_memory, check_mod_overlaps_against_map, revert_sites_in_memory, BuiltMod,
    ConstPatchRecipe, ModBuilder, ModRecipe, ModSpec,
};
use crate::cache::{decode_hex, encode_hex, find_all, verify_bytes, Cache, VerifyReport};
use crate::pak::{decode_base64, normalize_pak_path, sha1, PakArchive, PakBuilder, DEFAULT_MOUNT_POINT};
use crate::steam::redact_path_for_diagnostics;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const VMOD_SCHEMA_VERSION: u32 = 3;
pub const MERGED_PAK_FILENAME: &str = "VHOLUME_zzz_Merged_P.pak";

fn default_schema_version() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_one() -> usize {
    1
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn default_mount_point() -> String {
    DEFAULT_MOUNT_POINT.into()
}

/// Compare two SemVer-like strings (`"1.2.3"`, `"v1.10.0-beta.1"`).
/// Numeric major/minor/patch components are compared first; release builds sort after pre-releases.
pub fn compare_semver(a: &str, b: &str) -> Ordering {
    fn parse_parts(s: &str) -> ([u64; 3], bool, &str) {
        let trimmed = s.trim().trim_start_matches(['v', 'V']);
        let (core, pre) = match trimmed.split_once('-') {
            Some((c, p)) => (c, p),
            None => (trimmed, ""),
        };
        let mut nums = [0u64; 3];
        for (idx, part) in core.split('.').take(3).enumerate() {
            nums[idx] = part.parse::<u64>().unwrap_or(0);
        }
        (nums, pre.is_empty(), pre)
    }

    let (an, a_rel, a_pre) = parse_parts(a);
    let (bn, b_rel, b_pre) = parse_parts(b);
    an.cmp(&bn)
        .then_with(|| a_rel.cmp(&b_rel))
        .then_with(|| a_pre.cmp(b_pre))
}

/// Dependency entry declared in `.vmod.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModDependency {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default)]
    pub optional: bool,
}

/// Supported typed config values for declarative `.vmod.json` options.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConfigValueKind {
    F64,
    I32,
    Bool,
    String,
}

/// User-configurable option declared by a `.vmod.json` mod.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigOption {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    pub kind: ConfigValueKind,
    pub default: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    /// Optional `recipe.const_patches[].site_name` whose `new_value` is dynamically bound to this option.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_const_site: Option<String>,
}

/// Rebindable keybind declared by a `.vmod.json` mod.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeybindDef {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    pub default: String,
}

/// Persisted user overrides stored in `<state_dir>/configs/<mod-id>.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModUserConfig {
    #[serde(default)]
    pub values: BTreeMap<String, Value>,
    #[serde(default)]
    pub keybinds: BTreeMap<String, String>,
}

/// Declarative byte or UTF-8 replacement applied to an extracted asset inside a `.pak`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PakBytePatch {
    Hex {
        original_hex: String,
        patched_hex: String,
        #[serde(default = "default_one")]
        expected_count: usize,
    },
    Utf8 {
        find_utf8: String,
        replace_utf8: String,
        #[serde(default = "default_one")]
        expected_count: usize,
    },
}

/// One asset entry to build into a `_P.pak` override archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PakAssetPatch {
    /// Source asset path inside `VHOLUME-Windows.pak` (omit if providing `text_data` or `base64_data`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    /// Target path inside the generated `_P.pak` (defaults to `source_path`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    /// Verified byte/string replacements applied to the extracted asset bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replacements: Vec<PakBytePatch>,
    /// Optional brand-new UTF-8 file contents (e.g. a custom `.ini` or `.json` file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_data: Option<String>,
    /// Optional brand-new raw bytes encoded as Base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64_data: Option<String>,
}

impl PakAssetPatch {
    /// Normalized target path inside the generated `_P.pak`.
    pub fn resolved_target_path(&self, pak_name: &str) -> Result<String, String> {
        let raw = self
            .target_path
            .as_deref()
            .or(self.source_path.as_deref())
            .ok_or_else(|| {
                format!(
                    "pak asset in '{pak_name}' must specify target_path when source_path is omitted"
                )
            })?;
        Ok(normalize_pak_path(raw))
    }

    fn resolve_base_bytes(
        &self,
        pak_name: &str,
        base_pak: Option<&PakArchive>,
    ) -> Result<Vec<u8>, String> {
        if let Some(ref src) = self.source_path {
            let pak = base_pak.ok_or_else(|| {
                format!(
                    "pak_patch '{pak_name}' references '{src}' from VHOLUME-Windows.pak, but base pak was not found"
                )
            })?;
            pak.read_entry(src)
        } else if let Some(ref b64) = self.base64_data {
            decode_base64(b64)
        } else if let Some(ref txt) = self.text_data {
            Ok(txt.as_bytes().to_vec())
        } else {
            Err(format!(
                "pak asset in '{pak_name}' must specify source_path, text_data, or base64_data"
            ))
        }
    }
}

/// Declarative `_P.pak` override recipe (builds `VHOLUME_<pak_name>_P.pak` locally).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PakPatchRecipe {
    /// Short alphanumeric name (e.g. `"CustomUI"` -> installs `VHOLUME_CustomUI_P.pak`).
    pub pak_name: String,
    #[serde(default = "default_mount_point")]
    pub mount_point: String,
    pub assets: Vec<PakAssetPatch>,
}

impl PakPatchRecipe {
    pub fn output_filename(&self) -> Result<String, String> {
        let clean = self.pak_name.trim();
        if clean.is_empty()
            || !clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!(
                "invalid pak_name '{}' (use only ASCII letters, digits, '_' or '-')",
                self.pak_name
            ));
        }
        if clean.ends_with("_P.pak") {
            Ok(clean.to_string())
        } else if clean.starts_with("VHOLUME_") {
            Ok(format!("{clean}_P.pak"))
        } else {
            Ok(format!("VHOLUME_{clean}_P.pak"))
        }
    }

    /// Build the `_P.pak` bytes in memory, extracting source assets from `base_pak` when referenced.
    pub fn build_pak_bytes(&self, base_pak: Option<&PakArchive>) -> Result<(String, Vec<u8>, usize), String> {
        self.build_pak_bytes_excluding(base_pak, &HashSet::new())
            .and_then(|opt| {
                opt.ok_or_else(|| format!("pak_patch '{}' produced zero assets", self.pak_name))
            })
    }

    /// Build `_P.pak` bytes omitting any normalized lowercase target paths in `excluded_targets`.
    /// Returns `Ok(None)` if all assets in this recipe were promoted to the merged pak.
    pub fn build_pak_bytes_excluding(
        &self,
        base_pak: Option<&PakArchive>,
        excluded_targets: &HashSet<String>,
    ) -> Result<Option<(String, Vec<u8>, usize)>, String> {
        let filename = self.output_filename()?;
        let mut builder = PakBuilder::new().mount_point(self.mount_point.clone());
        let mut count = 0usize;

        for asset in &self.assets {
            let target = asset.resolved_target_path(&self.pak_name)?;
            if excluded_targets.contains(&target.to_ascii_lowercase()) {
                continue;
            }
            let mut data = asset.resolve_base_bytes(&self.pak_name, base_pak)?;
            for rep in &asset.replacements {
                data = apply_pak_byte_patch(&data, rep)?;
            }
            builder.add_file(target, data);
            count += 1;
        }

        if count == 0 {
            return Ok(None);
        }

        let bytes = builder.build_bytes()?;
        Ok(Some((filename, bytes, count)))
    }
}

fn apply_pak_byte_patch(buf: &[u8], patch: &PakBytePatch) -> Result<Vec<u8>, String> {
    let (orig, repl, expected) = match patch {
        PakBytePatch::Hex {
            original_hex,
            patched_hex,
            expected_count,
        } => (decode_hex(original_hex)?, decode_hex(patched_hex)?, *expected_count),
        PakBytePatch::Utf8 {
            find_utf8,
            replace_utf8,
            expected_count,
        } => (
            find_utf8.as_bytes().to_vec(),
            replace_utf8.as_bytes().to_vec(),
            *expected_count,
        ),
    };

    let hits = find_all(buf, &orig);
    if hits.len() != expected {
        return Err(format!(
            "pak asset replacement expected {expected} match(es), found {}",
            hits.len()
        ));
    }

    let mut out = buf.to_vec();
    for &off in hits.iter().rev() {
        if repl.len() == orig.len() {
            out[off..off + orig.len()].copy_from_slice(&repl);
        } else {
            let mut next = Vec::with_capacity(out.len() - orig.len() + repl.len());
            next.extend_from_slice(&out[..off]);
            next.extend_from_slice(&repl);
            next.extend_from_slice(&out[off + orig.len()..]);
            out = next;
        }
    }
    Ok(out)
}

/// Portable single-file `.vmod.json` package format for public sharing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmodPackage {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Stable lowercase identifier (e.g. `"my-custom-mod"`).
    pub id: String,
    /// Display name (e.g. `"MyCustomMod"`).
    pub name: String,
    /// SemVer string (e.g. `"1.0.0"`).
    pub version: String,
    /// Author name or GitHub handle.
    pub author: String,
    /// Short human-readable description.
    #[serde(default)]
    pub description: String,
    /// Optional game build compatibility hint (informational only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_version_hint: Option<String>,
    /// Fair-play guardrail: disables official leaderboard & speedrun submissions (default: `true`).
    #[serde(default = "default_true")]
    pub uploads_off: bool,
    /// Deterministic ordering for multi-mod `_P.pak` layering and reapply (lower loads first).
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub load_order: i32,
    /// Required or optional mod dependencies (SMAPI-inspired manifest graph).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<ModDependency>,
    /// Mod IDs that cannot be installed alongside this mod.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incompatibilities: Vec<String>,
    /// Upstream update keys (`GitHub:owner/repo`, `Nexus:123`, `Thunderstore:ns/pkg`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub update_keys: Vec<String>,
    /// Declarative user-configurable options persisted across mod updates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<ConfigOption>,
    /// Rebindable keybinds interpolated into scripts via `{{keybind.<id>}}`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keybinds: Vec<KeybindDef>,
    /// Multi-locale translation maps (`locale -> { key -> text }`) interpolated via `{{i18n.<key>}}`.
    /// Falls back from requested locale (e.g. `"es-ES"` -> `"es"`) to `"en"` / `"default"`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub i18n: BTreeMap<String, BTreeMap<String, String>>,
    /// Declarative AngelScript recipe compiled dynamically against the user's local cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<ModRecipe>,
    /// Pre-compiled `ModSpec` sites (for Rust SDK closure mods).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled: Option<ModSpec>,
    /// Optional declarative `_P.pak` override archives built locally from `VHOLUME-Windows.pak` or custom assets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pak_patches: Vec<PakPatchRecipe>,
}

impl Default for VmodPackage {
    fn default() -> Self {
        Self {
            schema: None,
            schema_version: 1,
            id: String::new(),
            name: String::new(),
            version: "1.0.0".into(),
            author: String::new(),
            description: String::new(),
            game_version_hint: None,
            uploads_off: true,
            load_order: 0,
            dependencies: Vec::new(),
            incompatibilities: Vec::new(),
            update_keys: Vec::new(),
            config: Vec::new(),
            keybinds: Vec::new(),
            i18n: BTreeMap::new(),
            recipe: None,
            compiled: None,
            pak_patches: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltPakSummary {
    pub filename: String,
    pub size_bytes: usize,
    pub asset_count: usize,
}

#[derive(Debug, Clone)]
pub struct ResolvedVmod {
    pub built_cache_mod: Option<BuiltMod>,
    pub built_paks: Vec<(String, Vec<u8>, usize)>,
}

fn validate_config_value(opt: &ConfigOption, val: &Value) -> Result<(), String> {
    match opt.kind {
        ConfigValueKind::F64 => {
            let n = val.as_f64().ok_or_else(|| {
                format!("config '{}' expects an f64 number, got {val}", opt.key)
            })?;
            if !n.is_finite() {
                return Err(format!("config '{}' must be a finite number", opt.key));
            }
            if let Some(min) = opt.min {
                if n < min {
                    return Err(format!("config '{}' value {n} is below min {min}", opt.key));
                }
            }
            if let Some(max) = opt.max {
                if n > max {
                    return Err(format!("config '{}' value {n} exceeds max {max}", opt.key));
                }
            }
        }
        ConfigValueKind::I32 => {
            let n = val.as_i64().ok_or_else(|| {
                format!("config '{}' expects an i32 integer, got {val}", opt.key)
            })?;
            if n < i32::MIN as i64 || n > i32::MAX as i64 {
                return Err(format!("config '{}' value {n} is out of i32 range", opt.key));
            }
            if let Some(min) = opt.min {
                if (n as f64) < min {
                    return Err(format!("config '{}' value {n} is below min {min}", opt.key));
                }
            }
            if let Some(max) = opt.max {
                if (n as f64) > max {
                    return Err(format!("config '{}' value {n} exceeds max {max}", opt.key));
                }
            }
        }
        ConfigValueKind::Bool => {
            if !val.is_boolean() {
                return Err(format!("config '{}' expects a boolean, got {val}", opt.key));
            }
        }
        ConfigValueKind::String => {
            if !val.is_string() {
                return Err(format!("config '{}' expects a string, got {val}", opt.key));
            }
        }
    }
    Ok(())
}

fn config_value_to_template_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn apply_template_vars(input: &str, vars: &BTreeMap<String, String>) -> String {
    if vars.is_empty() || !input.contains("{{") {
        return input.to_string();
    }
    let mut out = input.to_string();
    for (token, replacement) in vars {
        if out.contains(token.as_str()) {
            out = out.replace(token.as_str(), replacement);
        }
    }
    out
}

impl VmodPackage {
    /// Load a `.vmod.json` file (tolerating UTF-8 BOM from Windows editors).
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("read {}: {e}", path.as_ref().display()))?;
        let trimmed = raw.trim_start_matches('\u{feff}');
        serde_json::from_str(trimmed).map_err(|e| format!("parse .vmod.json: {e}"))
    }

    /// Save this package as pretty-printed JSON.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())? + "\n";
        fs::write(path.as_ref(), json).map_err(|e| format!("write {}: {e}", path.as_ref().display()))
    }

    /// Validate package identity, schema version, config schema defaults, and keybind defaults.
    pub fn validate_metadata(&self) -> Result<(), String> {
        if !(1..=3).contains(&self.schema_version) {
            return Err(format!(
                "unsupported schema_version {} (supported: 1, 2, 3)",
                self.schema_version
            ));
        }
        if self.id.trim().is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return Err(format!(
                "invalid mod id '{}' (use lowercase ASCII letters, digits, '-' or '_')",
                self.id
            ));
        }
        if self.name.trim().is_empty() {
            return Err(format!("mod '{}' must have a non-empty name", self.id));
        }
        if self.version.trim().is_empty() {
            return Err(format!("mod '{}' must have a non-empty version", self.id));
        }
        let mut seen_cfg = HashSet::new();
        for opt in &self.config {
            if opt.key.trim().is_empty() {
                return Err(format!("mod '{}' has a config option with an empty key", self.id));
            }
            if !seen_cfg.insert(opt.key.clone()) {
                return Err(format!(
                    "mod '{}' declares duplicate config key '{}'",
                    self.id, opt.key
                ));
            }
            validate_config_value(opt, &opt.default)?;
        }
        let mut seen_kb = HashSet::new();
        for kb in &self.keybinds {
            if kb.id.trim().is_empty() || kb.default.trim().is_empty() {
                return Err(format!(
                    "mod '{}' has a keybind with empty id or default key",
                    self.id
                ));
            }
            if !seen_kb.insert(kb.id.clone()) {
                return Err(format!(
                    "mod '{}' declares duplicate keybind id '{}'",
                    self.id, kb.id
                ));
            }
        }
        Ok(())
    }

    /// Compute the effective config + keybind map by merging validated `user_cfg` over defaults.
    pub fn effective_config(&self, user_cfg: Option<&ModUserConfig>) -> Result<ModUserConfig, String> {
        let mut out = ModUserConfig::default();
        for opt in &self.config {
            let chosen = user_cfg
                .and_then(|u| u.values.get(&opt.key))
                .unwrap_or(&opt.default);
            validate_config_value(opt, chosen)?;
            out.values.insert(opt.key.clone(), chosen.clone());
        }
        for kb in &self.keybinds {
            let chosen = user_cfg
                .and_then(|u| u.keybinds.get(&kb.id))
                .map(String::as_str)
                .unwrap_or(&kb.default)
                .trim();
            if chosen.is_empty() {
                return Err(format!("keybind '{}' cannot be empty", kb.id));
            }
            out.keybinds.insert(kb.id.clone(), chosen.to_string());
        }
        Ok(out)
    }

    /// Resolve merged `i18n` translations for `locale` with fallback chain:
    /// `"default"` -> `"en"` -> base language prefix (e.g. `"es"` from `"es-ES"`) -> exact `locale`.
    pub fn resolve_i18n(&self, locale: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if self.i18n.is_empty() {
            return out;
        }
        let loc_norm = locale.trim().to_ascii_lowercase();
        let base_lang = loc_norm
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_string();

        let mut layers: Vec<&str> = vec!["default", "en"];
        if !base_lang.is_empty() && base_lang != "en" && base_lang != "default" {
            layers.push(&base_lang);
        }
        if !loc_norm.is_empty() && loc_norm != base_lang && loc_norm != "en" && loc_norm != "default" {
            layers.push(&loc_norm);
        }

        for want in layers {
            for (k, tbl) in &self.i18n {
                if k.eq_ignore_ascii_case(want) {
                    for (tk, tv) in tbl {
                        out.insert(tk.clone(), tv.clone());
                    }
                }
            }
        }
        out
    }

    /// Return a cloned `VmodPackage` with all `config`, `keybind`, and default `"en"` `i18n`
    /// values materialized into `recipe.const_patches`, `recipe.hooks[].script`, and `pak_patches`.
    pub fn materialize_with_config(
        &self,
        user_cfg: Option<&ModUserConfig>,
    ) -> Result<VmodPackage, String> {
        self.materialize_with_config_and_locale(user_cfg, "en")
    }

    /// Return a cloned `VmodPackage` with `config`, `keybind`, and locale-resolved `i18n` values
    /// materialized into `recipe` and `pak_patches`.
    pub fn materialize_with_config_and_locale(
        &self,
        user_cfg: Option<&ModUserConfig>,
        locale: &str,
    ) -> Result<VmodPackage, String> {
        self.validate_metadata()?;
        if self.config.is_empty() && self.keybinds.is_empty() && self.i18n.is_empty() {
            return Ok(self.clone());
        }

        let eff = self.effective_config(user_cfg)?;
        let mut vars = BTreeMap::new();
        for (k, v) in &eff.values {
            vars.insert(format!("{{{{config.{k}}}}}"), config_value_to_template_string(v));
        }
        for (k, v) in &eff.keybinds {
            vars.insert(format!("{{{{keybind.{k}}}}}"), v.clone());
        }
        for (k, v) in self.resolve_i18n(locale) {
            vars.insert(format!("{{{{i18n.{k}}}}}"), v);
        }

        let mut bound_sites: BTreeMap<String, (&ConfigOption, &Value)> = BTreeMap::new();
        for opt in &self.config {
            if let Some(ref site_name) = opt.bind_const_site {
                if let Some(val) = eff.values.get(&opt.key) {
                    bound_sites.insert(site_name.clone(), (opt, val));
                }
            }
        }

        let mut out = self.clone();
        if let Some(ref mut rec) = out.recipe {
            for cp in &mut rec.const_patches {
                match cp {
                    ConstPatchRecipe::F64 {
                        site_name,
                        new_value,
                        ..
                    } => {
                        if let Some((opt, val)) = bound_sites.get(site_name) {
                            *new_value = val.as_f64().ok_or_else(|| {
                                format!(
                                    "config '{}' bound to f64 site '{}' must be f64",
                                    opt.key, site_name
                                )
                            })?;
                        }
                    }
                    ConstPatchRecipe::I32 {
                        site_name,
                        new_value,
                        ..
                    } => {
                        if let Some((opt, val)) = bound_sites.get(site_name) {
                            let n = val.as_i64().ok_or_else(|| {
                                format!(
                                    "config '{}' bound to i32 site '{}' must be i32",
                                    opt.key, site_name
                                )
                            })?;
                            *new_value = n as i32;
                        }
                    }
                    ConstPatchRecipe::Bool {
                        site_name,
                        new_value,
                        ..
                    } => {
                        if let Some((opt, val)) = bound_sites.get(site_name) {
                            *new_value = val.as_bool().ok_or_else(|| {
                                format!(
                                    "config '{}' bound to bool site '{}' must be bool",
                                    opt.key, site_name
                                )
                            })?;
                        }
                    }
                }
            }
            for hook in &mut rec.hooks {
                hook.script = apply_template_vars(&hook.script, &vars);
            }
            for line in &mut rec.after_install {
                *line = apply_template_vars(line, &vars);
            }
            for line in &mut rec.after_uninstall {
                *line = apply_template_vars(line, &vars);
            }
        }

        for pp in &mut out.pak_patches {
            for asset in &mut pp.assets {
                if let Some(ref txt) = asset.text_data {
                    asset.text_data = Some(apply_template_vars(txt, &vars));
                }
                for rep in &mut asset.replacements {
                    if let PakBytePatch::Utf8 { replace_utf8, .. } = rep {
                        *replace_utf8 = apply_template_vars(replace_utf8, &vars);
                    }
                }
            }
        }

        Ok(out)
    }

    /// Create a `.vmod.json` package from an already-built `BuiltMod`.
    pub fn from_built(
        id: impl Into<String>,
        version: impl Into<String>,
        author: impl Into<String>,
        description: impl Into<String>,
        built: &BuiltMod,
    ) -> Self {
        let uploads_off = built.spec.sites.iter().any(|s| s.shared);
        Self {
            schema: Some("./schema/vmod.schema.json".into()),
            schema_version: 1,
            id: id.into(),
            name: built.spec.name.clone(),
            version: version.into(),
            author: author.into(),
            description: description.into(),
            uploads_off,
            compiled: Some(built.spec.clone()),
            ..Self::default()
        }
    }

    /// Compile and verify the bytecode portion of this `.vmod.json` against a clean vanilla cache.
    pub fn resolve_and_verify(&self, clean_cache: &Cache) -> Result<BuiltMod, String> {
        self.resolve_and_verify_with_config(None, clean_cache)
    }

    fn resolve_bytecode_already_materialized(&self, clean_cache: &Cache) -> Result<BuiltMod, String> {
        if let Some(mut rec) = self.recipe.clone() {
            if rec.name.is_empty() {
                rec.name = self.name.clone();
            }
            if self.uploads_off {
                rec.uploads_off = true;
            }
            return ModBuilder::from_recipe(rec).build(clean_cache);
        }
        if let Some(spec) = &self.compiled {
            let patched = apply_sites_in_memory(&clean_cache.bytes, &spec.sites)?;
            let vr = verify_bytes(&patched)?;
            if !vr.verified {
                return Err(format!(
                    "VM verification failed for '{}': {} issue(s): {:?}",
                    self.name,
                    vr.issues.len(),
                    &vr.issues[..vr.issues.len().min(5)]
                ));
            }
            return Ok(BuiltMod {
                spec: spec.clone(),
                verification: vr,
            });
        }
        Err(format!(
            "vmod '{}' has no bytecode 'recipe' or 'compiled' section",
            self.id
        ))
    }

    /// Compile and verify the bytecode portion with optional user config/keybind overrides.
    pub fn resolve_and_verify_with_config(
        &self,
        user_cfg: Option<&ModUserConfig>,
        clean_cache: &Cache,
    ) -> Result<BuiltMod, String> {
        let mat = self.materialize_with_config(user_cfg)?;
        mat.resolve_bytecode_already_materialized(clean_cache)
    }

    /// Resolve and verify BOTH bytecode (`recipe`/`compiled`) AND `pak_patches`.
    pub fn resolve_full(
        &self,
        clean_cache: Option<&Cache>,
        base_pak: Option<&PakArchive>,
    ) -> Result<ResolvedVmod, String> {
        self.resolve_full_with_config(None, clean_cache, base_pak)
    }

    /// Resolve and verify BOTH bytecode AND `pak_patches` with optional user config/keybinds.
    pub fn resolve_full_with_config(
        &self,
        user_cfg: Option<&ModUserConfig>,
        clean_cache: Option<&Cache>,
        base_pak: Option<&PakArchive>,
    ) -> Result<ResolvedVmod, String> {
        let mat = self.materialize_with_config(user_cfg)?;
        if mat.recipe.is_none() && mat.compiled.is_none() && mat.pak_patches.is_empty() {
            return Err(format!(
                "vmod '{}' must contain at least one of 'recipe', 'compiled', or 'pak_patches'",
                mat.id
            ));
        }

        let built_cache_mod = if mat.recipe.is_some() || mat.compiled.is_some() {
            let cache = clean_cache
                .ok_or_else(|| format!("vmod '{}' requires PrecompiledScript.Cache", mat.id))?;
            Some(mat.resolve_bytecode_already_materialized(cache)?)
        } else {
            None
        };

        let mut built_paks = Vec::new();
        for pp in &mat.pak_patches {
            built_paks.push(pp.build_pak_bytes(base_pak)?);
        }

        Ok(ResolvedVmod {
            built_cache_mod,
            built_paks,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledRecord {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub uploads_off: bool,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub load_order: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<ModDependency>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incompatibilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub update_keys: Vec<String>,
    /// Whether this mod is currently active (`true`) or temporarily disabled (`false`) while keeping its config.
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub spec: ModSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_paks: Vec<String>,
    /// Original `.vmod.json` package stored for hot config updates, `_P.pak` merging, profiles & auto-porting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<VmodPackage>,
}

/// Low-level patching is idempotent. A manager must also prove that uninstalling
/// the new record will restore the exact input, including edits made elsewhere.
fn apply_reversible(
    live: &[u8],
    spec: &ModSpec,
    active: &BTreeMap<String, ModSpec>,
) -> Result<Vec<u8>, String> {
    let patched = apply_sites_in_memory(live, &spec.sites)?;
    let owned: Vec<_> = spec.sites.iter().filter(|site| {
        !site.shared || !active.values().flat_map(|m| &m.sites).any(|existing| {
            existing.shared && existing.name == site.name
        })
    }).cloned().collect();
    if revert_sites_in_memory(&patched, &owned)? != live {
        return Err("The live cache already contains edits outside this manager. Uninstall would undo those edits. Check the other mod manager or use a clean game copy.".into());
    }
    Ok(patched)
}

impl InstalledRecord {
    fn new(pkg: &VmodPackage, spec: ModSpec, enabled: bool) -> Self {
        Self {
            id: pkg.id.clone(),
            name: spec.name.clone(),
            version: pkg.version.clone(),
            author: pkg.author.clone(),
            description: pkg.description.clone(),
            uploads_off: pkg.uploads_off && !spec.sites.is_empty(),
            load_order: pkg.load_order,
            dependencies: pkg.dependencies.clone(),
            incompatibilities: pkg.incompatibilities.clone(),
            update_keys: pkg.update_keys.clone(),
            enabled,
            spec,
            installed_paks: Vec::new(),
            package: Some(pkg.clone()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManagerState {
    pub schema_version: u32,
    pub installed: BTreeMap<String, InstalledRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vanilla_cache_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_pak: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_assets: Vec<String>,
    /// Active localization tag for `{{i18n.<key>}}` substitution (defaults to `"en"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
}

/// Report returned by `ModManager::set_mod_enabled` (`enable` / `disable`).
#[derive(Debug, Clone, Serialize)]
pub struct ToggleReport {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub reapplied: Vec<String>,
    pub merged_pak: Option<String>,
    pub merged_assets: Vec<String>,
    pub verification: VerifyReport,
}

/// Read-only dry-run pre-install simulation returned by `ModManager::plan_install`.
#[derive(Debug, Clone, Serialize)]
pub struct InstallPlan {
    pub id: String,
    pub name: String,
    pub version: String,
    pub can_install: bool,
    pub already_installed: bool,
    pub existing_version: Option<String>,
    pub effective_locale: String,
    pub dependency_errors: Vec<String>,
    pub incompatibility_errors: Vec<String>,
    pub bytecode_conflicts: Vec<String>,
    pub pak_conflicts: Vec<String>,
    pub sites_planned: usize,
    pub paks_planned: Vec<BuiltPakSummary>,
    pub shared_pak_assets: Vec<String>,
    pub verification: Option<VerifyReport>,
}

/// Stored named mod profile (`<state_dir>/profiles/<name>.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModProfile {
    pub name: String,
    pub saved_at_unix: u64,
    pub packages: Vec<VmodPackage>,
    #[serde(default)]
    pub configs: BTreeMap<String, ModUserConfig>,
}

// Retain source compatibility with callers constructing ModProfile directly.
#[derive(Serialize, Deserialize)]
struct StoredProfile {
    #[serde(flatten)]
    profile: ModProfile,
    #[serde(default)]
    disabled_ids: BTreeSet<String>,
    #[serde(default)]
    locale: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub name: String,
    pub mod_count: usize,
    pub mod_ids: Vec<String>,
    pub saved_at_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSwitchReport {
    pub profile: String,
    pub installed: Vec<String>,
    pub quarantined: Vec<QuarantinedMod>,
    pub merged_assets: Vec<String>,
    pub verification: VerifyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuarantinedMod {
    pub id: String,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GameUpdateStatus {
    pub vanilla_backup_exists: bool,
    pub live_cache_exists: bool,
    pub recorded_vanilla_sha1: Option<String>,
    pub current_vanilla_backup_sha1: Option<String>,
    pub live_cache_sha1: Option<String>,
    pub update_detected: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReapplyReport {
    pub game_update_detected: bool,
    pub reapplied: Vec<String>,
    pub quarantined: Vec<QuarantinedMod>,
    pub merged_pak: Option<String>,
    pub merged_assets: Vec<String>,
    pub verification: VerifyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveBackupReport {
    pub backup_path: String,
    pub files_copied: usize,
    pub total_bytes: u64,
    pub pruned_old_backups: usize,
    pub total_backups_kept: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub sdk_version: String,
    pub live_cache: String,
    pub live_cache_exists: bool,
    pub live_cache_sha1: Option<String>,
    pub vanilla_backup: String,
    pub vanilla_backup_exists: bool,
    pub vanilla_backup_sha1: Option<String>,
    pub paks_dir: Option<String>,
    pub base_pak_exists: bool,
    pub active_profile: Option<String>,
    pub locale: String,
    pub installed_count: usize,
    pub enabled_count: usize,
    pub uploads_disabled_by_mods: bool,
    pub installed_mods: Vec<DoctorModEntry>,
    pub merged_pak: Option<String>,
    pub merged_assets: Vec<String>,
    pub game_update: GameUpdateStatus,
    pub live_verification: Option<VerifyReport>,
    pub save_dir_detected: bool,
    pub save_backups_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorModEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub uploads_off: bool,
    pub enabled: bool,
    pub load_order: i32,
    pub sites: usize,
    pub installed_paks: Vec<String>,
    pub has_config: bool,
    pub update_keys: Vec<String>,
}

/// Safe atomic mod manager for installing/uninstalling `.vmod.json` packages (both AngelScript
/// bytecode mods and `_P.pak` override archives) with running-game check, exclusive write lock,
/// clean vanilla backup, pre-write snapshot, multi-file rollback, multi-mod `_P.pak` asset
/// merging, dependency/conflict checks, persistent user configs, profiles & full VM verification.
pub struct ModManager {
    pub live_cache: PathBuf,
    pub vanilla_backup: PathBuf,
    pub state_file: PathBuf,
    pub paks_dir: Option<PathBuf>,
    pub base_pak: Option<PathBuf>,
    pub check_game_running: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub id: String,
    pub name: String,
    pub version: String,
    pub sites_applied: usize,
    pub paks_installed: Vec<BuiltPakSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merged_assets: Vec<String>,
    pub uploads_off: bool,
    pub backup_created: bool,
    pub verification: VerifyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub id: String,
    pub name: String,
    pub paks_removed: Vec<String>,
    pub remaining_mods: usize,
    pub uploads_still_disabled: bool,
    pub verification: VerifyReport,
}

fn empty_verify_report() -> VerifyReport {
    VerifyReport {
        size_bytes: 0,
        modules: 0,
        classes: 0,
        functions: 0,
        complete: 0,
        instructions: 0,
        verified: true,
        issues: Vec::new(),
    }
}

fn file_sha1_hex(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(encode_hex(&sha1(&bytes)))
}

fn sanitize_slug(name: &str, label: &str) -> Result<String, String> {
    let clean = name.trim();
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "invalid {label} '{name}' (use only ASCII letters, digits, '-' or '_')"
        ));
    }
    Ok(clean.to_string())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Plan and build all standalone + merged `_P.pak` archives for a set of materialized mods.
///
/// Any normalized asset `target_path` targeted by 2+ mods is composed sequentially in
/// `(load_order, id)` order into `VHOLUME_zzz_Merged_P.pak` so multiple mods can cleanly
/// patch the same `.uasset`/`.ini` file without clobbering each other.
struct PlannedPakLayout {
    per_mod_paks: BTreeMap<String, Vec<(String, Vec<u8>, usize)>>,
    merged_pak: Option<(String, Vec<u8>, Vec<String>)>,
}

impl PlannedPakLayout {
    fn summary(&self, id: &str) -> Vec<BuiltPakSummary> {
        let mut summaries: Vec<_> = self.per_mod_paks.get(id).into_iter().flatten()
            .map(|(filename, bytes, count)| BuiltPakSummary {
                filename: filename.clone(),
                size_bytes: bytes.len(),
                asset_count: *count,
            }).collect();
        if let Some((filename, bytes, assets)) = &self.merged_pak {
            summaries.push(BuiltPakSummary {
                filename: filename.clone(),
                size_bytes: bytes.len(),
                asset_count: assets.len(),
            });
        }
        summaries
    }
}

fn check_pak_destination(dir: &Path, name: &str, owned: bool) -> Result<(), String> {
    let target = dir.join(name);
    if target.try_exists().map_err(|e| format!("inspect '{name}': {e}"))? && (!owned || !target.is_file()) {
        return Err(format!("Refusing to overwrite unmanaged pak or directory '{name}'"));
    }
    Ok(())
}

fn plan_pak_layout(
    ordered_mods: &[(String, &VmodPackage)],
    base_pak: Option<&PakArchive>,
) -> Result<PlannedPakLayout, String> {
    // 1. Check for duplicate pak filenames across distinct mods.
    let mut pak_owners: BTreeMap<String, String> = BTreeMap::new();
    for (mod_id, pkg) in ordered_mods {
        for pp in &pkg.pak_patches {
            let fname = pp.output_filename()?;
            let key = fname.to_ascii_lowercase();
            if key == MERGED_PAK_FILENAME.to_ascii_lowercase() {
                return Err(format!(
                    "mod '{mod_id}' cannot use reserved merged pak name '{MERGED_PAK_FILENAME}'"
                ));
            }
            if let Some(prev_owner) = pak_owners.insert(key, mod_id.clone()) {
                return Err(format!(
                    "Cannot install '{mod_id}': pak '{fname}' conflicts with output from mod '{prev_owner}'"
                ));
            }
        }
    }

    // 2. Identify target asset paths touched by 2+ distinct mods.
    let mut target_mods: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (mod_id, pkg) in ordered_mods {
        for pp in &pkg.pak_patches {
            for asset in &pp.assets {
                let target = asset.resolved_target_path(&pp.pak_name)?;
                target_mods
                    .entry(target.to_ascii_lowercase())
                    .or_default()
                    .insert(mod_id.clone());
            }
        }
    }

    let shared_targets: HashSet<String> = target_mods
        .iter()
        .filter(|(_, owners)| owners.len() > 1)
        .map(|(path, _)| path.clone())
        .collect();

    // 3. Build standalone per-mod paks excluding shared targets.
    let mut per_mod_paks: BTreeMap<String, Vec<(String, Vec<u8>, usize)>> = BTreeMap::new();
    for (mod_id, pkg) in ordered_mods {
        let mut paks = Vec::new();
        for pp in &pkg.pak_patches {
            if let Some(built) = pp.build_pak_bytes_excluding(base_pak, &shared_targets)? {
                paks.push(built);
            }
        }
        per_mod_paks.insert(mod_id.clone(), paks);
    }

    // 4. Compose shared targets sequentially in (load_order, id) order into MERGED_PAK_FILENAME.
    let merged_pak = if shared_targets.is_empty() {
        None
    } else {
        let mut merged_mount = DEFAULT_MOUNT_POINT.to_string();
        let mut merged_buffers: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();

        for (mod_id, pkg) in ordered_mods {
            for pp in &pkg.pak_patches {
                for asset in &pp.assets {
                    let target = asset.resolved_target_path(&pp.pak_name)?;
                    let norm_key = target.to_ascii_lowercase();
                    if !shared_targets.contains(&norm_key) {
                        continue;
                    }
                    if merged_buffers.is_empty() {
                        merged_mount = pp.mount_point.clone();
                    }
                    if pp.mount_point != merged_mount {
                        return Err(format!("Cannot merge '{target}' across different pak mount points"));
                    }
                    if let Some((_, existing_buf)) = merged_buffers.get_mut(&norm_key) {
                        if !asset.replacements.is_empty() {
                            let mut next = existing_buf.clone();
                            for rep in &asset.replacements {
                                next = apply_pak_byte_patch(&next, rep).map_err(|e| {
                                    format!(
                                        "pak merge conflict for '{target}' while layering mod '{mod_id}': {e}"
                                    )
                                })?;
                            }
                            *existing_buf = next;
                        } else if asset.text_data.is_some() || asset.base64_data.is_some() {
                            // Higher-load-order mod intentionally supplies full replacement file.
                            *existing_buf = asset.resolve_base_bytes(&pp.pak_name, base_pak)?;
                        }
                    } else {
                        let mut data = asset.resolve_base_bytes(&pp.pak_name, base_pak)?;
                        for rep in &asset.replacements {
                            data = apply_pak_byte_patch(&data, rep).map_err(|e| {
                                format!(
                                    "pak patch failed for '{target}' in mod '{mod_id}': {e}"
                                )
                            })?;
                        }
                        merged_buffers.insert(norm_key, (target, data));
                    }
                }
            }
        }

        let mut builder = PakBuilder::new().mount_point(merged_mount);
        let mut merged_asset_paths = Vec::with_capacity(merged_buffers.len());
        for (_, (target, data)) in merged_buffers {
            merged_asset_paths.push(target.clone());
            builder.add_file(target, data);
        }
        let bytes = builder.build_bytes()?;
        Some((MERGED_PAK_FILENAME.to_string(), bytes, merged_asset_paths))
    };

    Ok(PlannedPakLayout {
        per_mod_paks,
        merged_pak,
    })
}

impl ManagerState {
    fn manages_cache(&self) -> bool {
        self.installed.values().any(|r| r.enabled && !r.spec.sites.is_empty())
    }
}

impl ModManager {
    pub fn new(live_cache: PathBuf, vanilla_backup: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            live_cache,
            vanilla_backup,
            state_file: state_dir.join("installed_vmods.json"),
            paks_dir: None,
            base_pak: None,
            check_game_running: true,
        }
    }

    pub fn with_paks(mut self, paks_dir: PathBuf, base_pak: Option<PathBuf>) -> Self {
        self.paks_dir = Some(paks_dir);
        self.base_pak = base_pak;
        self
    }

    /// Enable or disable the running-game safety guard (enabled by default).
    pub fn with_game_running_check(mut self, enabled: bool) -> Self {
        self.check_game_running = enabled;
        self
    }

    pub fn state_dir(&self) -> PathBuf {
        self.state_file
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn configs_dir(&self) -> PathBuf {
        self.state_dir().join("configs")
    }

    fn profiles_dir(&self) -> PathBuf {
        self.state_dir().join("profiles")
    }

    pub fn load_user_config(&self, mod_id: &str) -> Result<ModUserConfig, String> {
        let slug = sanitize_slug(mod_id, "mod id")?;
        let p = self.configs_dir().join(format!("{slug}.json"));
        if !p.exists() {
            return Ok(ModUserConfig::default());
        }
        let raw = fs::read_to_string(&p).map_err(|e| format!("read config {}: {e}", p.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse config {}: {e}", p.display()))
    }

    pub fn save_user_config(&self, mod_id: &str, cfg: &ModUserConfig) -> Result<(), String> {
        let slug = sanitize_slug(mod_id, "mod id")?;
        let dir = self.configs_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let p = dir.join(format!("{slug}.json"));
        let text = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())? + "\n";
        fs::write(&p, text).map_err(|e| format!("write config {}: {e}", p.display()))
    }

    fn acquire_write_lock(&self) -> Result<fs::File, String> {
        let dir = self
            .state_file
            .parent()
            .ok_or("invalid state_file path")?;
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let lock_path = dir.join("write.lock");
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
        file.try_lock().map_err(|_| {
            format!(
                "Another vholume-mod-api process holds {}. Wait for it to finish.",
                lock_path.display()
            )
        })?;
        Ok(file)
    }

    fn save_last_snapshot(&self, live_bytes: &[u8]) {
        if let Some(dir) = self.state_file.parent() {
            let _ = fs::create_dir_all(dir);
            let _ = fs::write(dir.join("last_backup.cache"), live_bytes);
        }
    }

    pub fn load_state(&self) -> Result<ManagerState, String> {
        if !self.state_file.exists() {
            return Ok(ManagerState {
                schema_version: VMOD_SCHEMA_VERSION,
                ..ManagerState::default()
            });
        }
        let raw = fs::read_to_string(&self.state_file)
            .map_err(|e| format!("read state {}: {e}", self.state_file.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse state: {e}"))
    }

    fn save_state(&self, state: &ManagerState) -> Result<(), String> {
        if let Some(parent) = self.state_file.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let text = serde_json::to_string_pretty(state).map_err(|e| e.to_string())? + "\n";
        atomic_write(&self.state_file, text.as_bytes())
    }

    /// Ensure a verified vanilla backup exists before mutating `live_cache`.
    pub fn ensure_vanilla_backup(&self) -> Result<bool, String> {
        if self.vanilla_backup.exists() {
            return Ok(false);
        }
        let data = fs::read(&self.live_cache)
            .map_err(|e| format!("read live cache {}: {e}", self.live_cache.display()))?;
        let vr = verify_bytes(&data)?;
        if !vr.verified {
            return Err(format!(
                "Refusing to back up corrupted cache ({} issue(s)). Verify game files in Steam first.",
                vr.issues.len()
            ));
        }
        if let Some(parent) = self.vanilla_backup.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        atomic_write(&self.vanilla_backup, &data)
            .map_err(|e| format!("write backup {}: {e}", self.vanilla_backup.display()))?;
        Ok(true)
    }

    fn check_dependencies_and_incompatibilities(
        &self,
        pkg: &VmodPackage,
        state: &ManagerState,
    ) -> Result<(), String> {
        // Check required dependencies (must be installed AND enabled)
        for dep in &pkg.dependencies {
            if dep.optional {
                continue;
            }
            let Some(found) = state.installed.get(&dep.id) else {
                return Err(format!(
                    "Cannot install '{}': missing required dependency '{}'",
                    pkg.id, dep.id
                ));
            };
            if !found.enabled {
                return Err(format!(
                    "Cannot install '{}': required dependency '{}' is currently disabled",
                    pkg.id, dep.id
                ));
            }
            if let Some(ref min_ver) = dep.min_version {
                if compare_semver(&found.version, min_ver) == Ordering::Less {
                    return Err(format!(
                        "Cannot install '{}': dependency '{}' requires version >= {}, found {}",
                        pkg.id, dep.id, min_ver, found.version
                    ));
                }
            }
        }

        // Check pkg -> existing enabled incompatibilities
        for bad in &pkg.incompatibilities {
            if state.installed.get(bad).is_some_and(|r| r.enabled) {
                return Err(format!(
                    "Cannot install '{}': declared incompatible with installed mod '{}'",
                    pkg.id, bad
                ));
            }
        }

        // Check existing enabled -> pkg incompatibilities
        for other in state.installed.values().filter(|r| r.enabled && r.id != pkg.id) {
            if other.incompatibilities.iter().any(|x| x == &pkg.id) {
                return Err(format!(
                    "Cannot install '{}': installed mod '{}' declares it incompatible",
                    pkg.id, other.id
                ));
            }
        }

        Ok(())
    }

    // The planner, installer and uninstaller must agree about ownership, even when
    // a previously merged asset becomes a standalone pak again.
    fn prepare_paks(&self, state: &ManagerState, candidate: Option<&VmodPackage>) -> Result<PlannedPakLayout, String> {
        let dir = self.paks_dir.as_ref().ok_or("paks_dir is not configured")?;
        let locale = state.locale.as_deref().unwrap_or("en");
        let mut packages = Vec::new();
        for rec in state.installed.values().filter(|r| r.enabled) {
            if candidate.is_some_and(|pkg| pkg.id == rec.id) {
                continue;
            }
            if let Some(stored) = rec.package.as_ref().filter(|p| !p.pak_patches.is_empty()) {
                let cfg = self.load_user_config(&rec.id)?;
                packages.push(stored.materialize_with_config_and_locale(Some(&cfg), locale)?);
            }
        }
        if let Some(pkg) = candidate {
            packages.push(pkg.clone());
        }
        packages.sort_by(|a, b| (a.load_order, &a.id).cmp(&(b.load_order, &b.id)));
        let needs_base = packages.iter().flat_map(|p| &p.pak_patches)
            .flat_map(|pp| &pp.assets).any(|a| a.source_path.is_some());
        let base = if needs_base {
            let path = self.base_pak.as_ref().filter(|p| p.exists())
                .ok_or("Mod references VHOLUME-Windows.pak assets, but base pak was not found")?;
            Some(PakArchive::open(path)?)
        } else {
            None
        };
        let refs: Vec<_> = packages.iter().map(|p| (p.id.clone(), p)).collect();
        let layout = plan_pak_layout(&refs, base.as_ref())?;
        for pkg in &packages {
            for patch in &pkg.pak_patches {
                let name = patch.output_filename()?;
                for other in state.installed.values() {
                    if other.id != pkg.id && other.installed_paks.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                        return Err(format!("Pak '{name}' conflicts with installed mod '{}'", other.id));
                    }
                }
                let owned = state.installed.get(&pkg.id).is_some_and(|r| r.installed_paks.contains(&name));
                check_pak_destination(dir, &name, owned)?;
            }
        }
        if let Some((name, _, _)) = &layout.merged_pak {
            check_pak_destination(dir, name, state.merged_pak.as_ref() == Some(name))?;
        }
        Ok(layout)
    }

    fn apply_paks(&self, edits: &mut FileEdits, state: &mut ManagerState, layout: &PlannedPakLayout) -> Result<(), String> {
        let dir = self.paks_dir.as_ref().ok_or("paks_dir is not configured")?;
        for (id, paks) in &layout.per_mod_paks {
            let rec = state.installed.get_mut(id).ok_or_else(|| format!("Missing record '{id}'"))?;
            let mut names = Vec::new();
            for (name, bytes, _) in paks {
                edits.put(&dir.join(name), bytes, rec.installed_paks.contains(name))?;
                names.push(name.clone());
            }
            for name in &rec.installed_paks {
                if !names.contains(name) {
                    edits.remove(&dir.join(name))?;
                }
            }
            rec.installed_paks = names;
        }
        if let Some((name, bytes, assets)) = &layout.merged_pak {
            edits.put(&dir.join(name), bytes, state.merged_pak.as_ref() == Some(name))?;
            state.merged_pak = Some(name.clone());
            state.merged_assets = assets.clone();
        } else if let Some(old) = state.merged_pak.take() {
            edits.remove(&dir.join(old))?;
            state.merged_assets.clear();
        }
        Ok(())
    }

    /// Return the currently active localization tag for `{{i18n.<key>}}` substitution (defaults to `"en"`).
    pub fn get_locale(&self) -> Result<String, String> {
        let state = self.load_state()?;
        Ok(state.locale.unwrap_or_else(|| "en".to_string()))
    }

    /// Set the active localization tag (e.g. `"en"`, `"es"`, `"ja"`, `"fr"`) and hot-reapply installed mods.
    pub fn set_locale(&self, locale: &str) -> Result<ReapplyReport, String> {
        let clean = locale.trim();
        if clean.is_empty()
            || !clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!(
                "invalid locale '{locale}' (use BCP-47 tags like 'en', 'es', 'ja', 'pt-BR')"
            ));
        }
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        let mut state = self.load_state()?;
        state.locale = Some(clean.to_string());
        self.save_state(&state)?;
        self.reapply_all_locked()
    }

    /// Simulate installing `pkg` against the current installed mod stack without modifying any files.
    /// Reports dependency/incompatibility issues, exact bytecode site overlaps, shared `_P.pak`
    /// assets that will auto-layer into `VHOLUME_zzz_Merged_P.pak`, and full VM verification.
    pub fn plan_install(&self, pkg: &VmodPackage) -> Result<InstallPlan, String> {
        pkg.validate_metadata()?;
        let state = self.load_state()?;
        let locale = state.locale.as_deref().unwrap_or("en").to_string();

        let existing = state.installed.get(&pkg.id);
        let already_installed = existing.is_some();
        let existing_version = existing.map(|r| r.version.clone());

        let mut dependency_errors = Vec::new();
        for dep in &pkg.dependencies {
            if dep.optional {
                continue;
            }
            match state.installed.get(&dep.id).filter(|r| r.enabled) {
                None => dependency_errors.push(format!(
                    "missing required enabled dependency '{}'",
                    dep.id
                )),
                Some(found) => {
                    if let Some(ref min_ver) = dep.min_version {
                        if compare_semver(&found.version, min_ver) == Ordering::Less {
                            dependency_errors.push(format!(
                                "dependency '{}' requires version >= {}, found {}",
                                dep.id, min_ver, found.version
                            ));
                        }
                    }
                }
            }
        }

        let mut incompatibility_errors = Vec::new();
        for bad in &pkg.incompatibilities {
            if state.installed.get(bad).is_some_and(|r| r.enabled) {
                incompatibility_errors.push(format!(
                    "declared incompatible with enabled mod '{bad}'"
                ));
            }
        }
        for other in state.installed.values().filter(|r| r.enabled && r.id != pkg.id) {
            if other.incompatibilities.iter().any(|x| x == &pkg.id) {
                incompatibility_errors.push(format!(
                    "enabled mod '{}' declares '{}' incompatible",
                    other.id, pkg.id
                ));
            }
        }

        let user_cfg = self.load_user_config(&pkg.id)?;
        let mat_pkg = pkg.materialize_with_config_and_locale(Some(&user_cfg), &locale)?;
        let needs_cache = mat_pkg.recipe.is_some() || mat_pkg.compiled.is_some();
        if !needs_cache && mat_pkg.pak_patches.is_empty() {
            return Err(format!(
                "vmod '{}' must contain at least one of 'recipe', 'compiled', or 'pak_patches'",
                pkg.id
            ));
        }

        let mut bytecode_conflicts = Vec::new();
        let mut sites_planned = 0usize;
        let mut verification = None;

        if needs_cache {
            let clean_path = if self.vanilla_backup.exists() {
                &self.vanilla_backup
            } else {
                &self.live_cache
            };
            let clean_cache = Cache::open(clean_path)?;
            let built = mat_pkg.resolve_bytecode_already_materialized(&clean_cache)?;
            sites_planned = built.spec.sites.len();

            let existing_map: BTreeMap<String, ModSpec> = state
                .installed
                .iter()
                .filter(|(k, r)| *k != &pkg.id && r.enabled && !r.spec.sites.is_empty())
                .map(|(k, r)| (k.clone(), r.spec.clone()))
                .collect();
            bytecode_conflicts =
                check_mod_overlaps_against_map(&clean_cache, &built.spec, &existing_map);

            if bytecode_conflicts.is_empty() {
                // Apply to the same live bytes install will use, including external changes.
                match fs::read(&self.live_cache)
                    .map_err(|e| format!("read live cache: {e}"))
                    .and_then(|live| apply_reversible(&live, &built.spec, &existing_map))
                    .and_then(|patched| verify_bytes(&patched))
                {
                    Ok(vr) => verification = Some(vr),
                    Err(e) => bytecode_conflicts.push(format!("simulation failed: {e}")),
                }
            }
        }

        let mut pak_conflicts = Vec::new();
        let mut paks_planned = Vec::new();
        let mut shared_pak_assets = Vec::new();

        if !mat_pkg.pak_patches.is_empty() {
            match self.prepare_paks(&state, Some(&mat_pkg)) {
                Ok(layout) => {
                    paks_planned = layout.summary(&pkg.id);
                    if let Some((_, _, assets)) = layout.merged_pak {
                        shared_pak_assets = assets;
                    }
                }
                Err(e) => pak_conflicts.push(e),
            }
        }

        let vr_ok = verification.as_ref().map(|v| v.verified).unwrap_or(true);
        let can_install = !already_installed
            && dependency_errors.is_empty()
            && incompatibility_errors.is_empty()
            && bytecode_conflicts.is_empty()
            && pak_conflicts.is_empty()
            && vr_ok;

        Ok(InstallPlan {
            id: pkg.id.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            can_install,
            already_installed,
            existing_version,
            effective_locale: locale,
            dependency_errors,
            incompatibility_errors,
            bytecode_conflicts,
            pak_conflicts,
            sites_planned,
            paks_planned,
            shared_pak_assets,
            verification,
        })
    }

    /// Enable or disable an installed mod without uninstalling it or losing its config/keybinds.
    pub fn set_mod_enabled(&self, id_or_name: &str, enabled: bool) -> Result<ToggleReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        let mut state = self.load_state()?;

        let key = if state.installed.contains_key(id_or_name) {
            id_or_name.to_string()
        } else {
            state
                .installed
                .iter()
                .find(|(_, r)| r.name.eq_ignore_ascii_case(id_or_name))
                .map(|(k, _)| k.clone())
                .ok_or_else(|| format!("Installed mod '{id_or_name}' not found"))?
        };

        let target_rec = state.installed.get(&key).unwrap().clone();

        if !enabled {
            // Prevent disabling a required dependency of another enabled mod
            let dependents: Vec<String> = state
                .installed
                .values()
                .filter(|r| {
                    r.enabled
                        && r.id != key
                        && r.dependencies
                            .iter()
                            .any(|d| !d.optional && d.id == key)
                })
                .map(|r| r.id.clone())
                .collect();
            if !dependents.is_empty() {
                return Err(format!(
                    "Cannot disable '{}': required by enabled mod(s): {}",
                    key,
                    dependents.join(", ")
                ));
            }
        } else {
            // Verify dependencies & incompatibilities before re-enabling
            let probe_pkg = target_rec.package.clone().unwrap_or_else(|| VmodPackage {
                id: target_rec.id.clone(),
                name: target_rec.name.clone(),
                version: target_rec.version.clone(),
                author: target_rec.author.clone(),
                dependencies: target_rec.dependencies.clone(),
                incompatibilities: target_rec.incompatibilities.clone(),
                ..VmodPackage::default()
            });
            self.check_dependencies_and_incompatibilities(&probe_pkg, &state)?;
            if !target_rec.enabled && target_rec.package.is_some() {
                // Check the package against the current stack before tearing it down.
                let plan = self.plan_install(&probe_pkg)?;
                if let Some(reason) = plan.pak_conflicts.first().or(plan.bytecode_conflicts.first()) {
                    return Err(format!("Cannot enable '{key}': {reason}"));
                }
                if plan.verification.is_some_and(|v| !v.verified) {
                    return Err(format!("Cannot enable '{key}': VM verification failed"));
                }
            }
        }

        if target_rec.enabled == enabled {
            let vr = if self.live_cache.exists() {
                Cache::open(&self.live_cache)?.verify_report()
            } else {
                empty_verify_report()
            };
            return Ok(ToggleReport {
                id: target_rec.id,
                name: target_rec.name,
                enabled,
                reapplied: Vec::new(),
                merged_pak: state.merged_pak,
                merged_assets: state.merged_assets,
                verification: vr,
            });
        }

        // Compare against the *current* stack. The requested toggle has not yet
        // changed live bytes and must never be interpreted as a Steam update.
        let update_status = self.check_game_update()?;
        let manages_cache = state.manages_cache();
        if let Some(rec) = state.installed.get_mut(&key) {
            rec.enabled = enabled;
        }
        let rep = self.reapply_state_locked(state, update_status, manages_cache)?;
        if !rep.quarantined.is_empty() {
            let issues: Vec<_> = rep.quarantined.iter().map(|q| format!("{}: {}", q.id, q.reason)).collect();
            return Err(format!("Toggle reapply quarantined mods: {}", issues.join(", ")));
        }
        Ok(ToggleReport {
            id: target_rec.id,
            name: target_rec.name,
            enabled,
            reapplied: rep.reapplied,
            merged_pak: rep.merged_pak,
            merged_assets: rep.merged_assets,
            verification: rep.verification,
        })
    }

    /// Install a `.vmod.json` package (bytecode sites, `_P.pak` overrides, or both).
    pub fn install(&self, pkg: &VmodPackage) -> Result<InstallReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        self.install_locked(pkg)
    }

    fn install_locked(&self, pkg: &VmodPackage) -> Result<InstallReport, String> {
        pkg.validate_metadata()?;
        let mut state = self.load_state()?;
        if state.installed.contains_key(&pkg.id) {
            return Err(format!(
                "Mod '{}' is already installed. Uninstall it first to upgrade or reinstall.",
                pkg.id
            ));
        }
        self.check_dependencies_and_incompatibilities(pkg, &state)?;

        let locale = state.locale.as_deref().unwrap_or("en").to_string();
        let user_cfg = self.load_user_config(&pkg.id)?;
        let mat_pkg = pkg.materialize_with_config_and_locale(Some(&user_cfg), &locale)?;

        let needs_cache = mat_pkg.recipe.is_some() || mat_pkg.compiled.is_some();
        let backup_created = if needs_cache {
            self.ensure_vanilla_backup()?
        } else {
            false
        };

        let clean_cache = if needs_cache {
            Some(Cache::open(&self.vanilla_backup)?)
        } else {
            None
        };

        // Validate bytecode portion (if any) without re-materializing over user overrides
        let built_cache_mod = if needs_cache {
            Some(mat_pkg.resolve_bytecode_already_materialized(clean_cache.as_ref().unwrap())?)
        } else {
            None
        };

        if !needs_cache && mat_pkg.pak_patches.is_empty() {
            return Err(format!(
                "vmod '{}' must contain at least one of 'recipe', 'compiled', or 'pak_patches'",
                pkg.id
            ));
        }

        let pak_layout = if mat_pkg.pak_patches.is_empty() {
            None
        } else {
            Some(self.prepare_paks(&state, Some(&mat_pkg))?)
        };

        // Validate & patch live cache in memory
        let (spec, vr, pending_cache_write, prev_live_bytes) = if let Some(built) = built_cache_mod {
            let cache_ref = clean_cache.as_ref().unwrap();
            let existing_map: BTreeMap<String, ModSpec> = state
                .installed
                .iter()
                .filter(|(_, r)| r.enabled && !r.spec.sites.is_empty())
                .map(|(k, rec)| (k.clone(), rec.spec.clone()))
                .collect();
            let conflicts = check_mod_overlaps_against_map(cache_ref, &built.spec, &existing_map);
            if !conflicts.is_empty() {
                return Err(format!(
                    "Cannot install '{}': conflicts with installed mod(s):\n  - {}",
                    pkg.id,
                    conflicts.join("\n  - ")
                ));
            }

            let live_bytes = fs::read(&self.live_cache)
                .map_err(|e| format!("read live cache {}: {e}", self.live_cache.display()))?;
            let patched = apply_reversible(&live_bytes, &built.spec, &existing_map)?;
            let vr = verify_bytes(&patched)?;
            if !vr.verified {
                return Err(format!(
                    "Post-install VM verification failed ({} issue(s)); live cache untouched: {:?}",
                    vr.issues.len(),
                    &vr.issues[..vr.issues.len().min(5)]
                ));
            }
            (built.spec, vr, Some(patched), Some(live_bytes))
        } else {
            let vr = if self.live_cache.exists() {
                Cache::open(&self.live_cache)?.verify_report()
            } else {
                empty_verify_report()
            };
            (
                ModSpec {
                    name: mat_pkg.name.clone(),
                    sites: Vec::new(),
                    after_install: Vec::new(),
                    after_uninstall: Vec::new(),
                },
                vr,
                None,
                None,
            )
        };

        let paks_installed = pak_layout.as_ref().map(|l| l.summary(&pkg.id)).unwrap_or_default();

        if state.vanilla_cache_sha1.is_none() && self.vanilla_backup.exists() {
            state.vanilla_cache_sha1 = file_sha1_hex(&self.vanilla_backup);
        }

        let sites_applied = spec.sites.len();
        state.schema_version = VMOD_SCHEMA_VERSION;
        state.installed.insert(
            pkg.id.clone(),
            InstalledRecord::new(pkg, spec, true),
        );
        FileEdits::run(|edits| {
            if let Some(layout) = &pak_layout {
                self.apply_paks(edits, &mut state, layout)?;
            }
            if let Some(patched) = pending_cache_write {
                if let Some(prev) = prev_live_bytes {
                    self.save_last_snapshot(&prev);
                }
                edits.put(&self.live_cache, &patched, true)?;
            }
            self.save_state(&state)
        })?;

        Ok(InstallReport {
            id: pkg.id.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            sites_applied,
            paks_installed,
            merged_assets: state.merged_assets,
            uploads_off: pkg.uploads_off,
            backup_created,
            verification: vr,
        })
    }

    /// Uninstall a previously installed `.vmod.json` mod (reverts bytecode sites, deletes owned
    /// `_P.pak` files, and re-plans merged `_P.pak` archives for remaining mods).
    pub fn uninstall(&self, id_or_name: &str) -> Result<UninstallReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        self.uninstall_locked(id_or_name)
    }

    fn uninstall_locked(&self, id_or_name: &str) -> Result<UninstallReport, String> {
        let mut state = self.load_state()?;
        let key = if state.installed.contains_key(id_or_name) {
            id_or_name.to_string()
        } else {
            state
                .installed
                .iter()
                .find(|(_, r)| r.name.eq_ignore_ascii_case(id_or_name))
                .map(|(k, _)| k.clone())
                .ok_or_else(|| format!("Installed mod '{id_or_name}' not found"))?
        };

        // Prevent removing a required dependency of another installed mod
        let dependents: Vec<String> = state
            .installed
            .values()
            .filter(|r| {
                r.id != key
                    && r.dependencies
                        .iter()
                        .any(|d| !d.optional && d.id == key)
            })
            .map(|r| r.id.clone())
            .collect();
        if !dependents.is_empty() {
            return Err(format!(
                "Cannot uninstall '{}': required by installed mod(s): {}",
                key,
                dependents.join(", ")
            ));
        }

        let removed = state.installed.remove(&key).unwrap();

        let shared_still_needed: HashSet<String> = state
            .installed
            .values()
            .filter(|r| r.enabled)
            .flat_map(|r| r.spec.sites.iter())
            .filter(|s| s.shared)
            .map(|s| s.name.clone())
            .collect();

        let sites_to_revert: Vec<_> = if removed.enabled {
            removed
                .spec
                .sites
                .iter()
                .filter(|s| !s.shared || !shared_still_needed.contains(&s.name))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

        let (vr, reverted_cache) = if !sites_to_revert.is_empty() {
            let live_bytes = fs::read(&self.live_cache)
                .map_err(|e| format!("read live cache {}: {e}", self.live_cache.display()))?;
            let reverted = revert_sites_in_memory(&live_bytes, &sites_to_revert)?;
            let vr = verify_bytes(&reverted)?;
            if !vr.verified {
                return Err(format!(
                    "Post-uninstall VM verification failed ({} issue(s)); live cache untouched",
                    vr.issues.len()
                ));
            }
            (vr, Some((live_bytes, reverted)))
        } else if self.live_cache.exists() {
            (Cache::open(&self.live_cache)?.verify_report(), None)
        } else {
            (empty_verify_report(), None)
        };

        let mut paks_removed = Vec::new();
        let layout = if state.merged_pak.is_some() {
            Some(self.prepare_paks(&state, None)?)
        } else {
            None
        };
        FileEdits::run(|edits| {
            if !removed.installed_paks.is_empty() {
                let dir = self.paks_dir.as_ref().ok_or("paks_dir is not configured")?;
                for name in &removed.installed_paks {
                    if edits.remove(&dir.join(name))? {
                        paks_removed.push(name.clone());
                    }
                }
            }
            if let Some(layout) = &layout {
                if layout.merged_pak.is_none() {
                    if let Some(old) = &state.merged_pak {
                        paks_removed.push(old.clone());
                    }
                }
                self.apply_paks(edits, &mut state, layout)?;
            }
            if let Some((before, reverted)) = reverted_cache {
                self.save_last_snapshot(&before);
                edits.put(&self.live_cache, &reverted, true)?;
            }
            self.save_state(&state)
        })?;

        Ok(UninstallReport {
            id: removed.id,
            name: removed.name,
            paks_removed,
            remaining_mods: state.installed.len(),
            uploads_still_disabled: !shared_still_needed.is_empty(),
            verification: vr,
        })
    }

    /// Update a single user config value for a mod and hot-recompile/re-verify if installed.
    pub fn set_mod_config_value(
        &self,
        mod_id: &str,
        key: &str,
        value: Value,
    ) -> Result<ReapplyReport, String> {
        let state = self.load_state()?;
        let rec = state
            .installed
            .get(mod_id)
            .ok_or_else(|| format!("Installed mod '{mod_id}' not found"))?;
        let pkg = rec
            .package
            .as_ref()
            .ok_or_else(|| format!("Mod '{mod_id}' has no stored package metadata for live reconfiguration"))?;
        let opt = pkg
            .config
            .iter()
            .find(|c| c.key == key)
            .ok_or_else(|| format!("Mod '{mod_id}' does not declare config key '{key}'"))?;
        validate_config_value(opt, &value)?;

        let mut cfg = self.load_user_config(mod_id)?;
        cfg.values.insert(key.to_string(), value);
        self.save_user_config(mod_id, &cfg)?;
        self.reapply_all()
    }

    /// Update a keybind for a mod and hot-recompile/re-verify if installed.
    pub fn set_mod_keybind(
        &self,
        mod_id: &str,
        keybind_id: &str,
        key_name: &str,
    ) -> Result<ReapplyReport, String> {
        let clean_key = key_name.trim();
        if clean_key.is_empty() {
            return Err("Keybind value cannot be empty".into());
        }
        let state = self.load_state()?;
        let rec = state
            .installed
            .get(mod_id)
            .ok_or_else(|| format!("Installed mod '{mod_id}' not found"))?;
        let pkg = rec
            .package
            .as_ref()
            .ok_or_else(|| format!("Mod '{mod_id}' has no stored package metadata for keybind updates"))?;
        if !pkg.keybinds.iter().any(|k| k.id == keybind_id) {
            return Err(format!(
                "Mod '{mod_id}' does not declare keybind '{keybind_id}'"
            ));
        }

        let mut cfg = self.load_user_config(mod_id)?;
        cfg.keybinds.insert(keybind_id.to_string(), clean_key.to_string());
        self.save_user_config(mod_id, &cfg)?;
        self.reapply_all()
    }

    /// Detect whether Steam updated `PrecompiledScript.Cache` since the vanilla backup was taken.
    pub fn check_game_update(&self) -> Result<GameUpdateStatus, String> {
        let state = self.load_state()?;
        let vanilla_exists = self.vanilla_backup.exists();
        let live_exists = self.live_cache.exists();
        let backup_sha1 = if vanilla_exists {
            file_sha1_hex(&self.vanilla_backup)
        } else {
            None
        };
        let live_sha1 = if live_exists {
            file_sha1_hex(&self.live_cache)
        } else {
            None
        };

        let mut update_detected = false;
        let mut note = "Cache matches expected state.".to_string();

        if vanilla_exists && live_exists {
            let live_bytes = fs::read(&self.live_cache)
                .map_err(|e| format!("read live cache: {e}"))?;
            let backup_bytes = fs::read(&self.vanilla_backup)
                .map_err(|e| format!("read vanilla backup: {e}"))?;
            let has_bytecode_mods = state
                .installed
                .values()
                .any(|r| r.enabled && !r.spec.sites.is_empty());

            if !has_bytecode_mods {
                if live_bytes != backup_bytes {
                    update_detected = true;
                    note = "Live cache differs from the backup with no active SDK bytecode mods. This may be an external mod or game update. Pak-only reapply leaves both files untouched.".into();
                }
            } else {
                // Reconstruct expected patched live cache from backup + installed enabled sites
                let mut expected = backup_bytes;
                let mut reconstruction_ok = true;
                for rec in state.installed.values().filter(|r| r.enabled) {
                    if !rec.spec.sites.is_empty() {
                        if let Ok(next) = apply_sites_in_memory(&expected, &rec.spec.sites) {
                            expected = next;
                        } else {
                            reconstruction_ok = false;
                            break;
                        }
                    }
                }
                if reconstruction_ok && live_bytes != expected {
                    // Check if live cache itself verifies cleanly as a fresh vanilla build
                    if let Ok(vr) = verify_bytes(&live_bytes) {
                        if vr.verified {
                            update_detected = true;
                            note = "Live cache differs from expected modded cache and verifies cleanly — Steam likely updated VHOLUME. Run `reapply` to auto-port installed mods.".into();
                        } else {
                            note = "Live cache differs from expected modded state and failed verification.".into();
                        }
                    }
                }
            }
        } else if !vanilla_exists {
            note = "No vanilla backup yet (will be created automatically on first cache mod install).".into();
        }

        Ok(GameUpdateStatus {
            vanilla_backup_exists: vanilla_exists,
            live_cache_exists: live_exists,
            recorded_vanilla_sha1: state.vanilla_cache_sha1,
            current_vanilla_backup_sha1: backup_sha1,
            live_cache_sha1: live_sha1,
            update_detected,
            note,
        })
    }

    /// Recompile and re-apply all installed `.vmod.json` packages from clean vanilla state
    /// (sorted by `load_order`, respecting saved user configs/keybinds). If a game update was
    /// detected, refreshes `vanilla_backup` from the verified new `live_cache` first and
    /// gracefully quarantines any mod that fails verification against the new build.
    pub fn reapply_all(&self) -> Result<ReapplyReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        self.reapply_all_locked()
    }

    fn reapply_all_locked(&self) -> Result<ReapplyReport, String> {
        let update_status = self.check_game_update()?;
        let state = self.load_state()?;
        let manages_cache = state.manages_cache();
        self.reapply_state_locked(state, update_status, manages_cache)
    }

    fn reapply_state_locked(
        &self,
        old_state: ManagerState,
        update_status: GameUpdateStatus,
        manages_cache: bool,
    ) -> Result<ReapplyReport, String> {
        let ordered = topo_sort_installed_records(old_state.installed.values().cloned().collect());

        // If a game update was detected, refresh vanilla_backup from the new verified live cache
        if manages_cache && update_status.update_detected && self.live_cache.exists() {
            let new_live = fs::read(&self.live_cache)
                .map_err(|e| format!("read updated live cache: {e}"))?;
            let vr = verify_bytes(&new_live)?;
            if !vr.verified {
                return Err(format!(
                    "Refusing to refresh vanilla backup from unverified cache ({} issue(s))",
                    vr.issues.len()
                ));
            }
            if let Some(parent) = self.vanilla_backup.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
            atomic_write(&self.vanilla_backup, &new_live)
                .map_err(|e| format!("update vanilla backup: {e}"))?;
        }

        // Reset to clean vanilla cache & remove managed paks
        self.restore_vanilla_internal(&old_state, manages_cache)?;

        // Restore locale BEFORE reinstalling mods so {{i18n.*}} uses the active locale!
        if old_state.locale.is_some() {
            let mut boot_state = self.load_state()?;
            boot_state.locale = old_state.locale.clone();
            self.save_state(&boot_state)?;
        }

        let mut reapplied = Vec::new();
        let mut quarantined = Vec::new();
        let mut disabled_records = Vec::new();

        for rec in ordered {
            if !rec.enabled {
                let mut kept = rec;
                kept.installed_paks.clear();
                disabled_records.push(kept);
                continue;
            }
            let pkg = match rec.package {
                Some(p) => p,
                None => VmodPackage {
                    id: rec.id.clone(),
                    name: rec.name.clone(),
                    version: rec.version.clone(),
                    author: rec.author.clone(),
                    description: rec.description.clone(),
                    uploads_off: rec.uploads_off,
                    load_order: rec.load_order,
                    dependencies: rec.dependencies.clone(),
                    incompatibilities: rec.incompatibilities.clone(),
                    update_keys: rec.update_keys.clone(),
                    compiled: if rec.spec.sites.is_empty() {
                        None
                    } else {
                        Some(rec.spec.clone())
                    },
                    ..VmodPackage::default()
                },
            };

            match self.install_locked(&pkg) {
                Ok(_) => reapplied.push(pkg.id),
                Err(reason) => quarantined.push(QuarantinedMod {
                    id: pkg.id,
                    name: pkg.name,
                    reason,
                }),
            }
        }

        let mut new_state = self.load_state()?;
        for drec in disabled_records {
            new_state.installed.insert(drec.id.clone(), drec);
        }
        new_state.active_profile = old_state.active_profile;
        new_state.locale = old_state.locale;
        if self.vanilla_backup.exists() {
            new_state.vanilla_cache_sha1 = file_sha1_hex(&self.vanilla_backup);
        }
        self.save_state(&new_state)?;

        let vr = if self.live_cache.exists() {
            Cache::open(&self.live_cache)?.verify_report()
        } else {
            empty_verify_report()
        };

        Ok(ReapplyReport {
            game_update_detected: update_status.update_detected,
            reapplied,
            quarantined,
            merged_pak: new_state.merged_pak,
            merged_assets: new_state.merged_assets,
            verification: vr,
        })
    }

    /// Save the currently installed mods + their user configs as a named profile.
    pub fn save_profile(&self, name: &str) -> Result<ProfileSummary, String> {
        let slug = sanitize_slug(name, "profile name")?;
        if slug.eq_ignore_ascii_case("vanilla") {
            return Err("'vanilla' is a reserved built-in profile name".into());
        }
        let _lock = self.acquire_write_lock()?;
        let mut state = self.load_state()?;
        let mut packages = Vec::new();
        let mut configs = BTreeMap::new();

        let ordered = topo_sort_installed_records(state.installed.values().cloned().collect());

        for rec in &ordered {
            let pkg = rec.package.clone().ok_or_else(|| {
                format!(
                    "Cannot include legacy mod '{}' in profile: reinstall its .vmod.json once to store package metadata",
                    rec.id
                )
            })?;
            let cfg = self.load_user_config(&rec.id)?;
            // Capture defaults too, so later edits cannot leak into this profile.
            configs.insert(rec.id.clone(), cfg);
            packages.push(pkg);
        }

        let profile = ModProfile {
            name: slug.clone(),
            saved_at_unix: unix_now(),
            packages,
            configs,
        };
        let dir = self.profiles_dir();
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let path = dir.join(format!("{slug}.json"));
        let stored = StoredProfile {
            profile,
            disabled_ids: ordered.iter().filter(|r| !r.enabled).map(|r| r.id.clone()).collect(),
            locale: state.locale.clone(),
        };
        let text = serde_json::to_string_pretty(&stored).map_err(|e| e.to_string())? + "\n";
        atomic_write(&path, text.as_bytes())?;
        let profile = stored.profile;

        state.active_profile = Some(slug.clone());
        self.save_state(&state)?;

        Ok(ProfileSummary {
            name: profile.name,
            mod_count: profile.packages.len(),
            mod_ids: profile.packages.iter().map(|p| p.id.clone()).collect(),
            saved_at_unix: profile.saved_at_unix,
        })
    }

    /// List all saved mod profiles.
    pub fn list_profiles(&self) -> Result<Vec<ProfileSummary>, String> {
        let dir = self.profiles_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(prof) = serde_json::from_str::<ModProfile>(&raw) {
                    out.push(ProfileSummary {
                        name: prof.name,
                        mod_count: prof.packages.len(),
                        mod_ids: prof.packages.iter().map(|x| x.id.clone()).collect(),
                        saved_at_unix: prof.saved_at_unix,
                    });
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Delete a saved mod profile by name.
    pub fn delete_profile(&self, name: &str) -> Result<(), String> {
        let slug = sanitize_slug(name, "profile name")?;
        if slug.eq_ignore_ascii_case("vanilla") {
            return Err("Cannot delete reserved built-in 'vanilla' profile".into());
        }
        let path = self.profiles_dir().join(format!("{slug}.json"));
        if !path.exists() {
            return Err(format!("Profile '{slug}' not found"));
        }
        fs::remove_file(&path).map_err(|e| format!("delete profile {}: {e}", path.display()))
    }

    /// Switch active mods to a saved profile (or built-in `"vanilla"`).
    pub fn switch_profile(&self, name: &str) -> Result<ProfileSwitchReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        let slug = sanitize_slug(name, "profile name")?;
        let old_state = self.load_state()?;

        if slug.eq_ignore_ascii_case("vanilla") {
            let vr = self.restore_vanilla_internal(&old_state, old_state.manages_cache())?;
            let mut st = self.load_state()?;
            st.active_profile = Some("vanilla".into());
            self.save_state(&st)?;
            return Ok(ProfileSwitchReport {
                profile: "vanilla".into(),
                installed: Vec::new(),
                quarantined: Vec::new(),
                merged_assets: Vec::new(),
                verification: vr,
            });
        }

        let path = self.profiles_dir().join(format!("{slug}.json"));
        if !path.exists() {
            return Err(format!("Profile '{slug}' not found"));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("read profile {}: {e}", path.display()))?;
        let StoredProfile { profile, disabled_ids, locale } =
            serde_json::from_str(&raw).map_err(|e| format!("parse profile: {e}"))?;

        for pkg in &profile.packages {
            pkg.validate_metadata()?;
        }
        self.restore_vanilla_internal(&old_state, old_state.manages_cache())?;
        let mut boot = self.load_state()?;
        boot.locale = locale;
        for pkg in &profile.packages {
            if disabled_ids.contains(&pkg.id) {
                let spec = ModSpec {
                    name: pkg.name.clone(),
                    sites: Vec::new(),
                    after_install: Vec::new(),
                    after_uninstall: Vec::new(),
                };
                boot.installed.insert(pkg.id.clone(), InstalledRecord::new(pkg, spec, false));
            }
        }
        self.save_state(&boot)?;
        for (mid, cfg) in &profile.configs {
            self.save_user_config(mid, cfg)?;
        }

        let mut installed = Vec::new();
        let mut quarantined = Vec::new();
        for pkg in &profile.packages {
            if disabled_ids.contains(&pkg.id) {
                continue;
            }
            match self.install_locked(pkg) {
                Ok(_) => installed.push(pkg.id.clone()),
                Err(reason) => quarantined.push(QuarantinedMod {
                    id: pkg.id.clone(),
                    name: pkg.name.clone(),
                    reason,
                }),
            }
        }

        let mut st = self.load_state()?;
        st.active_profile = Some(slug.clone());
        self.save_state(&st)?;

        let vr = if self.live_cache.exists() {
            Cache::open(&self.live_cache)?.verify_report()
        } else {
            empty_verify_report()
        };

        Ok(ProfileSwitchReport {
            profile: slug,
            installed,
            quarantined,
            merged_assets: st.merged_assets,
            verification: vr,
        })
    }

    /// Generate a redacted, shareable troubleshooting & health report (inspired by `smapi.io/log`).
    pub fn doctor(
        &self,
        save_dir: Option<&Path>,
        save_backups_dir: Option<&Path>,
    ) -> Result<DoctorReport, String> {
        let state = self.load_state()?;
        let game_update = self.check_game_update()?;
        let live_verification = if self.live_cache.exists() {
            Some(Cache::open(&self.live_cache)?.verify_report())
        } else {
            None
        };

        let mut warnings = Vec::new();
        if game_update.update_detected {
            warnings.push(game_update.note.clone());
        }
        if let Some(ref vr) = live_verification {
            if !vr.verified {
                warnings.push(format!(
                    "Live PrecompiledScript.Cache has {} VM verification issue(s)!",
                    vr.issues.len()
                ));
            }
        }
        let uploads_disabled_by_mods = state.installed.values().any(|r| r.enabled && r.uploads_off);
        if state
            .installed
            .values()
            .any(|r| r.enabled && !r.spec.sites.is_empty() && !r.uploads_off)
        {
            warnings.push(
                "One or more installed bytecode mods have uploads_off=false; disable them before submitting official speedruns."
                    .into(),
            );
        }
        if let Some(ref pdir) = self.paks_dir {
            for rec in state.installed.values().filter(|r| r.enabled) {
                for pf in &rec.installed_paks {
                    if !pdir.join(pf).exists() {
                        warnings.push(format!(
                            "Expected _P.pak '{}' for mod '{}' is missing on disk.",
                            pf, rec.id
                        ));
                    }
                }
            }
            if let Some(ref mp) = state.merged_pak {
                if !pdir.join(mp).exists() {
                    warnings.push(format!("Expected merged pak '{mp}' is missing on disk."));
                }
            }
        }

        let save_backups_count = save_backups_dir
            .and_then(|d| fs::read_dir(d).ok())
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        e.path().is_dir()
                            && e.file_name()
                                .to_string_lossy()
                                .starts_with("save_backup_")
                    })
                    .count()
            })
            .unwrap_or(0);

        let installed_mods = state
            .installed
            .values()
            .map(|r| DoctorModEntry {
                id: r.id.clone(),
                name: r.name.clone(),
                version: r.version.clone(),
                author: r.author.clone(),
                uploads_off: r.uploads_off,
                enabled: r.enabled,
                load_order: r.load_order,
                sites: r.spec.sites.len(),
                installed_paks: r.installed_paks.clone(),
                has_config: r
                    .package
                    .as_ref()
                    .map(|p| !p.config.is_empty() || !p.keybinds.is_empty())
                    .unwrap_or(false),
                update_keys: r.update_keys.clone(),
            })
            .collect();

        Ok(DoctorReport {
            sdk_version: env!("CARGO_PKG_VERSION").into(),
            live_cache: redact_path_for_diagnostics(&self.live_cache),
            live_cache_exists: self.live_cache.exists(),
            live_cache_sha1: game_update.live_cache_sha1.clone(),
            vanilla_backup: redact_path_for_diagnostics(&self.vanilla_backup),
            vanilla_backup_exists: self.vanilla_backup.exists(),
            vanilla_backup_sha1: game_update.current_vanilla_backup_sha1.clone(),
            paks_dir: self
                .paks_dir
                .as_ref()
                .map(|p| redact_path_for_diagnostics(p)),
            base_pak_exists: self.base_pak.as_ref().is_some_and(|p| p.exists()),
            active_profile: state.active_profile,
            locale: state.locale.unwrap_or_else(|| "en".to_string()),
            installed_count: state.installed.len(),
            enabled_count: state.installed.values().filter(|r| r.enabled).count(),
            uploads_disabled_by_mods,
            installed_mods,
            merged_pak: state.merged_pak,
            merged_assets: state.merged_assets,
            game_update,
            live_verification,
            save_dir_detected: save_dir.is_some_and(Path::exists),
            save_backups_count,
            warnings,
        })
    }

    fn restore_vanilla_internal(&self, state: &ManagerState, restore_cache: bool) -> Result<VerifyReport, String> {
        let mut cache = None;
        let vr = if restore_cache && self.vanilla_backup.exists() {
            let data = fs::read(&self.vanilla_backup)
                .map_err(|e| format!("read backup {}: {e}", self.vanilla_backup.display()))?;
            let vr = verify_bytes(&data)?;
            if !vr.verified {
                return Err(format!(
                    "Vanilla backup failed VM verification ({} issue(s))",
                    vr.issues.len()
                ));
            }
            cache = Some(data);
            vr
        } else if self.live_cache.exists() {
            Cache::open(&self.live_cache)?.verify_report()
        } else {
            empty_verify_report()
        };

        let empty = ManagerState {
            schema_version: VMOD_SCHEMA_VERSION,
            vanilla_cache_sha1: if self.vanilla_backup.exists() {
                file_sha1_hex(&self.vanilla_backup)
            } else {
                None
            },
            ..ManagerState::default()
        };
        FileEdits::run(|edits| {
            let files = state.installed.values().flat_map(|r| &r.installed_paks)
                .chain(state.merged_pak.iter());
            for name in files {
                let dir = self.paks_dir.as_ref().ok_or("paks_dir is not configured")?;
                edits.remove(&dir.join(name))?;
            }
            if let Some(data) = cache {
                edits.put(&self.live_cache, &data, true)?;
            }
            self.save_state(&empty)
        })?;
        Ok(vr)
    }

    /// Restore `live_cache` cleanly from the verified vanilla backup and remove all `_P.pak` files
    /// installed by `vholume-mod-api`.
    pub fn restore_vanilla(&self) -> Result<VerifyReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        if !self.vanilla_backup.exists() {
            return Err(format!(
                "Vanilla backup not found at {}",
                self.vanilla_backup.display()
            ));
        }
        let state = self.load_state()?;
        self.restore_vanilla_internal(&state, true)
    }
}

/// Create a rotating timestamped backup of VHOLUME's save directory (inspired by SMAPI `SaveBackup`).
/// Keeps at most `max_keep` (minimum 1) newest snapshots under `backup_root`.
pub fn backup_saves(
    save_dir: &Path,
    backup_root: &Path,
    max_keep: usize,
) -> Result<SaveBackupReport, String> {
    if !save_dir.exists() {
        return Err(format!(
            "Save directory not found at {}",
            save_dir.display()
        ));
    }
    fs::create_dir_all(backup_root)
        .map_err(|e| format!("mkdir {}: {e}", backup_root.display()))?;

    let keep = max_keep.max(1);
    let ts = unix_now();
    let mut dest = backup_root.join(format!("save_backup_{ts}"));
    let mut suffix = 1u32;
    while dest.exists() {
        dest = backup_root.join(format!("save_backup_{ts}_{suffix}"));
        suffix += 1;
    }
    fs::create_dir_all(&dest).map_err(|e| format!("mkdir {}: {e}", dest.display()))?;

    let mut files_copied = 0usize;
    let mut total_bytes = 0u64;
    copy_dir_recursive(save_dir, &dest, &mut files_copied, &mut total_bytes)?;

    // Prune oldest backups beyond `keep`
    let mut existing: Vec<PathBuf> = fs::read_dir(backup_root)
        .map_err(|e| format!("read {}: {e}", backup_root.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("save_backup_"))
        })
        .collect();
    existing.sort();

    let mut pruned = 0usize;
    while existing.len() > keep {
        let oldest = existing.remove(0);
        if fs::remove_dir_all(&oldest).is_ok() {
            pruned += 1;
        }
    }

    Ok(SaveBackupReport {
        backup_path: dest.display().to_string(),
        files_copied,
        total_bytes,
        pruned_old_backups: pruned,
        total_backups_kept: existing.len(),
    })
}

fn copy_dir_recursive(
    src: &Path,
    dst: &Path,
    files_copied: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    for entry in fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            fs::create_dir_all(&dp).map_err(|e| format!("mkdir {}: {e}", dp.display()))?;
            copy_dir_recursive(&sp, &dp, files_copied, total_bytes)?;
        } else if sp.is_file() {
            let n = fs::copy(&sp, &dp)
                .map_err(|e| format!("copy {} -> {}: {e}", sp.display(), dp.display()))?;
            *files_copied += 1;
            *total_bytes += n;
        }
    }
    Ok(())
}

/// Verify VHOLUME is not currently running before mutating game files.
pub fn ensure_game_closed() -> Result<(), String> {
    #[cfg(windows)]
    {
        for image in ["VHOLUME-Win64-Shipping.exe", "VHOLUME.exe"] {
            let out = std::process::Command::new("tasklist")
                .args(["/NH", "/FI", &format!("IMAGENAME eq {image}")])
                .output()
                .map_err(|e| format!("check running game via tasklist: {e}"))?;
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if text.contains(&image.to_ascii_lowercase()) {
                return Err(format!(
                    "VHOLUME appears to be running ({image}). Close the game before modifying mods."
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if let Ok(rd) = fs::read_dir("/proc") {
            for entry in rd.flatten() {
                let comm = entry.path().join("comm");
                if let Ok(name) = fs::read_to_string(comm) {
                    let low = name.trim().to_ascii_lowercase();
                    if low.contains("vholume") {
                        return Err(
                            "VHOLUME appears to be running. Close the game before modifying mods."
                                .into(),
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// Deterministic topological sort of installed mod records by `dependencies`
/// (with `(load_order, id)` tie-breaking) so dependencies always install before dependents.
fn topo_sort_installed_records(records: Vec<InstalledRecord>) -> Vec<InstalledRecord> {
    let mut by_id: BTreeMap<String, InstalledRecord> = BTreeMap::new();
    for r in records {
        by_id.insert(r.id.clone(), r);
    }

    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, rec) in &by_id {
        let mut deg = 0usize;
        for dep in &rec.dependencies {
            if dep.id != *id && by_id.contains_key(&dep.id) {
                deg += 1;
                dependents.entry(dep.id.clone()).or_default().push(id.clone());
            }
        }
        in_degree.insert(id.clone(), deg);
    }

    let mut ready: BTreeSet<(i32, String)> = BTreeSet::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            let lo = by_id[id].load_order;
            ready.insert((lo, id.clone()));
        }
    }

    let mut out = Vec::with_capacity(by_id.len());
    while let Some((_, id)) = ready.pop_first() {
        if let Some(rec) = by_id.remove(&id) {
            out.push(rec);
        }
        if let Some(children) = dependents.get(&id) {
            for child in children {
                if let Some(d) = in_degree.get_mut(child) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        if let Some(crec) = by_id.get(child) {
                            ready.insert((crec.load_order, child.clone()));
                        }
                    }
                }
            }
        }
    }

    // Fallback for any cyclic entries: append remaining in (load_order, id) order
    if !by_id.is_empty() {
        let mut rest: Vec<InstalledRecord> = by_id.into_values().collect();
        rest.sort_by(|a, b| a.load_order.cmp(&b.load_order).then_with(|| a.id.cmp(&b.id)));
        out.extend(rest);
    }

    out
}
