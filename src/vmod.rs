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
//! By default (`uploads_off = true`), every bytecode mod automatically disables official
//! leaderboard and speedrun uploads using ref-counted shared sites so modded runs never pollute
//! official rankings.

use crate::builder::{
    apply_sites_in_memory, check_mod_overlaps_against_map, revert_sites_in_memory, BuiltMod,
    ModBuilder, ModRecipe, ModSpec,
};
use crate::cache::{decode_hex, find_all, verify_bytes, Cache, VerifyReport};
use crate::pak::{decode_base64, normalize_pak_path, PakArchive, PakBuilder, DEFAULT_MOUNT_POINT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const VMOD_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    VMOD_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

fn default_one() -> usize {
    1
}

fn default_mount_point() -> String {
    DEFAULT_MOUNT_POINT.into()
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
        let filename = self.output_filename()?;
        let mut builder = PakBuilder::new().mount_point(self.mount_point.clone());

        for asset in &self.assets {
            let mut data = if let Some(ref src) = asset.source_path {
                let pak = base_pak.ok_or_else(|| {
                    format!(
                        "pak_patch '{}' references '{}' from VHOLUME-Windows.pak, but base pak was not found",
                        self.pak_name, src
                    )
                })?;
                pak.read_entry(src)?
            } else if let Some(ref b64) = asset.base64_data {
                decode_base64(b64)?
            } else if let Some(ref txt) = asset.text_data {
                txt.as_bytes().to_vec()
            } else {
                return Err(format!(
                    "pak asset in '{}' must specify source_path, text_data, or base64_data",
                    self.pak_name
                ));
            };

            for rep in &asset.replacements {
                data = apply_pak_byte_patch(&data, rep)?;
            }

            let target = asset
                .target_path
                .as_deref()
                .or(asset.source_path.as_deref())
                .ok_or_else(|| {
                    format!(
                        "pak asset in '{}' must specify target_path when source_path is omitted",
                        self.pak_name
                    )
                })?;
            builder.add_file(normalize_pak_path(target), data);
        }

        let bytes = builder.build_bytes()?;
        Ok((filename, bytes, self.assets.len()))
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
            schema_version: VMOD_SCHEMA_VERSION,
            id: id.into(),
            name: built.spec.name.clone(),
            version: version.into(),
            author: author.into(),
            description: description.into(),
            game_version_hint: None,
            uploads_off,
            recipe: None,
            compiled: Some(built.spec.clone()),
            pak_patches: Vec::new(),
        }
    }

    /// Compile and verify the bytecode portion of this `.vmod.json` against a clean vanilla cache.
    pub fn resolve_and_verify(&self, clean_cache: &Cache) -> Result<BuiltMod, String> {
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

    /// Resolve and verify BOTH bytecode (`recipe`/`compiled`) AND `pak_patches`.
    pub fn resolve_full(
        &self,
        clean_cache: Option<&Cache>,
        base_pak: Option<&PakArchive>,
    ) -> Result<ResolvedVmod, String> {
        if self.recipe.is_none() && self.compiled.is_none() && self.pak_patches.is_empty() {
            return Err(format!(
                "vmod '{}' must contain at least one of 'recipe', 'compiled', or 'pak_patches'",
                self.id
            ));
        }

        let built_cache_mod = if self.recipe.is_some() || self.compiled.is_some() {
            let cache = clean_cache
                .ok_or_else(|| format!("vmod '{}' requires PrecompiledScript.Cache", self.id))?;
            Some(self.resolve_and_verify(cache)?)
        } else {
            None
        };

        let mut built_paks = Vec::new();
        for pp in &self.pak_patches {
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
    pub spec: ModSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_paks: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManagerState {
    pub schema_version: u32,
    pub installed: BTreeMap<String, InstalledRecord>,
}

/// Safe atomic mod manager for installing/uninstalling `.vmod.json` packages (both AngelScript
/// bytecode mods and `_P.pak` override archives) with running-game check, exclusive write lock,
/// clean vanilla backup, pre-write snapshot, multi-file rollback & full VM verification.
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
                installed: BTreeMap::new(),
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
        fs::write(&self.state_file, text)
            .map_err(|e| format!("write state {}: {e}", self.state_file.display()))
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
        fs::write(&self.vanilla_backup, &data)
            .map_err(|e| format!("write backup {}: {e}", self.vanilla_backup.display()))?;
        Ok(true)
    }

    /// Install a `.vmod.json` package (bytecode sites, `_P.pak` overrides, or both).
    pub fn install(&self, pkg: &VmodPackage) -> Result<InstallReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        let mut state = self.load_state()?;
        if state.installed.contains_key(&pkg.id) {
            return Err(format!(
                "Mod '{}' is already installed. Uninstall it first to upgrade or reinstall.",
                pkg.id
            ));
        }

        let needs_cache = pkg.recipe.is_some() || pkg.compiled.is_some();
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

        let needs_base_pak = pkg
            .pak_patches
            .iter()
            .any(|p| p.assets.iter().any(|a| a.source_path.is_some()));
        let base_pak_arc = if needs_base_pak {
            let bp = self
                .base_pak
                .as_ref()
                .filter(|p| p.exists())
                .ok_or("Mod references VHOLUME-Windows.pak assets, but base pak was not found")?;
            Some(PakArchive::open(bp)?)
        } else {
            None
        };

        let resolved = pkg.resolve_full(clean_cache.as_ref(), base_pak_arc.as_ref())?;

        // Check pak filename collisions against already-installed vmods
        for (fname, _, _) in &resolved.built_paks {
            for other in state.installed.values() {
                if other
                    .installed_paks
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(fname))
                {
                    return Err(format!(
                        "Cannot install '{}': pak '{}' conflicts with already-installed mod '{}'",
                        pkg.id, fname, other.id
                    ));
                }
            }
        }

        let (spec, vr, pending_cache_write, prev_live_bytes) = if let Some(built) = resolved.built_cache_mod {
            let cache_ref = clean_cache.as_ref().unwrap();
            let existing_map: BTreeMap<String, ModSpec> = state
                .installed
                .iter()
                .filter(|(_, r)| !r.spec.sites.is_empty())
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
            let patched = apply_sites_in_memory(&live_bytes, &built.spec.sites)?;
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
            };
            (
                ModSpec {
                    name: pkg.name.clone(),
                    sites: Vec::new(),
                    after_install: Vec::new(),
                    after_uninstall: Vec::new(),
                },
                vr,
                None,
                None,
            )
        };

        // Transactional multi-file commit: stage `_P.pak` files first, then commit cache; roll back on error.
        let mut paks_installed = Vec::new();
        let mut installed_pak_names = Vec::new();
        let mut written_pak_paths: Vec<PathBuf> = Vec::new();

        let commit_result: Result<(), String> = (|| {
            if !resolved.built_paks.is_empty() {
                let pdir = self
                    .paks_dir
                    .as_ref()
                    .ok_or("Mod contains pak_patches, but paks_dir is not configured")?;
                fs::create_dir_all(pdir).map_err(|e| format!("mkdir {}: {e}", pdir.display()))?;
                for (fname, bytes, count) in resolved.built_paks {
                    let target = pdir.join(&fname);
                    let tmp = target.with_extension("pak.tmp");
                    fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
                    fs::rename(&tmp, &target)
                        .map_err(|e| format!("atomic rename {}: {e}", target.display()))?;
                    written_pak_paths.push(target);
                    paks_installed.push(BuiltPakSummary {
                        filename: fname.clone(),
                        size_bytes: bytes.len(),
                        asset_count: count,
                    });
                    installed_pak_names.push(fname);
                }
            }
            if let Some(ref patched) = pending_cache_write {
                if let Some(ref prev) = prev_live_bytes {
                    self.save_last_snapshot(prev);
                }
                atomic_write(&self.live_cache, patched)?;
            }
            Ok(())
        })();

        if let Err(err) = commit_result {
            for p in written_pak_paths.iter().rev() {
                let _ = fs::remove_file(p);
            }
            return Err(format!("Install rolled back cleanly: {err}"));
        }

        let sites_applied = spec.sites.len();
        state.schema_version = VMOD_SCHEMA_VERSION;
        state.installed.insert(
            pkg.id.clone(),
            InstalledRecord {
                id: pkg.id.clone(),
                name: spec.name.clone(),
                version: pkg.version.clone(),
                author: pkg.author.clone(),
                description: pkg.description.clone(),
                uploads_off: pkg.uploads_off && sites_applied > 0,
                spec,
                installed_paks: installed_pak_names,
            },
        );
        self.save_state(&state)?;

        Ok(InstallReport {
            id: pkg.id.clone(),
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            sites_applied,
            paks_installed,
            uploads_off: pkg.uploads_off,
            backup_created,
            verification: vr,
        })
    }

    /// Uninstall a previously installed `.vmod.json` mod (reverts bytecode sites & deletes owned `_P.pak` files).
    pub fn uninstall(&self, id_or_name: &str) -> Result<UninstallReport, String> {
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
        let removed = state.installed.remove(&key).unwrap();

        let shared_still_needed: std::collections::HashSet<String> = state
            .installed
            .values()
            .flat_map(|r| r.spec.sites.iter())
            .filter(|s| s.shared)
            .map(|s| s.name.clone())
            .collect();

        let sites_to_revert: Vec<_> = removed
            .spec
            .sites
            .iter()
            .filter(|s| !s.shared || !shared_still_needed.contains(&s.name))
            .cloned()
            .collect();

        let (vr, prev_live_for_rollback) = if !sites_to_revert.is_empty() {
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
            self.save_last_snapshot(&live_bytes);
            atomic_write(&self.live_cache, &reverted)?;
            (vr, Some(live_bytes))
        } else if self.live_cache.exists() {
            (Cache::open(&self.live_cache)?.verify_report(), None)
        } else {
            (
                VerifyReport {
                    size_bytes: 0,
                    modules: 0,
                    classes: 0,
                    functions: 0,
                    complete: 0,
                    instructions: 0,
                    verified: true,
                    issues: Vec::new(),
                },
                None,
            )
        };

        let mut paks_removed = Vec::new();
        let mut removed_pak_backups: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        if let Some(ref pdir) = self.paks_dir {
            for fname in &removed.installed_paks {
                let p = pdir.join(fname);
                if p.exists() {
                    let backup_bytes = fs::read(&p).unwrap_or_default();
                    if let Err(e) = fs::remove_file(&p) {
                        for (bp, data) in removed_pak_backups.iter().rev() {
                            let _ = fs::write(bp, data);
                        }
                        if let Some(ref prev) = prev_live_for_rollback {
                            let _ = atomic_write(&self.live_cache, prev);
                        }
                        return Err(format!("Uninstall rolled back cleanly (remove {}): {e}", p.display()));
                    }
                    removed_pak_backups.push((p, backup_bytes));
                    paks_removed.push(fname.clone());
                }
            }
        }

        self.save_state(&state)?;

        Ok(UninstallReport {
            id: removed.id,
            name: removed.name,
            paks_removed,
            remaining_mods: state.installed.len(),
            uploads_still_disabled: !shared_still_needed.is_empty(),
            verification: vr,
        })
    }

    /// Restore `live_cache` cleanly from the verified vanilla backup and remove all `_P.pak` files
    /// installed by `vholume-mod-api`.
    pub fn restore_vanilla(&self) -> Result<VerifyReport, String> {
        if self.check_game_running {
            ensure_game_closed()?;
        }
        let _lock = self.acquire_write_lock()?;
        let state = self.load_state()?;
        if let Some(ref pdir) = self.paks_dir {
            for rec in state.installed.values() {
                for fname in &rec.installed_paks {
                    let p = pdir.join(fname);
                    if p.exists() {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        }

        let vr = if self.vanilla_backup.exists() {
            let data = fs::read(&self.vanilla_backup)
                .map_err(|e| format!("read backup {}: {e}", self.vanilla_backup.display()))?;
            let vr = verify_bytes(&data)?;
            if !vr.verified {
                return Err(format!(
                    "Vanilla backup failed VM verification ({} issue(s))",
                    vr.issues.len()
                ));
            }
            atomic_write(&self.live_cache, &data)?;
            vr
        } else {
            return Err(format!(
                "Vanilla backup not found at {}",
                self.vanilla_backup.display()
            ));
        };

        let empty = ManagerState {
            schema_version: VMOD_SCHEMA_VERSION,
            installed: BTreeMap::new(),
        };
        self.save_state(&empty)?;
        Ok(vr)
    }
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

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("Cache.tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("write tmp {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("atomic rename {}: {e}", path.display()))?;
    Ok(())
}
