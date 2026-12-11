//! Portable open-source `.vmod.json` mod package format and safe atomic installer/uninstaller.
//!
//! `.vmod.json` files can be shared publicly on GitHub/Thunderstore/Nexus without distributing
//! any copyrighted game assets. They contain either:
//! - A declarative `recipe` (recommended: auto-compiles cleanly against any compatible game update), or
//! - A `compiled` `ModSpec` (for advanced Rust SDK mods built with custom VM closures).
//!
//! By default (`uploads_off = true`), every installed mod automatically disables official
//! leaderboard and speedrun uploads using ref-counted shared sites so modded runs never pollute
//! official rankings.

use crate::builder::{
    apply_sites_in_memory, check_mod_overlaps_against_map, revert_sites_in_memory, BuiltMod,
    ModBuilder, ModRecipe, ModSpec,
};
use crate::cache::{verify_bytes, Cache, VerifyReport};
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
    /// Declarative recipe compiled dynamically against the user's local cache (recommended).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<ModRecipe>,
    /// Pre-compiled `ModSpec` sites (for Rust SDK closure mods).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiled: Option<ModSpec>,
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
        }
    }

    /// Compile/verify this `.vmod.json` against a clean vanilla cache.
    pub fn resolve_and_verify(&self, clean_cache: &Cache) -> Result<BuiltMod, String> {
        if let Some(mut rec) = self.recipe.clone() {
            if rec.name.is_empty() {
                rec.name = self.name.clone();
            }
            // Respect package-level uploads_off guardrail (enabled if either requests it)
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
            "vmod '{}' must contain either 'recipe' or 'compiled'",
            self.id
        ))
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
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManagerState {
    pub schema_version: u32,
    pub installed: BTreeMap<String, InstalledRecord>,
}

/// Safe atomic mod manager for installing/uninstalling `.vmod.json` packages with automatic
/// clean vanilla backup, conflict checking, ref-counted `UploadsOff`, and full VM verification.
pub struct ModManager {
    pub live_cache: PathBuf,
    pub vanilla_backup: PathBuf,
    pub state_file: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallReport {
    pub id: String,
    pub name: String,
    pub version: String,
    pub sites_applied: usize,
    pub uploads_off: bool,
    pub backup_created: bool,
    pub verification: VerifyReport,
}

#[derive(Debug, Clone, Serialize)]
pub struct UninstallReport {
    pub id: String,
    pub name: String,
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
    /// Returns `true` if a new backup was created.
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

    /// Install a `.vmod.json` package onto `live_cache` with full conflict checking & VM verification.
    pub fn install(&self, pkg: &VmodPackage) -> Result<InstallReport, String> {
        let backup_created = self.ensure_vanilla_backup()?;
        let clean_cache = Cache::open(&self.vanilla_backup)?;
        let built = pkg.resolve_and_verify(&clean_cache)?;

        let mut state = self.load_state()?;
        if state.installed.contains_key(&pkg.id) {
            return Err(format!(
                "Mod '{}' is already installed. Uninstall it first to upgrade or reinstall.",
                pkg.id
            ));
        }

        // Check byte-level overlap against all already-installed vmods (shared sites allowed)
        let existing_map: BTreeMap<String, ModSpec> = state
            .installed
            .iter()
            .map(|(k, rec)| (k.clone(), rec.spec.clone()))
            .collect();
        let conflicts = check_mod_overlaps_against_map(&clean_cache, &built.spec, &existing_map);
        if !conflicts.is_empty() {
            return Err(format!(
                "Cannot install '{}': conflicts with installed mod(s):\n  - {}",
                pkg.id,
                conflicts.join("\n  - ")
            ));
        }

        // Apply onto live cache in memory and verify all 2,935 functions before touching disk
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

        atomic_write(&self.live_cache, &patched)?;
        state.schema_version = VMOD_SCHEMA_VERSION;
        state.installed.insert(
            pkg.id.clone(),
            InstalledRecord {
                id: pkg.id.clone(),
                name: built.spec.name.clone(),
                version: pkg.version.clone(),
                author: pkg.author.clone(),
                description: pkg.description.clone(),
                uploads_off: pkg.uploads_off,
                spec: built.spec.clone(),
            },
        );
        self.save_state(&state)?;

        Ok(InstallReport {
            id: pkg.id.clone(),
            name: built.spec.name,
            version: pkg.version.clone(),
            sites_applied: built.spec.sites.len(),
            uploads_off: pkg.uploads_off,
            backup_created,
            verification: vr,
        })
    }

    /// Uninstall a previously installed `.vmod.json` mod by `id` (or `name`), keeping shared
    /// `UploadsOff` guards active as long as any remaining installed mod requires them.
    pub fn uninstall(&self, id_or_name: &str) -> Result<UninstallReport, String> {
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

        // Check whether any remaining mod still owns each shared site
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

        atomic_write(&self.live_cache, &reverted)?;
        self.save_state(&state)?;

        Ok(UninstallReport {
            id: removed.id,
            name: removed.name,
            remaining_mods: state.installed.len(),
            uploads_still_disabled: !shared_still_needed.is_empty(),
            verification: vr,
        })
    }

    /// Restore `live_cache` cleanly from the verified vanilla backup and clear `.vmod.json` state.
    pub fn restore_vanilla(&self) -> Result<VerifyReport, String> {
        if !self.vanilla_backup.exists() {
            return Err(format!(
                "Vanilla backup not found at {}",
                self.vanilla_backup.display()
            ));
        }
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
        let empty = ManagerState {
            schema_version: VMOD_SCHEMA_VERSION,
            installed: BTreeMap::new(),
        };
        self.save_state(&empty)?;
        Ok(vr)
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("Cache.tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("write tmp {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("atomic rename {}: {e}", path.display()))?;
    Ok(())
}
