//! Cross-platform Steam library auto-discovery for VHOLUME (Steam AppID `4131730`).
//!
//! Resolution priority:
//! 1. Explicit `--cache` CLI flag or `VHOLUME_CACHE` environment variable.
//! 2. `VHOLUME_DIR` environment variable (pointing at the game install folder).
//! 3. Current directory or ancestors containing `VHOLUME/Script/PrecompiledScript.Cache`.
//! 4. All Steam libraries discovered via `libraryfolders.vdf` across Windows drives `C:`..`Z:`
//!    and Linux/Steam Deck default Steam roots.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const VHOLUME_APP_ID: &str = "4131730";
pub const VHOLUME_FOLDER_NAME: &str = "VHOLUME";
pub const REL_CACHE_PATH: &str = "VHOLUME/Script/PrecompiledScript.Cache";

#[derive(Debug, Clone)]
pub struct VholumeInstall {
    /// Game root directory (e.g. `.../steamapps/common/VHOLUME`).
    pub root: PathBuf,
    /// Live `PrecompiledScript.Cache` path read by the game.
    pub live_cache: PathBuf,
    /// Clean vanilla backup path (may not exist yet until first backup).
    pub vanilla_backup: PathBuf,
    /// Unreal `VHOLUME/Content/Paks` directory for base and `_P.pak` override archives.
    pub paks_dir: PathBuf,
    /// Primary game archive (`VHOLUME/Content/Paks/VHOLUME-Windows.pak`).
    pub base_pak: PathBuf,
    /// Directory used by `vholume-mod-api` for installed `.vmod.json` state.
    pub state_dir: PathBuf,
    /// Directory used by `vholume-mod-api` for rotating save-game backups.
    pub save_backups_dir: PathBuf,
}

impl VholumeInstall {
    pub fn from_root(root: PathBuf) -> Self {
        let live_cache = root.join("VHOLUME").join("Script").join("PrecompiledScript.Cache");
        let paks_dir = root.join("VHOLUME").join("Content").join("Paks");
        let base_pak = paks_dir.join("VHOLUME-Windows.pak");
        let state_dir = root.join("Mods").join("vholume-mod-api");
        let save_backups_dir = root.join("Mods").join("Backups").join("Saves");
        let vanilla_backup = root
            .join("Mods")
            .join("Backups")
            .join("PrecompiledScript.Cache.vanilla.bak");
        Self {
            root,
            live_cache,
            vanilla_backup,
            paks_dir,
            base_pak,
            state_dir,
            save_backups_dir,
        }
    }

    /// Best clean cache to read/compile against: prefers vanilla backup if it exists,
    /// otherwise falls back to the live `PrecompiledScript.Cache`.
    pub fn preferred_clean_cache(&self) -> PathBuf {
        if self.vanilla_backup.exists() {
            self.vanilla_backup.clone()
        } else {
            self.live_cache.clone()
        }
    }
}

/// Discover the user's VHOLUME installation automatically without hardcoded machine paths.
pub fn discover_install() -> Option<VholumeInstall> {
    // 1. Explicit VHOLUME_DIR env var
    if let Ok(dir) = env::var("VHOLUME_DIR") {
        let root = PathBuf::from(dir);
        let inst = VholumeInstall::from_root(root);
        if inst.live_cache.exists() || inst.vanilla_backup.exists() {
            return Some(inst);
        }
    }

    // 2. Infer from VHOLUME_CACHE env var if it sits inside a standard install tree
    if let Ok(cache_env) = env::var("VHOLUME_CACHE") {
        if let Some(root) = infer_root_from_cache_path(Path::new(&cache_env)) {
            return Some(VholumeInstall::from_root(root));
        }
    }

    // 3. Walk up from current working directory
    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors() {
            let candidate = anc.join("VHOLUME").join("Script").join("PrecompiledScript.Cache");
            if candidate.exists() {
                return Some(VholumeInstall::from_root(anc.to_path_buf()));
            }
        }
    }

    // 4. Scan Steam libraries from libraryfolders.vdf + common fallback folders
    for lib_root in discover_steam_libraries() {
        let game_root = lib_root.join("steamapps").join("common").join(VHOLUME_FOLDER_NAME);
        let cache = game_root.join("VHOLUME").join("Script").join("PrecompiledScript.Cache");
        if cache.exists() {
            return Some(VholumeInstall::from_root(game_root));
        }
    }

    None
}

/// Resolve the best cache path using: explicit override -> `VHOLUME_CACHE` env -> auto-discovered install.
pub fn resolve_cache_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Ok(env_p) = env::var("VHOLUME_CACHE") {
        let p = PathBuf::from(env_p);
        if p.exists() {
            return Ok(p);
        }
    }
    if let Some(inst) = discover_install() {
        let p = inst.preferred_clean_cache();
        if p.exists() {
            return Ok(p);
        }
    }
    Err(
        "Could not auto-detect VHOLUME PrecompiledScript.Cache. Pass --cache <PATH> or set VHOLUME_CACHE."
            .into(),
    )
}

/// Resolve the live `VHOLUME/Script/PrecompiledScript.Cache` path for installing/uninstalling mods.
pub fn resolve_live_cache_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Some(inst) = discover_install() {
        if inst.live_cache.exists() {
            return Ok(inst.live_cache);
        }
    }
    Err(
        "Could not auto-detect live VHOLUME PrecompiledScript.Cache. Pass --live-cache <PATH> or set VHOLUME_DIR."
            .into(),
    )
}

/// Resolve the base `VHOLUME-Windows.pak` (or an explicit `.pak` path).
pub fn resolve_pak_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Ok(env_p) = env::var("VHOLUME_PAK") {
        let p = PathBuf::from(env_p);
        if p.exists() {
            return Ok(p);
        }
    }
    if let Some(inst) = discover_install() {
        if inst.base_pak.exists() {
            return Ok(inst.base_pak);
        }
    }
    Err("Could not auto-detect VHOLUME-Windows.pak. Pass --pak <PATH> or set VHOLUME_PAK.".into())
}

/// Auto-detect VHOLUME's local save-game directory (`%LOCALAPPDATA%\VHOLUME\Saved\SaveGames` on Windows,
/// or Proton `compatdata/4131730` on Linux/Steam Deck). Overridable via `VHOLUME_SAVE_DIR`.
pub fn discover_save_dir() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("VHOLUME_SAVE_DIR") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return Some(p);
        }
    }

    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let p = PathBuf::from(local)
                .join("VHOLUME")
                .join("Saved")
                .join("SaveGames");
            if p.exists() {
                return Some(p);
            }
        }
    }

    #[cfg(not(windows))]
    {
        for lib in discover_steam_libraries() {
            let p = lib
                .join("steamapps")
                .join("compatdata")
                .join(VHOLUME_APP_ID)
                .join("pfx")
                .join("drive_c")
                .join("users")
                .join("steamuser")
                .join("AppData")
                .join("Local")
                .join("VHOLUME")
                .join("Saved")
                .join("SaveGames");
            if p.exists() {
                return Some(p);
            }
        }
    }

    None
}

/// Redact local OS username segments in paths before sharing diagnostic bundles publicly.
pub fn redact_path_for_diagnostics(path: &Path) -> String {
    let mut s = path.display().to_string();
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(home) = env::var(var) {
            if !home.is_empty() && s.starts_with(&home) {
                s = format!("~{}", &s[home.len()..]);
            }
        }
    }
    for var in ["USERNAME", "USER"] {
        if let Ok(user) = env::var(var) {
            if !user.is_empty() {
                s = s.replace(&format!("\\{user}\\"), "\\<USER>\\");
                s = s.replace(&format!("/{user}/"), "/<USER>/");
            }
        }
    }
    s
}

/// Parse Valve's `libraryfolders.vdf` text and extract all library root paths.
/// Works identically on Windows (`\\` escaped paths) and Linux/Steam Deck.
pub fn parse_steam_library_vdf(vdf: &str) -> Vec<PathBuf> {
    let mut libs = Vec::new();
    for line in vdf.lines() {
        let tokens = extract_quoted_tokens(line);
        let mut i = 0usize;
        while i + 1 < tokens.len() {
            if tokens[i].eq_ignore_ascii_case("path") {
                let unescaped = tokens[i + 1].replace("\\\\", "\\");
                if !unescaped.is_empty() {
                    let p = PathBuf::from(unescaped);
                    if !libs.contains(&p) {
                        libs.push(p);
                    }
                }
                i += 2;
            } else {
                i += 1;
            }
        }
    }
    libs
}

fn extract_quoted_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            let mut buf = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    buf.push('"');
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    break;
                }
                buf.push(bytes[i] as char);
                i += 1;
            }
            if i >= start {
                out.push(buf);
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

fn infer_root_from_cache_path(cache_path: &Path) -> Option<PathBuf> {
    for anc in cache_path.ancestors() {
        if anc
            .join("VHOLUME")
            .join("Script")
            .join("PrecompiledScript.Cache")
            .exists()
        {
            return Some(anc.to_path_buf());
        }
    }
    None
}

fn discover_steam_libraries() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut vdf_paths: Vec<PathBuf> = Vec::new();

    #[cfg(windows)]
    {
        for letter in b'C'..=b'Z' {
            let drive = format!("{}:\\", letter as char);
            let dp = Path::new(&drive);
            if !dp.exists() {
                continue;
            }
            let candidates = [
                dp.join("Program Files (x86)").join("Steam"),
                dp.join("Program Files").join("Steam"),
                dp.join("Steam"),
                dp.join("SteamLibrary").join("Steam"),
                dp.join("SteamLibrary"),
                dp.join("Games").join("Steam"),
                dp.join("Games").join("SteamLibrary"),
            ];
            for c in candidates {
                if c.exists() {
                    let vdf = c.join("steamapps").join("libraryfolders.vdf");
                    if vdf.exists() && !vdf_paths.contains(&vdf) {
                        vdf_paths.push(vdf);
                    }
                    if !roots.contains(&c) {
                        roots.push(c);
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(home) = env::var("HOME") {
            let h = PathBuf::from(home);
            for rel in [".steam/steam", ".local/share/Steam", ".var/app/com.valvesoftware.Steam/.local/share/Steam"] {
                let c = h.join(rel);
                if c.exists() {
                    let vdf = c.join("steamapps").join("libraryfolders.vdf");
                    if vdf.exists() && !vdf_paths.contains(&vdf) {
                        vdf_paths.push(vdf);
                    }
                    if !roots.contains(&c) {
                        roots.push(c);
                    }
                }
            }
        }
    }

    for vdf in vdf_paths {
        if let Ok(text) = fs::read_to_string(&vdf) {
            for lib in parse_steam_library_vdf(&text) {
                if !roots.contains(&lib) {
                    roots.push(lib);
                }
            }
        }
    }

    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_steam_library_vdf_windows_and_linux() {
        let sample = r#"
"libraryfolders"
{
	"0"
	{
		"path"		"C:\\Program Files (x86)\\Steam"
		"label"		""
		"apps"
		{
			"228980"		"12345"
		}
	}
	"1"
	{
		"path"		"D:\\SteamLibrary\\Steam"
		"apps"
		{
			"4131730"		"987654"
		}
	}
	"2"
	{
		"path"		"/home/deck/.local/share/Steam"
	}
}
"#;
        let libs = parse_steam_library_vdf(sample);
        assert_eq!(libs.len(), 3);
        assert_eq!(libs[0], PathBuf::from(r"C:\Program Files (x86)\Steam"));
        assert_eq!(libs[1], PathBuf::from(r"D:\SteamLibrary\Steam"));
        assert_eq!(libs[2], PathBuf::from("/home/deck/.local/share/Steam"));
    }
}
