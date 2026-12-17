#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use vholume_mod_sdk::{
    backup_saves, diff_caches, discover_install, discover_save_dir, inspect_save_file, list_saves,
    port_catalog, resolve_cache_path, resolve_pak_path, serve_http, Cache, ModBuilder, ModManager,
    ModRecipe, PakArchive, PakBuilder, VmodPackage, DEFAULT_MOUNT_POINT,
};

#[derive(Parser)]
#[command(
    name = "vholume-mod-api",
    version,
    about = "Open-source VHOLUME Mod Creation API Server, Web Manager, UE5.4 .pak Modding Engine, Portable .vmod.json Manager & CLI (Zero-Unsafe Rust)"
)]
struct Cli {
    /// Path to clean vanilla PrecompiledScript.Cache (auto-detected via Steam libraryfolders.vdf or VHOLUME_CACHE)
    #[arg(long, global = true)]
    cache: Option<PathBuf>,

    /// Optional JSON catalog file for custom conflict checking & registration
    #[arg(long, global = true)]
    catalog: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Auto-detect VHOLUME Steam installation paths (cache, backups, Paks, SaveGames)
    Detect,
    /// Start CSRF-protected local HTTP/1.1 JSON REST API server + embedded Web UI (default http://127.0.0.1:7780)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(short, long, default_value_t = 7780)]
        port: u16,
    },
    /// Inspect and VM-verify PrecompiledScript.Cache
    Info,
    /// Generate a redacted, shareable troubleshooting & health report (cache, mods, conflicts, updates)
    Doctor,
    /// List constructor-only unused fields on a class (safe mod state slots)
    UnusedFields {
        #[arg(default_value = "ANewParkourCharacter")]
        class: String,
    },
    /// Disassemble an AngelScript function with resolved symbols
    Disasm {
        func: String,
        #[arg(long, default_value_t = 0)]
        start: usize,
        #[arg(long)]
        end: Option<usize>,
    },
    /// Find AngelScript cross-references (calls, globals/strings, @StaticNames, class fields) across all functions
    Xrefs {
        query: String,
        #[arg(short, long, default_value_t = 100)]
        limit: usize,
    },
    /// Search all functions for f64/i32 bytecode constants (returns exact occurrence index for const_patches)
    FindConst {
        value: String,
        #[arg(long, default_value = "f64")]
        kind: String,
        #[arg(long, default_value_t = 1e-6)]
        tolerance: f64,
        #[arg(short, long, default_value_t = 100)]
        limit: usize,
    },
    /// Inspect VHOLUME UE 5.4 GVAS (.sav) save-game files
    Save {
        #[command(subcommand)]
        action: SaveCmd,
    },
    /// View or set the active i18n locale tag (e.g. en, es, fr, ja) for {{i18n.*}} mod localization
    Locale {
        #[command(subcommand)]
        action: LocaleCmd,
    },
    /// Unreal Engine 5.4 `.pak` inspection, extraction, verification, and `_P.pak` packing
    Pak {
        #[command(subcommand)]
        action: PakCmd,
    },
    /// View or update persistent per-mod config values and rebindable keybinds (hot-recompiles automatically)
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Save, list, switch, or delete named mod profiles (including built-in 'vanilla')
    Profile {
        #[command(subcommand)]
        action: ProfileCmd,
    },
    /// Recompile and auto-port all installed mods against the current/updated cache (quarantines incompatible mods)
    Reapply {
        /// Skip the running-game safety check (not recommended while VHOLUME is open)
        #[arg(long)]
        force: bool,
    },
    /// Create a rotating timestamped backup of VHOLUME's SaveGames directory
    BackupSaves {
        /// Maximum number of save snapshots to keep (oldest are pruned automatically)
        #[arg(long, default_value_t = 10)]
        max_keep: usize,
    },
    /// Build, VM-verify, and optionally export/register/apply a mod from a declarative JSON recipe
    Build {
        recipe: PathBuf,
        /// Write compiled ModSpec JSON to file
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Export a shareable portable .vmod.json package to file
        #[arg(long)]
        export_vmod: Option<PathBuf>,
        /// Author name when exporting .vmod.json
        #[arg(long, default_value = "community")]
        author: String,
        /// Version string when exporting .vmod.json
        #[arg(long, default_value = "1.0.0")]
        mod_version: String,
        /// Register the built mod into the optional --catalog JSON file
        #[arg(long)]
        register: bool,
        /// Atomically apply the built mod onto the live PrecompiledScript.Cache
        #[arg(long)]
        apply_live: Option<PathBuf>,
    },
    /// Verify a portable .vmod.json package (bytecode and/or pak_patches) without modifying game files
    VerifyVmod { vmod: PathBuf },
    /// Simulate installing a .vmod.json against the current mod stack (checks dependencies, conflicts, shared pak merges & VM verification)
    Plan { vmod: PathBuf },
    /// Safely install a portable .vmod.json package (bytecode and/or _P.pak) onto VHOLUME
    Install {
        vmod: PathBuf,
        /// Skip the running-game safety check (not recommended while VHOLUME is open)
        #[arg(long)]
        force: bool,
    },
    /// Enable a disabled mod (recompiles with saved config/keybinds & updates merged _P.pak)
    Enable {
        id_or_name: String,
        #[arg(long)]
        force: bool,
    },
    /// Temporarily disable an installed mod without uninstalling it or losing its config/keybinds
    Disable {
        id_or_name: String,
        #[arg(long)]
        force: bool,
    },
    /// Uninstall a previously installed .vmod.json mod by id or name (reverts cache & deletes owned _P.pak)
    Uninstall {
        id_or_name: String,
        /// Skip the running-game safety check (not recommended while VHOLUME is open)
        #[arg(long)]
        force: bool,
    },
    /// List installed .vmod.json mods (cache + _P.pak + merged assets) and verify live cache integrity
    List,
    /// Restore VHOLUME PrecompiledScript.Cache from vanilla backup and remove managed _P.pak files
    RestoreVanilla {
        /// Skip the running-game safety check (not recommended while VHOLUME is open)
        #[arg(long)]
        force: bool,
    },
    /// Diff two PrecompiledScript.Cache builds (changed functions & shifted class property offsets)
    Diff { old_cache: PathBuf, new_cache: PathBuf },
    /// Automatically port a JSON mod catalog from an old cache build to a new cache build
    PortCatalog {
        old_cache: PathBuf,
        new_cache: PathBuf,
        catalog_file: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum SaveCmd {
    /// List all .sav files in VHOLUME's SaveGames directory with decoded GVAS summaries
    List,
    /// Inspect a UE 5.4 GVAS .sav file (filename inside SaveGames or explicit path)
    Inspect { file: PathBuf },
}

#[derive(Subcommand)]
enum LocaleCmd {
    /// Show the currently active localization tag (default: en)
    Get,
    /// Set the active localization tag (e.g. en, es, ja) and hot-reapply installed mods
    Set {
        locale: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print schema, saved overrides, and effective values/keybinds for an installed mod
    Get { id: String },
    /// Set a typed config option (JSON literal: 0.65, 42, true, "text") and hot-recompile
    Set {
        id: String,
        key: String,
        value: String,
        #[arg(long)]
        force: bool,
    },
    /// Rebind a declared mod keybind (e.g. F1, F6, LeftShift) and hot-recompile
    SetKeybind {
        id: String,
        keybind_id: String,
        key_name: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// List saved mod profiles and show the active profile
    List,
    /// Save the currently installed mod stack and user configs as a named profile
    Save { name: String },
    /// Atomically switch active mods to a saved profile (or built-in 'vanilla')
    Switch {
        name: String,
        #[arg(long)]
        force: bool,
    },
    /// Delete a saved mod profile
    Delete { name: String },
}

#[derive(Subcommand)]
enum PakCmd {
    /// Print `.pak` metadata, compression methods, entry count, and index SHA-1 validity
    Info {
        /// Path to `.pak` file (defaults to auto-detected VHOLUME-Windows.pak)
        pak: Option<PathBuf>,
    },
    /// List/search assets inside a `.pak` archive
    List {
        /// Path to `.pak` file (defaults to auto-detected VHOLUME-Windows.pak)
        pak: Option<PathBuf>,
        /// Case-insensitive substring filter
        #[arg(short, long)]
        filter: Option<String>,
        /// Maximum entries to return
        #[arg(short, long, default_value_t = 100)]
        limit: usize,
    },
    /// Extract (and decompress Oodle/Zlib) a single asset from a `.pak` to disk
    Extract {
        /// Asset path inside the pak (e.g. VHOLUME/Content/Blueprints/BP_Example.uasset)
        asset: String,
        /// Destination file path on disk
        #[arg(short, long)]
        out: PathBuf,
        /// Path to `.pak` file (defaults to auto-detected VHOLUME-Windows.pak)
        #[arg(long)]
        pak: Option<PathBuf>,
    },
    /// Pack a directory or single file into a valid UE 5.4 `_P.pak` override archive
    Pack {
        /// Input directory or file on disk
        input: PathBuf,
        /// Output `_P.pak` file path
        #[arg(short, long)]
        out: PathBuf,
        /// Optional path prefix inside the pak (e.g. VHOLUME/Content/...)
        #[arg(long, default_value = "")]
        prefix: String,
        /// Pak mount point (default `../../../`)
        #[arg(long, default_value = DEFAULT_MOUNT_POINT)]
        mount: String,
    },
    /// Verify a `.pak` archive's index SHA-1 hashes and structure
    Verify { pak: PathBuf },
}

fn build_manager(cli_cache: Option<&PathBuf>) -> Result<ModManager, String> {
    let inst = discover_install().ok_or_else(|| {
        "Could not auto-detect VHOLUME Steam installation. Set VHOLUME_DIR to your VHOLUME folder."
            .to_string()
    })?;
    let backup = match cli_cache {
        Some(p) if p.exists() && p != &inst.live_cache => p.clone(),
        _ => inst.vanilla_backup,
    };
    let base_pak = if inst.base_pak.exists() {
        Some(inst.base_pak)
    } else {
        None
    };
    Ok(ModManager::new(inst.live_cache, backup, inst.state_dir)
        .with_paks(inst.paks_dir, base_pak))
}

fn parse_cli_config_value(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

fn run_pak_cmd(action: PakCmd) -> Result<(), String> {
    match action {
        PakCmd::Info { pak } => {
            let p = resolve_pak_path(pak)?;
            let arc = PakArchive::open(&p)?;
            println!("{}", serde_json::to_string_pretty(&arc.info()).unwrap());
            Ok(())
        }
        PakCmd::List { pak, filter, limit } => {
            let p = resolve_pak_path(pak)?;
            let arc = PakArchive::open(&p)?;
            let all_matched = arc.list(filter.as_deref(), None);
            let total = all_matched.len();
            let items: Vec<_> = all_matched.into_iter().take(limit).collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "pak": p,
                    "total_entries": arc.entries().len(),
                    "matched": total,
                    "returned": items.len(),
                    "entries": items,
                }))
                .unwrap()
            );
            Ok(())
        }
        PakCmd::Extract { asset, out, pak } => {
            let p = resolve_pak_path(pak)?;
            let arc = PakArchive::open(&p)?;
            let written = arc.extract_to(&asset, &out)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "pak": p,
                    "asset": asset,
                    "out": out,
                    "bytes_written": written,
                }))
                .unwrap()
            );
            Ok(())
        }
        PakCmd::Pack {
            input,
            out,
            prefix,
            mount,
        } => {
            let mut builder = PakBuilder::new().mount_point(mount);
            if input.is_dir() {
                builder.add_directory(&input, &prefix)?;
            } else if input.is_file() {
                let fname = input
                    .file_name()
                    .ok_or("invalid input filename")?
                    .to_string_lossy();
                let pak_path = if prefix.is_empty() {
                    fname.into_owned()
                } else {
                    format!("{}/{}", prefix.trim_end_matches('/'), fname)
                };
                builder.add_disk_file(pak_path, &input)?;
            } else {
                return Err(format!("input path does not exist: {}", input.display()));
            }
            let report = builder.write_to(&out)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        PakCmd::Verify { pak } => {
            let arc = PakArchive::open(&pak)?;
            let info = arc.info();
            if !info.index_hash_valid {
                return Err(format!("pak index SHA-1 mismatch in {}", pak.display()));
            }
            println!("{}", serde_json::to_string_pretty(&info).unwrap());
            Ok(())
        }
    }
}

fn run_config_cmd(action: ConfigCmd, cli_cache: Option<&PathBuf>) -> Result<(), String> {
    match action {
        ConfigCmd::Get { id } => {
            let mgr = build_manager(cli_cache)?;
            let state = mgr.load_state()?;
            let rec = state
                .installed
                .get(&id)
                .ok_or_else(|| format!("Installed mod '{id}' not found"))?;
            let overrides = mgr.load_user_config(&id)?;
            let effective = rec
                .package
                .as_ref()
                .map(|p| p.effective_config(Some(&overrides)))
                .transpose()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "id": id,
                    "schema_config": rec.package.as_ref().map(|p| &p.config),
                    "schema_keybinds": rec.package.as_ref().map(|p| &p.keybinds),
                    "overrides": overrides,
                    "effective": effective,
                }))
                .unwrap()
            );
            Ok(())
        }
        ConfigCmd::Set {
            id,
            key,
            value,
            force,
        } => {
            let mgr = build_manager(cli_cache)?.with_game_running_check(!force);
            let parsed = parse_cli_config_value(&value);
            let rep = mgr.set_mod_config_value(&id, &key, parsed)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        ConfigCmd::SetKeybind {
            id,
            keybind_id,
            key_name,
            force,
        } => {
            let mgr = build_manager(cli_cache)?.with_game_running_check(!force);
            let rep = mgr.set_mod_keybind(&id, &keybind_id, &key_name)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
    }
}

fn run_profile_cmd(action: ProfileCmd, cli_cache: Option<&PathBuf>) -> Result<(), String> {
    match action {
        ProfileCmd::List => {
            let mgr = build_manager(cli_cache)?;
            let st = mgr.load_state()?;
            let profiles = mgr.list_profiles()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "active_profile": st.active_profile,
                    "profiles": profiles,
                }))
                .unwrap()
            );
            Ok(())
        }
        ProfileCmd::Save { name } => {
            let mgr = build_manager(cli_cache)?;
            let rep = mgr.save_profile(&name)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        ProfileCmd::Switch { name, force } => {
            let mgr = build_manager(cli_cache)?.with_game_running_check(!force);
            let rep = mgr.switch_profile(&name)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        ProfileCmd::Delete { name } => {
            let mgr = build_manager(cli_cache)?;
            mgr.delete_profile(&name)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "deleted": name })).unwrap()
            );
            Ok(())
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    if matches!(cli.cmd, Cmd::Detect) {
        let Some(inst) = discover_install() else {
            return Err(
                "VHOLUME Steam installation not found. Set VHOLUME_DIR or VHOLUME_CACHE.".into(),
            );
        };
        let save_dir = discover_save_dir();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "root": inst.root,
                "live_cache": inst.live_cache,
                "vanilla_backup": inst.vanilla_backup,
                "vanilla_backup_exists": inst.vanilla_backup.exists(),
                "paks_dir": inst.paks_dir,
                "base_pak": inst.base_pak,
                "base_pak_exists": inst.base_pak.exists(),
                "state_dir": inst.state_dir,
                "save_dir": save_dir,
                "save_backups_dir": inst.save_backups_dir,
            }))
            .unwrap()
        );
        return Ok(());
    }

    let catalog_path = cli.catalog.clone();

    match cli.cmd {
        Cmd::Detect => unreachable!(),
        Cmd::Pak { action } => run_pak_cmd(action),
        Cmd::Config { action } => run_config_cmd(action, cli.cache.as_ref()),
        Cmd::Profile { action } => run_profile_cmd(action, cli.cache.as_ref()),
        Cmd::Doctor => {
            let mgr = build_manager(cli.cache.as_ref())?;
            let inst = discover_install();
            let save_dir = discover_save_dir();
            let save_backups = inst.as_ref().map(|i| i.save_backups_dir.clone());
            let rep = mgr.doctor(save_dir.as_deref(), save_backups.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::Reapply { force } => {
            let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
            let rep = mgr.reapply_all()?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::BackupSaves { max_keep } => {
            let save_dir = discover_save_dir()
                .ok_or("Could not auto-detect VHOLUME SaveGames directory. Set VHOLUME_SAVE_DIR.")?;
            let inst = discover_install()
                .ok_or("Could not auto-detect VHOLUME Steam installation. Set VHOLUME_DIR.")?;
            let rep = backup_saves(&save_dir, &inst.save_backups_dir, max_keep)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::Serve { host, port } => {
            let cache_path = resolve_cache_path(cli.cache)?;
            serve_http(&format!("{host}:{port}"), cache_path, catalog_path)
        }
        Cmd::Info => {
            let cache_path = resolve_cache_path(cli.cache)?;
            let cache = Cache::open(&cache_path)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&cache.verify_report()).unwrap()
            );
            Ok(())
        }
        Cmd::UnusedFields { class } => {
            let cache_path = resolve_cache_path(cli.cache)?;
            let cache = Cache::open(&cache_path)?;
            let fields = cache.unused_fields(&class)?;
            println!("{}", serde_json::to_string_pretty(&fields).unwrap());
            Ok(())
        }
        Cmd::Disasm { func, start, end } => {
            let cache_path = resolve_cache_path(cli.cache)?;
            let cache = Cache::open(&cache_path)?;
            let insns = cache.disassemble(&func, start, end)?;
            println!("{}", serde_json::to_string_pretty(&insns).unwrap());
            Ok(())
        }
        Cmd::Xrefs { query, limit } => {
            let cache_path = resolve_cache_path(cli.cache)?;
            let cache = Cache::open(&cache_path)?;
            let hits = cache.find_xrefs(&query, limit);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "query": query,
                    "count": hits.len(),
                    "hits": hits,
                }))
                .unwrap()
            );
            Ok(())
        }
        Cmd::FindConst {
            value,
            kind,
            tolerance,
            limit,
        } => {
            let cache_path = resolve_cache_path(cli.cache)?;
            let cache = Cache::open(&cache_path)?;
            let hits = match kind.as_str() {
                "i32" => {
                    let v: i32 = value
                        .parse()
                        .map_err(|_| format!("invalid i32 value '{value}'"))?;
                    cache.find_const_i32(v, limit)
                }
                "f64" => {
                    let v: f64 = value
                        .parse()
                        .map_err(|_| format!("invalid f64 value '{value}'"))?;
                    cache.find_const_f64(v, tolerance, limit)
                }
                other => return Err(format!("unknown kind '{other}' (use f64 or i32)")),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "kind": kind,
                    "value": value,
                    "count": hits.len(),
                    "hits": hits,
                }))
                .unwrap()
            );
            Ok(())
        }
        Cmd::Save { action } => match action {
            SaveCmd::List => {
                let save_dir = discover_save_dir().ok_or(
                    "Could not auto-detect VHOLUME SaveGames directory. Set VHOLUME_SAVE_DIR.",
                )?;
                let saves = list_saves(&save_dir)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "save_dir": save_dir,
                        "count": saves.len(),
                        "saves": saves,
                    }))
                    .unwrap()
                );
                Ok(())
            }
            SaveCmd::Inspect { file } => {
                let target = if file.exists() {
                    file
                } else if let Some(sd) = discover_save_dir() {
                    let cand = sd.join(&file);
                    if cand.exists() {
                        cand
                    } else {
                        file
                    }
                } else {
                    file
                };
                let rep = inspect_save_file(&target)?;
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                Ok(())
            }
        },
        Cmd::Locale { action } => match action {
            LocaleCmd::Get => {
                let mgr = build_manager(cli.cache.as_ref())?;
                let loc = mgr.get_locale()?;
                println!("{}", serde_json::to_string_pretty(&json!({ "locale": loc })).unwrap());
                Ok(())
            }
            LocaleCmd::Set { locale, force } => {
                let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
                let rep = mgr.set_locale(&locale)?;
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                Ok(())
            }
        },
        Cmd::Build {
            recipe,
            out,
            export_vmod,
            author,
            mod_version,
            register,
            apply_live,
        } => {
            let cache_path = resolve_cache_path(cli.cache)?;
            let cache = Cache::open(&cache_path)?;
            let raw = fs::read_to_string(&recipe).map_err(|e| format!("read recipe: {e}"))?;
            let rec: ModRecipe = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
                .map_err(|e| format!("parse recipe: {e}"))?;
            let built = ModBuilder::from_recipe(rec).build(&cache)?;
            let conflicts = match &catalog_path {
                Some(cp) if cp.exists() => built.check_conflicts_against_catalog(&cache, cp)?,
                _ => Vec::new(),
            };
            println!(
                "Built & verified '{}' ({} site(s), {}/{} VM funcs, 0 issues, {} catalog conflict(s)).",
                built.spec.name,
                built.spec.sites.len(),
                built.verification.complete,
                built.verification.functions,
                conflicts.len()
            );
            for c in &conflicts {
                println!("  CONFLICT: {c}");
            }
            if let Some(op) = out {
                fs::write(&op, built.to_json_pretty()? + "\n")
                    .map_err(|e| format!("write {}: {e}", op.display()))?;
                println!("Wrote ModSpec JSON -> {}", op.display());
            }
            if let Some(vp) = export_vmod {
                let id = built
                    .spec
                    .name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect::<String>();
                let pkg = VmodPackage::from_built(id, mod_version, author, "", &built);
                pkg.save(&vp)?;
                println!("Exported portable .vmod.json -> {}", vp.display());
            }
            if register {
                let cp = catalog_path.ok_or("No --catalog path found")?;
                built.save_to_catalog(&cp)?;
                println!("Registered '{}' into {}", built.spec.name, cp.display());
            }
            if let Some(live) = apply_live {
                let vr = built.apply_to_cache_file(&live)?;
                println!(
                    "Applied to {} ({}/{} VM funcs verified, 0 issues).",
                    live.display(),
                    vr.complete,
                    vr.functions
                );
            }
            Ok(())
        }
        Cmd::VerifyVmod { vmod } => {
            let pkg = VmodPackage::load(&vmod)?;
            let clean_cache = if pkg.recipe.is_some() || pkg.compiled.is_some() {
                let cp = resolve_cache_path(cli.cache)?;
                Some(Cache::open(&cp)?)
            } else {
                None
            };
            let needs_base_pak = pkg
                .pak_patches
                .iter()
                .any(|p| p.assets.iter().any(|a| a.source_path.is_some()));
            let base_pak = if needs_base_pak {
                Some(PakArchive::open(resolve_pak_path(None)?)?)
            } else {
                None
            };
            let resolved = pkg.resolve_full(clean_cache.as_ref(), base_pak.as_ref())?;
            let pak_summaries: Vec<_> = resolved
                .built_paks
                .iter()
                .map(|(fname, bytes, cnt)| {
                    json!({ "filename": fname, "size_bytes": bytes.len(), "asset_count": cnt })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "id": pkg.id,
                    "name": pkg.name,
                    "version": pkg.version,
                    "author": pkg.author,
                    "uploads_off": pkg.uploads_off,
                    "load_order": pkg.load_order,
                    "dependencies": pkg.dependencies,
                    "incompatibilities": pkg.incompatibilities,
                    "update_keys": pkg.update_keys,
                    "config_options": pkg.config.len(),
                    "keybinds": pkg.keybinds.len(),
                    "sites": resolved.built_cache_mod.as_ref().map(|b| b.spec.sites.len()).unwrap_or(0),
                    "paks": pak_summaries,
                    "verification": resolved.built_cache_mod.map(|b| b.verification),
                }))
                .unwrap()
            );
            Ok(())
        }
        Cmd::Plan { vmod } => {
            let mgr = build_manager(cli.cache.as_ref())?;
            let pkg = VmodPackage::load(&vmod)?;
            let plan = mgr.plan_install(&pkg)?;
            println!("{}", serde_json::to_string_pretty(&plan).unwrap());
            Ok(())
        }
        Cmd::Install { vmod, force } => {
            let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
            let pkg = VmodPackage::load(&vmod)?;
            let report = mgr.install(&pkg)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        Cmd::Enable { id_or_name, force } => {
            let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
            let rep = mgr.set_mod_enabled(&id_or_name, true)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::Disable { id_or_name, force } => {
            let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
            let rep = mgr.set_mod_enabled(&id_or_name, false)?;
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            Ok(())
        }
        Cmd::Uninstall { id_or_name, force } => {
            let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
            let report = mgr.uninstall(&id_or_name)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            Ok(())
        }
        Cmd::List => {
            let mgr = build_manager(cli.cache.as_ref())?;
            let state = mgr.load_state()?;
            let live_vr = Cache::open(&mgr.live_cache)?.verify_report();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "live_cache": mgr.live_cache,
                    "vanilla_backup_exists": mgr.vanilla_backup.exists(),
                    "paks_dir": mgr.paks_dir,
                    "active_profile": state.active_profile,
                    "locale": state.locale.unwrap_or_else(|| "en".to_string()),
                    "merged_pak": state.merged_pak,
                    "merged_assets": state.merged_assets,
                    "installed_count": state.installed.len(),
                    "enabled_count": state.installed.values().filter(|r| r.enabled).count(),
                    "installed": state.installed.values().map(|r| json!({
                        "id": r.id,
                        "name": r.name,
                        "version": r.version,
                        "author": r.author,
                        "uploads_off": r.uploads_off,
                        "enabled": r.enabled,
                        "load_order": r.load_order,
                        "sites": r.spec.sites.len(),
                        "installed_paks": r.installed_paks,
                        "update_keys": r.update_keys,
                    })).collect::<Vec<_>>(),
                    "live_verification": live_vr,
                }))
                .unwrap()
            );
            Ok(())
        }
        Cmd::RestoreVanilla { force } => {
            let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
            let vr = mgr.restore_vanilla()?;
            println!("{}", serde_json::to_string_pretty(&vr).unwrap());
            Ok(())
        }
        Cmd::Diff {
            old_cache,
            new_cache,
        } => {
            let old = Cache::open(&old_cache)?;
            let new = Cache::open(&new_cache)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&diff_caches(&old, &new)).unwrap()
            );
            Ok(())
        }
        Cmd::PortCatalog {
            old_cache,
            new_cache,
            catalog_file,
            out,
        } => {
            let old = Cache::open(&old_cache)?;
            let new = Cache::open(&new_cache)?;
            let res = port_catalog(&old, &new, &catalog_file, out.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
            Ok(())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}
