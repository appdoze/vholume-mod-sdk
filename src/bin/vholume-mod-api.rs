#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use vholume_mod_sdk::{
    diff_caches, discover_install, port_catalog, resolve_cache_path, resolve_pak_path, serve_http,
    Cache, ModBuilder, ModManager, ModRecipe, PakArchive, PakBuilder, VmodPackage,
    DEFAULT_MOUNT_POINT,
};

#[derive(Parser)]
#[command(
    name = "vholume-mod-api",
    version,
    about = "Open-source VHOLUME Mod Creation API Server, UE5.4 .pak Modding Engine, Portable .vmod.json Manager & CLI (Zero-Unsafe Rust)"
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
    /// Auto-detect VHOLUME Steam installation paths (cache, backups, Paks)
    Detect,
    /// Start local HTTP/1.1 JSON REST API server (default http://127.0.0.1:7780)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(short, long, default_value_t = 7780)]
        port: u16,
    },
    /// Inspect and VM-verify PrecompiledScript.Cache
    Info,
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
    /// Unreal Engine 5.4 `.pak` inspection, extraction, verification, and `_P.pak` packing
    Pak {
        #[command(subcommand)]
        action: PakCmd,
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
    /// Safely install a portable .vmod.json package (bytecode and/or _P.pak) onto VHOLUME
    Install {
        vmod: PathBuf,
        /// Skip the running-game safety check (not recommended while VHOLUME is open)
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
    /// List installed .vmod.json mods (cache + _P.pak) and verify live cache integrity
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

fn run(cli: Cli) -> Result<(), String> {
    if matches!(cli.cmd, Cmd::Detect) {
        let Some(inst) = discover_install() else {
            return Err(
                "VHOLUME Steam installation not found. Set VHOLUME_DIR or VHOLUME_CACHE.".into(),
            );
        };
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
            }))
            .unwrap()
        );
        return Ok(());
    }

    let catalog_path = cli.catalog.clone();

    match cli.cmd {
        Cmd::Detect => unreachable!(),
        Cmd::Pak { action } => run_pak_cmd(action),
        Cmd::Serve { host, port } => {
            let cache_path = resolve_cache_path(cli.cache)?;
            serve_http(&format!("{host}:{port}"), cache_path, catalog_path)
        }
        Cmd::Info => {
            let cache_path = resolve_cache_path(cli.cache)?;
            let cache = Cache::open(&cache_path)?;
            println!("{}", serde_json::to_string_pretty(&cache.verify_report()).unwrap());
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
                    "sites": resolved.built_cache_mod.as_ref().map(|b| b.spec.sites.len()).unwrap_or(0),
                    "paks": pak_summaries,
                    "verification": resolved.built_cache_mod.map(|b| b.verification),
                }))
                .unwrap()
            );
            Ok(())
        }
        Cmd::Install { vmod, force } => {
            let mgr = build_manager(cli.cache.as_ref())?.with_game_running_check(!force);
            let pkg = VmodPackage::load(&vmod)?;
            let report = mgr.install(&pkg)?;
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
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
                    "installed_count": state.installed.len(),
                    "installed": state.installed.values().map(|r| json!({
                        "id": r.id,
                        "name": r.name,
                        "version": r.version,
                        "author": r.author,
                        "uploads_off": r.uploads_off,
                        "sites": r.spec.sites.len(),
                        "installed_paks": r.installed_paks,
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
        Cmd::Diff { old_cache, new_cache } => {
            let old = Cache::open(&old_cache)?;
            let new = Cache::open(&new_cache)?;
            println!("{}", serde_json::to_string_pretty(&diff_caches(&old, &new)).unwrap());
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
