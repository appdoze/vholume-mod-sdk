//! Minimal Rust SDK starter template — demonstrates inspecting a cache, finding safe unused
//! class state bytes, allocating crash-safe downward VM stack slots, and verifying a custom hook
//! purely in memory (does NOT modify any game files).
//!
//! Run with:
//!   cargo run --release --example rust_starter_template

use vholume_mod_sdk::{resolve_cache_path, Cache, KeySpec, ModBuilder, VmodPackage};

fn main() -> Result<(), String> {
    // 1. Open your local VHOLUME PrecompiledScript.Cache (auto-detected via Steam)
    let cache_path = resolve_cache_path(None)?;
    let cache = Cache::open(&cache_path)?;

    // 2. Inspect constructor-only unused fields on a class (useful for per-character mod flags)
    let unused = cache.unused_fields("ANewParkourCharacter")?;
    let zero_init_count = unused.iter().filter(|f| f.ctor_init_value == "0").count();
    println!(
        "Loaded {} ({} functions) — found {} zero-initialized unused fields on ANewParkourCharacter.",
        cache_path.display(),
        cache.funcs.len(),
        zero_init_count
    );

    // 3. Build a minimal keybind-gated hook template in memory (uploads_off is enabled by default).
    //    Replace the comment inside the branch with your own custom mod logic!
    let built = ModBuilder::new("MyCustomModTemplate")
        .after_install(["MyCustomModTemplate active"])
        .after_uninstall(["MyCustomModTemplate removed"])
        .hook_tail("ANewParkourCharacter::CrouchTick", "MyCustomHook", |asm| {
            // Downward-growing typed stack slots (guaranteed non-overlapping!)
            let pc = asm.alloc_ptr();
            let key_down = asm.alloc_bool();

            asm.guard_local_player("exit")
                .acquire_player_controller(pc, "cleanup")
                .is_key_down(pc, KeySpec::Literal("F1"), key_down)
                .cmp_v1(key_down.0)
                .jlow_z("cleanup")
                // ---> Insert your custom VM actions here (e.g. play_jump_sound, set_velocity, etc.)
                .suspend()
                .label("cleanup")
                .release_ptr(pc)
                .label("exit")
                .ret(3);
            Ok(())
        })
        .build(&cache)?;

    // 4. Optional: wrap as a portable .vmod.json package (in-memory preview here)
    let pkg = VmodPackage::from_built(
        "my-custom-mod-template",
        "0.1.0",
        "your-name",
        "Starter template built with vholume-mod-sdk",
        &built,
    );

    println!(
        "Built template '{}' (id={}) -> {} sites, verified {}/{} VM functions ({} issues).",
        pkg.name,
        pkg.id,
        built.spec.sites.len(),
        built.verification.complete,
        built.verification.functions,
        built.verification.issues.len(),
    );
    Ok(())
}
