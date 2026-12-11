//! Full working example mod built with the Rust SDK: `UnlockAllLevels`.
//!
//! Hooks the entry point (`patch_at: 0`) of VHOLUME's three local map-progression checks:
//! - `UMapList::IsMainUnlocked`       -> returns `true`
//! - `UMapList::IsSecondaryUnlocked`  -> returns `true`
//! - `UMapList::ShouldShowBSideTab`   -> returns `true`
//!
//! Does not touch your save file and leaves official leaderboard & speedrun uploads disabled
//! (`uploads_off` is enabled by default in `ModBuilder::new`).
//!
//! Run with:
//!   cargo run --release --example rust_unlock_all_levels

use vholume_mod_sdk::{resolve_cache_path, Cache, ModBuilder, VmodPackage};

fn main() -> Result<(), String> {
    let cache = Cache::open(resolve_cache_path(None)?)?;

    let built = ModBuilder::new("UnlockAllLevels")
        .after_install([
            "UnlockAllLevels active: all A-side & B-side levels unlocked without touching save.",
        ])
        .after_uninstall(["UnlockAllLevels removed."])
        .hook_at_word("UMapList::IsMainUnlocked", "UnlockMain", 0, |asm| {
            asm.set_v1(1, 1).cpy_v_to_r4(1).ret(6);
            Ok(())
        })
        .hook_at_word("UMapList::IsSecondaryUnlocked", "UnlockSecondary", 0, |asm| {
            asm.set_v1(1, 1).cpy_v_to_r4(1).ret(6);
            Ok(())
        })
        .hook_at_word("UMapList::ShouldShowBSideTab", "ShowBSideTab", 0, |asm| {
            asm.set_v1(1, 1).cpy_v_to_r4(1).ret(5);
            Ok(())
        })
        .build(&cache)?;

    let pkg = VmodPackage::from_built(
        "unlock-all-levels",
        "1.0.0",
        "appdoze",
        "Unlocks all A-side and B-side levels locally without touching your save file.",
        &built,
    );

    println!(
        "Built '{}' ({} sites, uploads_off={}) -> verified {}/{} VM functions ({} issues)!",
        pkg.name,
        built.spec.sites.len(),
        pkg.uploads_off,
        built.verification.complete,
        built.verification.functions,
        built.verification.issues.len(),
    );
    Ok(())
}
