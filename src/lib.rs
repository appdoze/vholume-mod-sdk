#![forbid(unsafe_code)]

//! # `vholume-mod-sdk`
//!
//! Zero-unsafe Rust SDK, crash-safe downward-stack AngelScript VM assembler,
//! Unreal Engine 5.4 `.pak` reader/extractor/`_P.pak` builder, full bytecode verifier,
//! portable `.vmod.json` mod manager, and local HTTP JSON REST API for VHOLUME modding.
//!
//! ## Quick Example (Rust API)
//! ```no_run
//! use vholume_mod_sdk::{resolve_cache_path, Cache, KeySpec, ModBuilder};
//!
//! let cache = Cache::open(resolve_cache_path(None)?)?;
//! let built = ModBuilder::new("MyModTemplate")
//!     .hook_tail("ANewParkourCharacter::CrouchTick", "MyHook", |asm| {
//!         let pc = asm.alloc_ptr();
//!         let pressed = asm.alloc_bool();
//!         asm.guard_local_player("done_no_pc")
//!            .acquire_player_controller(pc, "done_pc")
//!            .is_key_down(pc, KeySpec::Literal("F1"), pressed)
//!            .cmp_v1(pressed.0).jlow_z("done_pc")
//!            // Insert your own custom VM actions here
//!            .suspend()
//!            .label("done_pc").release_ptr(pc)
//!            .label("done_no_pc").ret(3);
//!         Ok(())
//!     })
//!     .build(&cache)?;
//! println!("Verified {}/{} functions!", built.verification.complete, built.verification.functions);
//! # Ok::<(), String>(())
//! ```

pub mod asm;
pub mod builder;
pub mod cache;
pub mod pak;
pub mod server;
pub mod steam;
pub mod vmod;

pub use asm::{
    KeySpec, MovementMode, SlotBool, SlotF64, SlotFKey, SlotFName, SlotFRot, SlotFVec, SlotI32,
    SlotPtr, VmAsm,
};
pub use builder::{
    apply_sites_in_memory, build_uploads_off_sites, check_mod_overlaps_against_map, diff_caches,
    port_catalog, revert_sites_in_memory, splice_with_text, BuiltMod, ConstPatchRecipe, HookRecipe,
    ModBuilder, ModRecipe, ModSpec, SiteSpec,
};
pub use cache::{verify_bytes, Cache, DisasmInsn, ScriptFunc, SymTable, UnusedField, VerifyReport};
pub use pak::{
    decode_base64, encode_base64, fnv1a_ue5, normalize_pak_path, sha1, PakArchive, PakBlock,
    PakBuilder, PakEntryMeta, PakInfo, PakWriteReport, DEFAULT_MOUNT_POINT, PAK_MAGIC,
    PAK_VERSION_11,
};
pub use server::serve_http;
pub use steam::{
    discover_install, parse_steam_library_vdf, resolve_cache_path, resolve_live_cache_path,
    resolve_pak_path, VholumeInstall, VHOLUME_APP_ID,
};
pub use vmod::{
    ensure_game_closed, BuiltPakSummary, InstallReport, InstalledRecord, ManagerState, ModManager,
    PakAssetPatch, PakBytePatch, PakPatchRecipe, ResolvedVmod, UninstallReport, VmodPackage,
};
