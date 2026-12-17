use std::cmp::Ordering;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use vholume_mod_sdk::{
    apply_sites_in_memory, backup_saves, compare_semver, diff_caches, discover_save_dir,
    handle_single_connection, inspect_save_file, is_allowed_origin, list_saves,
    parse_steam_library_vdf, port_catalog, resolve_cache_path, resolve_pak_path,
    revert_sites_in_memory, ApiState, Cache, ConfigOption, ConfigValueKind, ConstPatchRecipe,
    HookRecipe, KeySpec, KeybindDef, ModBuilder, ModDependency, ModManager, ModRecipe,
    MovementMode, PakArchive, PakAssetPatch, PakBuilder, PakBytePatch, PakPatchRecipe, SiteSpec,
    VmAsm, VmodPackage, DEFAULT_MOUNT_POINT, MERGED_PAK_FILENAME,
};

// ---------------------------------------------------------------------------
// Synthetic CI-safe unit tests (run anywhere without owning VHOLUME game files)
// ---------------------------------------------------------------------------

#[test]
fn test_ci_apply_and_revert_sites_fixed_and_variable_length() {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"HEADER_0000_");
    buf.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // fixed-size site
    buf.extend_from_slice(b"_MIDDLE_");
    buf.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // variable-length resize site
    buf.extend_from_slice(b"_TAIL_9999");

    let sites = vec![
        SiteSpec {
            name: "FixedSite".into(),
            original: "11223344".into(),
            patched: "55667788".into(),
            legacy: vec![],
            shared: false,
            expected_count: 1,
        },
        SiteSpec {
            name: "GrowingSite".into(),
            original: "aabbccdd".into(),
            patched: "aabb010203040506ccdd".into(),
            legacy: vec![],
            shared: false,
            expected_count: 1,
        },
    ];

    let patched = apply_sites_in_memory(&buf, &sites).expect("apply sites");
    assert_eq!(patched.len(), buf.len() + 6);
    assert_ne!(patched, buf);

    // Idempotent second apply should succeed cleanly
    let patched_twice = apply_sites_in_memory(&patched, &sites).expect("idempotent apply");
    assert_eq!(patched_twice, patched);

    // Full revert must restore exact original bytes
    let reverted = revert_sites_in_memory(&patched, &sites).expect("revert sites");
    assert_eq!(reverted, buf);
}

#[test]
fn test_ci_vmod_package_defaults_and_bom_loading() {
    let json = "\u{feff}{\n  \"id\": \"coyote-boost\",\n  \"name\": \"CoyoteBoost\",\n  \"version\": \"1.0.0\",\n  \"author\": \"tester\",\n  \"description\": \"Longer coyote jump window\",\n  \"recipe\": {\n    \"name\": \"CoyoteBoost\",\n    \"const_patches\": [\n      {\n        \"kind\": \"f64\",\n        \"func\": \"ANewParkourCharacter::ComputeCanJumpWithCoyote\",\n        \"site_name\": \"CoyoteWindow\",\n        \"old_value\": 0.33,\n        \"new_value\": 0.65\n      }\n    ]\n  }\n}\n";
    let tmp = env::temp_dir().join("vholume_sdk_test_bom.vmod.json");
    fs::write(&tmp, json).expect("write temp vmod");
    let pkg = VmodPackage::load(&tmp).expect("load vmod with BOM");
    let _ = fs::remove_file(&tmp);

    assert_eq!(pkg.id, "coyote-boost");
    assert_eq!(pkg.schema_version, 1);
    assert!(pkg.uploads_off, "uploads_off must default to true for fair play");
    assert!(pkg.recipe.as_ref().unwrap().uploads_off);
}

#[test]
fn test_ci_steam_vdf_parser() {
    let vdf = "\"libraryfolders\"\n{\n  \"0\" { \"path\" \"C:\\\\Program Files (x86)\\\\Steam\" }\n  \"1\" { \"path\" \"E:\\\\Games\\\\SteamLibrary\" }\n}\n";
    let libs = parse_steam_library_vdf(vdf);
    assert_eq!(libs.len(), 2);
    assert_eq!(libs[1], PathBuf::from(r"E:\Games\SteamLibrary"));
}

// ---------------------------------------------------------------------------
// Live VHOLUME cache integration tests (auto-detected locally; skipped on CI)
// ---------------------------------------------------------------------------

fn find_local_clean_cache() -> Option<PathBuf> {
    resolve_cache_path(None).ok().filter(|p| p.exists())
}

#[test]
fn test_open_verify_and_unused_fields() {
    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let cache = Cache::open(&cache_path).expect("open clean cache");
    let vr = cache.verify_report();
    assert!(vr.verified, "clean cache must verify cleanly");
    assert_eq!(vr.complete, vr.functions);
    assert!(vr.functions >= 2900);

    let unused = cache
        .unused_fields("ANewParkourCharacter")
        .expect("unused fields");
    assert!(
        unused
            .iter()
            .any(|f| f.offset == 0x0870 && f.ctor_init_value == "0"),
        "expected guaranteed zero-init 0x0870 field"
    );
}

#[test]
fn test_fluent_rust_mod_builder_and_zero_conflicts() {
    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let cache = Cache::open(&cache_path).expect("open clean cache");

    let built = ModBuilder::new("SdkTestKeybindMod")
        .hook_tail("ANewParkourCharacter::CrouchTick", "SdkTest", |asm| {
            let pc = asm.alloc_ptr();
            let state = asm.alloc_bool();
            let vec = asm.alloc_fvec();
            let rot = asm.alloc_frot();
            let fwd = asm.alloc_fvec();

            // Verify downward non-overlapping slot allocation automatically
            assert!(pc.0 < state.0);
            assert!(state.0 < vec.0);
            assert!(vec.0 - 6 >= state.0);
            assert!(rot.0 - 6 >= vec.0);
            assert!(fwd.0 - 6 >= rot.0);

            asm.guard_local_player("done_no_pc")
                .acquire_player_controller(pc, "done_pc")
                .rising_edge_toggle(pc, KeySpec::Literal("F1"), 0x0874, 0x0875, state, "done_pc")
                .cmp_v1(state.0)
                .jlow_z("turn_off")
                .set_movement_mode(MovementMode::Flying)
                .get_control_forward(rot, fwd)
                .launch_character(vec, 0.0, 0.0, 900.0, false, true)
                .jmp("done_pc")
                .label("turn_off")
                .set_movement_mode(MovementMode::Falling)
                .label("done_pc")
                .release_ptr(pc)
                .label("done_no_pc")
                .ret(3);
            Ok(())
        })
        .build(&cache)
        .expect("build and verify SdkTestKeybindMod");

    assert!(built.verification.verified);
    assert_eq!(built.verification.issues.len(), 0);
    assert_eq!(built.spec.sites.len(), 4); // Head + Body + shared LeaderboardUpload + SpeedrunSubmit
}

#[test]
fn test_declarative_json_recipe_and_vmod_manager_lifecycle() {
    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let clean_bytes = fs::read(&cache_path).expect("read clean cache");

    // Run full ModManager lifecycle inside an isolated temp directory (never touches live game!)
    let root = env::temp_dir().join("vholume_sdk_vmod_lifecycle_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir test root");

    let fake_live = root.join("PrecompiledScript.Cache");
    let fake_backup = root.join("PrecompiledScript.Cache.vanilla.bak");
    let state_dir = root.join("state");
    fs::write(&fake_live, &clean_bytes).expect("seed fake live cache");

    let mgr = ModManager::new(fake_live.clone(), fake_backup.clone(), state_dir.clone())
        .with_game_running_check(false);

    let pkg1 = VmodPackage {
        schema: None,
        schema_version: 1,
        id: "coyote-test".into(),
        name: "CoyoteTest".into(),
        version: "1.0.0".into(),
        author: "sdk-test".into(),
        description: "Coyote time tweak".into(),
        game_version_hint: None,
        uploads_off: true,
        recipe: Some(ModRecipe {
            name: "CoyoteTest".into(),
            uploads_off: true,
            const_patches: vec![ConstPatchRecipe::F64 {
                func: "ANewParkourCharacter::ComputeCanJumpWithCoyote".into(),
                site_name: "CoyoteWindow".into(),
                old_value: 0.33,
                new_value: 0.75,
                occurrence: 0,
            }],
            hooks: vec![],
            raw_sites: vec![],
            after_install: vec![],
            after_uninstall: vec![],
        }),
        compiled: None,
        pak_patches: vec![],
        ..VmodPackage::default()
    };

    let pkg2 = VmodPackage {
        schema: None,
        schema_version: 1,
        id: "hook-test".into(),
        name: "HookTest".into(),
        version: "1.0.0".into(),
        author: "sdk-test".into(),
        description: "Safe tail hook".into(),
        game_version_hint: None,
        uploads_off: true,
        recipe: Some(ModRecipe {
            name: "HookTest".into(),
            uploads_off: true,
            const_patches: vec![],
            hooks: vec![HookRecipe {
                func: "ANewParkourCharacter::CrouchTick".into(),
                site_name: "SafeTail".into(),
                script: "SUSPEND\nRET 3".into(),
                patch_at: None,
                var_space: None,
                stack_needed: None,
            }],
            raw_sites: vec![],
            after_install: vec![],
            after_uninstall: vec![],
        }),
        compiled: None,
        pak_patches: vec![],
        ..VmodPackage::default()
    };

    let r1 = mgr.install(&pkg1).expect("install pkg1");
    assert!(r1.backup_created);
    assert!(r1.verification.verified);
    assert!(
        state_dir.join("last_backup.cache").exists(),
        "pre-write snapshot last_backup.cache must be created before live cache mutation"
    );

    let r2 = mgr.install(&pkg2).expect("install pkg2 alongside pkg1");
    assert!(!r2.backup_created);
    assert!(r2.verification.verified);

    // Uninstalling pkg1 must keep shared UploadsOff active because pkg2 still requires it
    let u1 = mgr.uninstall("coyote-test").expect("uninstall pkg1");
    assert_eq!(u1.remaining_mods, 1);
    assert!(u1.uploads_still_disabled);
    assert!(u1.verification.verified);

    // Uninstalling pkg2 must cleanly restore exact vanilla bytes!
    let u2 = mgr.uninstall("hook-test").expect("uninstall pkg2");
    assert_eq!(u2.remaining_mods, 0);
    assert!(!u2.uploads_still_disabled);
    assert!(u2.verification.verified);

    let final_bytes = fs::read(&fake_live).expect("read restored cache");
    assert_eq!(final_bytes, clean_bytes, "uninstalling all mods must restore exact vanilla cache");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_unlock_all_levels_example_vmod_full_lifecycle() {
    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let clean_bytes = fs::read(&cache_path).expect("read clean cache");
    let pkg = VmodPackage::load("examples/unlock_all_levels.vmod.json")
        .expect("load examples/unlock_all_levels.vmod.json");

    let root = env::temp_dir().join("vholume_sdk_unlock_all_example_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir test root");

    let fake_live = root.join("PrecompiledScript.Cache");
    let fake_backup = root.join("PrecompiledScript.Cache.vanilla.bak");
    let state_dir = root.join("state");
    fs::write(&fake_live, &clean_bytes).expect("seed fake live cache");

    let mgr = ModManager::new(fake_live.clone(), fake_backup, state_dir)
        .with_game_running_check(false);
    let inst = mgr.install(&pkg).expect("install UnlockAllLevels example");
    assert!(inst.backup_created);
    assert!(inst.uploads_off);
    assert!(inst.verification.verified);
    assert_eq!(inst.verification.issues.len(), 0);
    // 3 functions * (HeadHook + Body) + 2 shared UploadsOff sites = 8 sites
    assert_eq!(inst.sites_applied, 8);

    let uninst = mgr
        .uninstall("unlock-all-levels")
        .expect("uninstall UnlockAllLevels example");
    assert_eq!(uninst.remaining_mods, 0);
    assert!(!uninst.uploads_still_disabled);
    assert!(uninst.verification.verified);
    assert_eq!(
        fs::read(&fake_live).expect("read restored"),
        clean_bytes,
        "uninstalling UnlockAllLevels must restore exact vanilla bytes"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_pak_patch_vmod_install_and_uninstall() {
    let root = env::temp_dir().join("vholume_sdk_ci_pak_vmod_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    fs::create_dir_all(&paks_dir).expect("mkdir paks");

    // Create a synthetic base pak on disk so this test runs cleanly on GitHub Actions CI!
    let base_pak_path = paks_dir.join("SyntheticBase.pak");
    let mut base_builder = PakBuilder::new();
    base_builder.add_file(
        "VHOLUME/Config/Sample.ini",
        b"[Sample]\nSetting=OriginalValue\n".to_vec(),
    );
    base_builder.write_to(&base_pak_path).expect("write base pak");

    let pkg = VmodPackage {
        schema: None,
        schema_version: 1,
        id: "ci-pak-mod".into(),
        name: "CiPakMod".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        description: "Extracts from base pak, patches UTF-8 value, builds _P.pak".into(),
        game_version_hint: None,
        uploads_off: false,
        recipe: None,
        compiled: None,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "CiSample".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: Some("VHOLUME/Config/Sample.ini".into()),
                target_path: None,
                replacements: vec![PakBytePatch::Utf8 {
                    find_utf8: "OriginalValue".into(),
                    replace_utf8: "PatchedBySdk".into(),
                    expected_count: 1,
                }],
                text_data: None,
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mgr = ModManager::new(
        root.join("unused.Cache"),
        root.join("unused.bak"),
        state_dir,
    )
    .with_paks(paks_dir.clone(), Some(base_pak_path))
    .with_game_running_check(false);

    let rep = mgr.install(&pkg).expect("install pak-only vmod");
    assert_eq!(rep.paks_installed.len(), 1);
    assert_eq!(rep.paks_installed[0].filename, "VHOLUME_CiSample_P.pak");

    let out_pak_path = paks_dir.join("VHOLUME_CiSample_P.pak");
    assert!(out_pak_path.exists());
    let built_pak = PakArchive::open(&out_pak_path).expect("reopen generated _P.pak");
    assert!(built_pak.info().index_hash_valid);
    assert_eq!(
        built_pak.read_entry("VHOLUME/Config/Sample.ini").unwrap(),
        b"[Sample]\nSetting=PatchedBySdk\n"
    );

    let uninst = mgr.uninstall("ci-pak-mod").expect("uninstall pak-only vmod");
    assert_eq!(uninst.paks_removed, vec!["VHOLUME_CiSample_P.pak"]);
    assert!(!out_pak_path.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_live_vholume_windows_pak_oodle_extract() {
    let Ok(base_pak_path) = resolve_pak_path(None) else {
        return;
    };
    let pak = PakArchive::open(&base_pak_path).expect("open VHOLUME-Windows.pak");
    let info = pak.info();
    assert_eq!(info.version, 11);
    assert!(info.index_hash_valid);
    assert!(info.entry_count > 1000);

    // Extract & Oodle-decompress a small JSON/uplugin entry from the 5.7 GB base pak!
    let target = pak
        .list(Some(".uplugin"), Some(5))
        .into_iter()
        .next()
        .expect("expected at least one .uplugin in VHOLUME-Windows.pak");
    let bytes = pak
        .read_entry(&target.path)
        .expect("Oodle-decompress entry from VHOLUME-Windows.pak");
    let text = std::str::from_utf8(&bytes).expect("uplugin must be valid UTF-8 JSON");
    assert!(text.contains("FileVersion") || text.contains("FriendlyName"));
}

#[test]
fn test_ci_write_lock_prevents_concurrent_install() {
    let root = env::temp_dir().join("vholume_sdk_ci_write_lock_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    fs::create_dir_all(&paks_dir).expect("mkdir paks");
    fs::create_dir_all(&state_dir).expect("mkdir state");

    // Hold an exclusive lock on state/write.lock from another handle
    let lock_path = state_dir.join("write.lock");
    let held_lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .expect("open write.lock");
    held_lock.try_lock().expect("acquire test write.lock");

    let pkg = VmodPackage {
        schema: None,
        schema_version: 1,
        id: "lock-test".into(),
        name: "LockTest".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        description: "Lock contention test".into(),
        game_version_hint: None,
        uploads_off: false,
        recipe: None,
        compiled: None,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "LockSample".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/Lock.ini".into()),
                replacements: vec![],
                text_data: Some("[Test]\nOk=1\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mgr = ModManager::new(root.join("unused.Cache"), root.join("unused.bak"), state_dir)
        .with_paks(paks_dir, None)
        .with_game_running_check(false);

    let err = mgr
        .install(&pkg)
        .expect_err("install must fail while write.lock is held");
    assert!(
        err.contains("write.lock"),
        "expected write.lock error, got: {err}"
    );

    drop(held_lock);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_preflight_blocks_unmanaged_paks_and_duplicate_outputs() {
    let root = env::temp_dir().join("vholume_sdk_ci_rollback_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    fs::create_dir_all(&paks_dir).expect("mkdir paks");

    // A directory blocking the second output must be detected before any writes.
    let blocker_dir = paks_dir.join("VHOLUME_RollbackSecond_P.pak");
    fs::create_dir_all(&blocker_dir).expect("create blocker dir");

    let pkg = VmodPackage {
        schema: None,
        schema_version: 1,
        id: "rollback-test".into(),
        name: "RollbackTest".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        description: "Verifies multi-file rollback deletes partial _P.pak".into(),
        game_version_hint: None,
        uploads_off: false,
        recipe: None,
        compiled: None,
        pak_patches: vec![
            PakPatchRecipe {
                pak_name: "RollbackFirst".into(),
                mount_point: "../../../".into(),
                assets: vec![PakAssetPatch {
                    source_path: None,
                    target_path: Some("VHOLUME/Config/First.ini".into()),
                    replacements: vec![],
                    text_data: Some("First=1\n".into()),
                    base64_data: None,
                }],
            },
            PakPatchRecipe {
                pak_name: "RollbackSecond".into(),
                mount_point: "../../../".into(),
                assets: vec![PakAssetPatch {
                    source_path: None,
                    target_path: Some("VHOLUME/Config/Second.ini".into()),
                    replacements: vec![],
                    text_data: Some("Second=2\n".into()),
                    base64_data: None,
                }],
            },
        ],
        ..VmodPackage::default()
    };

    let mgr = ModManager::new(root.join("unused.Cache"), root.join("unused.bak"), state_dir)
        .with_paks(paks_dir.clone(), None)
        .with_game_running_check(false);

    let plan = mgr.plan_install(&pkg).unwrap();
    assert!(!plan.can_install);
    assert!(plan.pak_conflicts[0].contains("RollbackSecond"));
    assert!(!root.join("state").exists());
    assert!(mgr.install(&pkg).unwrap_err().contains("RollbackSecond"));
    assert!(!paks_dir.join("VHOLUME_RollbackFirst_P.pak").exists());

    fs::remove_dir(&blocker_dir).unwrap();
    fs::write(&blocker_dir, b"external mod").unwrap();
    assert!(!mgr.plan_install(&pkg).unwrap().can_install);
    assert!(mgr.install(&pkg).is_err());
    assert_eq!(fs::read(&blocker_dir).unwrap(), b"external mod");
    assert!(mgr.load_state().unwrap().installed.is_empty());

    let mut dup = pkg.clone();
    dup.pak_patches[1].pak_name = "rollbackfirst".into();
    assert!(!mgr.plan_install(&dup).unwrap().can_install);
    assert!(mgr.install(&dup).is_err());
    let no_paks = ModManager::new(root.join("a"), root.join("b"), root.join("c"));
    assert!(!no_paks.plan_install(&pkg).unwrap().can_install);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_port_catalog_offset_pinned_v2_schema() {
    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let cache = Cache::open(&cache_path).expect("open clean cache");

    // Build a real verified mod so we have genuine bytecode sites & offsets
    let built = ModBuilder::new("CoyoteV2Test")
        .patch_const_f64(
            "ANewParkourCharacter::ComputeCanJumpWithCoyote",
            "CoyoteWindow",
            0.33,
            0.65,
            0,
        )
        .build(&cache)
        .expect("build CoyoteV2Test");

    let mut sites_json = Vec::new();
    for s in &built.spec.sites {
        let orig_bytes = vholume_mod_sdk::cache::decode_hex(&s.original).unwrap();
        let hits = vholume_mod_sdk::cache::find_all(&cache.bytes, &orig_bytes);
        assert!(!hits.is_empty());
        sites_json.push(serde_json::json!({
            "owner": if s.shared { "guards" } else { "CoyoteV2Test" },
            "key": s.name,
            "start": hits[0],
            "original": s.original,
            "patched": s.patched,
        }));
    }
    // Deliberately reverse order to verify port_catalog sorts ascending by `start`
    sites_json.reverse();

    let v2_doc = serde_json::json!({
        "mods": [{
            "id": 1,
            "name": "CoyoteV2Test",
            "group": "Test",
            "desc": "Synthetic offset-pinned catalog test",
            "guard": true
        }],
        "sites": sites_json,
        "presets": { "default": ["CoyoteV2Test"] }
    });

    let root = env::temp_dir().join("vholume_sdk_port_v2_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("mkdir");
    let in_cat = root.join("catalog_in.json");
    let out_cat = root.join("catalog_out.json");
    fs::write(&in_cat, serde_json::to_string_pretty(&v2_doc).unwrap()).expect("write in_cat");

    let rep = port_catalog(&cache, &cache, &in_cat, Some(&out_cat)).expect("port v2 catalog");
    assert_eq!(rep["schema"], "offset_pinned_v2");
    assert_eq!(rep["sites_failed"], 0);
    assert_eq!(rep["wrote_output"], true);

    let ported: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_cat).unwrap()).unwrap();
    let starts: Vec<u64> = ported["sites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["start"].as_u64().unwrap())
        .collect();
    assert!(
        starts.windows(2).all(|w| w[0] < w[1]),
        "ported v2 sites must be strictly sorted by ascending start offset"
    );
    assert_eq!(ported["presets"]["default"][0], "CoyoteV2Test");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_diff_builds_when_old_cache_env_set() {
    let Some(new_path) = find_local_clean_cache() else {
        return;
    };
    let Ok(old_path) = env::var("VHOLUME_OLD_CACHE") else {
        return;
    };
    let old = Cache::open(old_path).expect("old");
    let new = Cache::open(new_path).expect("new");
    let d = diff_caches(&old, &new);
    assert!(d["mapped_pointers"].as_u64().unwrap() > 10_000);
}

// ---------------------------------------------------------------------------
// v0.3.0 Upgrade Tests (Dependencies, Multi-Mod Pak Merging, Configs/Keybinds,
// Profiles, Rotating Save Backups, Game-Update Reapply, Doctor, CSRF Guard)
// ---------------------------------------------------------------------------

#[test]
fn test_ci_semver_and_dependency_incompatibility_graph() {
    assert_eq!(compare_semver("1.10.0", "1.2.0"), Ordering::Greater);
    assert_eq!(compare_semver("v1.0.0", "1.0.0"), Ordering::Equal);
    assert_eq!(compare_semver("1.0.0-beta.1", "1.0.0"), Ordering::Less);

    let root = env::temp_dir().join("vholume_sdk_ci_deps_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    fs::create_dir_all(&paks_dir).unwrap();

    let mgr = ModManager::new(root.join("unused.Cache"), root.join("unused.bak"), state_dir)
        .with_paks(paks_dir, None)
        .with_game_running_check(false);

    let core_pkg = VmodPackage {
        schema_version: 2,
        id: "core-lib".into(),
        name: "CoreLib".into(),
        version: "1.2.0".into(),
        author: "ci".into(),
        uploads_off: false,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "CoreLib".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/Core.ini".into()),
                replacements: vec![],
                text_data: Some("Core=1\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let addon_pkg = VmodPackage {
        schema_version: 2,
        id: "core-addon".into(),
        name: "CoreAddon".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        uploads_off: false,
        dependencies: vec![ModDependency {
            id: "core-lib".into(),
            min_version: Some("1.1.0".into()),
            optional: false,
        }],
        incompatibilities: vec!["rival-mod".into()],
        pak_patches: vec![PakPatchRecipe {
            pak_name: "CoreAddon".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/Addon.ini".into()),
                replacements: vec![],
                text_data: Some("Addon=1\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let rival_pkg = VmodPackage {
        schema_version: 2,
        id: "rival-mod".into(),
        name: "RivalMod".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        uploads_off: false,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "RivalMod".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/Rival.ini".into()),
                replacements: vec![],
                text_data: Some("Rival=1\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    // Installing addon before core-lib must fail
    let err = mgr.install(&addon_pkg).expect_err("missing dep must fail");
    assert!(
        err.contains("missing required dependency 'core-lib'"),
        "got: {err}"
    );

    // Install core-lib then addon succeeds
    mgr.install(&core_pkg).expect("install core-lib");
    mgr.install(&addon_pkg).expect("install core-addon");

    // Installing rival-mod declared incompatible by core-addon must fail
    let err = mgr
        .install(&rival_pkg)
        .expect_err("incompatible mod must fail");
    assert!(err.contains("incompatible"), "got: {err}");

    // Uninstalling core-lib while core-addon depends on it must fail
    let err = mgr
        .uninstall("core-lib")
        .expect_err("dependent guard must block uninstall");
    assert!(
        err.contains("required by installed mod(s): core-addon"),
        "got: {err}"
    );

    // Uninstalling addon then core succeeds cleanly
    mgr.uninstall("core-addon").expect("uninstall addon");
    mgr.uninstall("core-lib").expect("uninstall core");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_multi_mod_pak_asset_merging_and_unmerge() {
    let root = env::temp_dir().join("vholume_sdk_ci_pak_merge_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    fs::create_dir_all(&paks_dir).unwrap();

    let base_pak_path = paks_dir.join("SyntheticBase.pak");
    let mut base_builder = PakBuilder::new();
    base_builder.add_file(
        "VHOLUME/Config/Shared.ini",
        b"[Shared]\nAlpha=0\nBeta=0\n".to_vec(),
    );
    base_builder.write_to(&base_pak_path).unwrap();

    let mod_a = VmodPackage {
        schema_version: 2,
        id: "mod-alpha".into(),
        name: "ModAlpha".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        uploads_off: false,
        load_order: 10,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "AlphaOnly".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: Some("VHOLUME/Config/Shared.ini".into()),
                target_path: None,
                replacements: vec![PakBytePatch::Utf8 {
                    find_utf8: "Alpha=0".into(),
                    replace_utf8: "Alpha=42".into(),
                    expected_count: 1,
                }],
                text_data: None,
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mod_b = VmodPackage {
        schema_version: 2,
        id: "mod-beta".into(),
        name: "ModBeta".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        uploads_off: false,
        load_order: 20,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "BetaOnly".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: Some("VHOLUME/Config/Shared.ini".into()),
                target_path: None,
                replacements: vec![PakBytePatch::Utf8 {
                    find_utf8: "Beta=0".into(),
                    replace_utf8: "Beta=99".into(),
                    expected_count: 1,
                }],
                text_data: None,
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mgr = ModManager::new(root.join("unused.Cache"), root.join("unused.bak"), state_dir)
        .with_paks(paks_dir.clone(), Some(base_pak_path))
        .with_game_running_check(false);

    // First mod installs standalone pak
    mgr.install(&mod_a).expect("install mod_a");
    assert!(paks_dir.join("VHOLUME_AlphaOnly_P.pak").exists());
    assert!(!paks_dir.join(MERGED_PAK_FILENAME).exists());

    // Second mod patches the SAME asset -> automatically merges into VHOLUME_zzz_Merged_P.pak!
    let rep_b = mgr.install(&mod_b).expect("install mod_b with pak merge");
    assert_eq!(rep_b.merged_assets, vec!["VHOLUME/Config/Shared.ini"]);
    assert!(paks_dir.join(MERGED_PAK_FILENAME).exists());
    assert!(!paks_dir.join("VHOLUME_AlphaOnly_P.pak").exists());

    let merged = PakArchive::open(paks_dir.join(MERGED_PAK_FILENAME)).expect("open merged pak");
    assert!(merged.info().index_hash_valid);
    assert_eq!(
        merged.read_entry("VHOLUME/Config/Shared.ini").unwrap(),
        b"[Shared]\nAlpha=42\nBeta=99\n"
    );

    // Uninstalling mod_b cleanly un-merges back to standalone mod_a pak and deletes merged pak!
    mgr.uninstall("mod-beta").expect("uninstall mod_b");
    assert!(!paks_dir.join(MERGED_PAK_FILENAME).exists());
    assert!(paks_dir.join("VHOLUME_AlphaOnly_P.pak").exists());
    let restored_a = PakArchive::open(paks_dir.join("VHOLUME_AlphaOnly_P.pak")).unwrap();
    assert_eq!(
        restored_a.read_entry("VHOLUME/Config/Shared.ini").unwrap(),
        b"[Shared]\nAlpha=42\nBeta=0\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_config_and_keybind_materialization_and_hot_reapply() {
    let root = env::temp_dir().join("vholume_sdk_ci_config_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    fs::create_dir_all(&paks_dir).unwrap();

    let pkg = VmodPackage {
        schema_version: 2,
        id: "cfg-hud".into(),
        name: "CfgHud".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        uploads_off: false,
        config: vec![ConfigOption {
            key: "scale".into(),
            label: "HUD Scale".into(),
            description: "Multiplier".into(),
            kind: ConfigValueKind::F64,
            default: serde_json::json!(1.0),
            min: Some(0.5),
            max: Some(3.0),
            bind_const_site: None,
        }],
        keybinds: vec![KeybindDef {
            id: "toggle".into(),
            label: "Toggle HUD".into(),
            description: "".into(),
            default: "F6".into(),
        }],
        pak_patches: vec![PakPatchRecipe {
            pak_name: "CfgHud".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/Hud.ini".into()),
                replacements: vec![],
                text_data: Some("Scale={{config.scale}}\nKey={{keybind.toggle}}\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mgr = ModManager::new(root.join("unused.Cache"), root.join("unused.bak"), state_dir)
        .with_paks(paks_dir.clone(), None)
        .with_game_running_check(false);

    mgr.install(&pkg).expect("install configurable pak mod");
    let p1 = PakArchive::open(paks_dir.join("VHOLUME_CfgHud_P.pak")).unwrap();
    assert_eq!(
        p1.read_entry("VHOLUME/Config/Hud.ini").unwrap(),
        b"Scale=1.0\nKey=F6\n"
    );

    // Out-of-bounds value must be rejected
    let err = mgr
        .set_mod_config_value("cfg-hud", "scale", serde_json::json!(9.5))
        .expect_err("value above max must fail");
    assert!(err.contains("exceeds max"), "got: {err}");

    // Valid config update hot-recompiles the _P.pak immediately
    let rep = mgr
        .set_mod_config_value("cfg-hud", "scale", serde_json::json!(2.25))
        .expect("update scale");
    assert_eq!(rep.reapplied, vec!["cfg-hud"]);
    assert!(rep.quarantined.is_empty());

    // Valid keybind rebind hot-recompiles immediately
    mgr.set_mod_keybind("cfg-hud", "toggle", "F9")
        .expect("rebind key");
    let p2 = PakArchive::open(paks_dir.join("VHOLUME_CfgHud_P.pak")).unwrap();
    assert_eq!(
        p2.read_entry("VHOLUME/Config/Hud.ini").unwrap(),
        b"Scale=2.25\nKey=F9\n"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_profiles_rotating_save_backups_and_doctor() {
    let root = env::temp_dir().join("vholume_sdk_ci_profiles_saves_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    let save_dir = root.join("SaveGames");
    let save_backups = root.join("SaveBackups");
    fs::create_dir_all(&paks_dir).unwrap();
    fs::create_dir_all(&save_dir).unwrap();
    fs::write(save_dir.join("Slot0.sav"), b"FAKE_SAVE_DATA_12345").unwrap();

    // Test rotating save backups (create 5 backups with max_keep=2 -> keeps 2)
    for _ in 0..4 {
        backup_saves(&save_dir, &save_backups, 2).expect("backup saves");
    }
    let last_bak = backup_saves(&save_dir, &save_backups, 2).expect("final backup");
    assert_eq!(last_bak.files_copied, 1);
    assert_eq!(last_bak.total_backups_kept, 2);

    // Test profiles save / switch vanilla / switch back / delete
    let mgr = ModManager::new(root.join("unused.Cache"), root.join("unused.bak"), state_dir)
        .with_paks(paks_dir.clone(), None)
        .with_game_running_check(false);

    let pkg = VmodPackage {
        schema_version: 2,
        id: "prof-mod".into(),
        name: "ProfMod".into(),
        version: "1.0.0".into(),
        author: "ci".into(),
        uploads_off: false,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "ProfMod".into(),
            mount_point: "../../../".into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/Prof.ini".into()),
                replacements: vec![],
                text_data: Some("Prof=1\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    mgr.install(&pkg).unwrap();
    let saved = mgr.save_profile("practice").expect("save profile");
    assert_eq!(saved.mod_count, 1);
    assert_eq!(mgr.list_profiles().unwrap().len(), 1);

    // Switch to clean vanilla removes managed pak
    let sw_v = mgr.switch_profile("vanilla").expect("switch vanilla");
    assert!(sw_v.installed.is_empty());
    assert!(!paks_dir.join("VHOLUME_ProfMod_P.pak").exists());

    // Old profiles omitted the locale and disabled list.
    let path = mgr.state_dir().join("profiles/practice.json");
    let mut legacy: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("disabled_ids");
    legacy.as_object_mut().unwrap().remove("locale");
    fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();

    // Switch back to 'practice' restores mod
    let sw_p = mgr.switch_profile("practice").expect("switch practice");
    assert_eq!(sw_p.installed, vec!["prof-mod"]);
    assert!(paks_dir.join("VHOLUME_ProfMod_P.pak").exists());

    // Doctor report includes save_backups_count and installed mod metadata
    let doc = mgr
        .doctor(Some(&save_dir), Some(&save_backups))
        .expect("doctor report");
    assert_eq!(doc.installed_count, 1);
    assert_eq!(doc.save_backups_count, 2);
    assert!(doc.save_dir_detected);
    assert_eq!(doc.active_profile.as_deref(), Some("practice"));

    mgr.delete_profile("practice").expect("delete profile");
    assert!(mgr.list_profiles().unwrap().is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_csrf_origin_guard_unit_and_http_roundtrip() {
    assert!(is_allowed_origin("http://127.0.0.1:7780"));
    assert!(is_allowed_origin("http://localhost:7780"));
    assert!(is_allowed_origin("http://[::1]:7780"));
    assert!(is_allowed_origin("http://localhost"));
    assert!(!is_allowed_origin("https://evil.example"));
    assert!(!is_allowed_origin("http://localhost.evil.example"));
    assert!(!is_allowed_origin("http://127.0.0.1.attacker.test:7780"));
    assert!(!is_allowed_origin("null"));

    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let cache = Cache::open(&cache_path).expect("open clean cache");
    let state = ApiState {
        cache,
        cache_path,
        catalog_path: None,
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().unwrap();

    let send_req = |raw_req: &str| -> String {
        let req_bytes = raw_req.as_bytes().to_vec();
        let client = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).expect("connect");
            sock.write_all(&req_bytes).unwrap();
            let mut resp = String::new();
            sock.read_to_string(&mut resp).unwrap();
            resp
        });
        let (server_sock, _) = listener.accept().expect("accept");
        handle_single_connection(server_sock, &state).expect("handle conn");
        client.join().unwrap()
    };

    // 1. Cross-origin browser request must be blocked with 403 Forbidden!
    let evil_resp = send_req(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n",
    );
    assert!(
        evil_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "got: {evil_resp}"
    );

    // 2. Localhost origin succeeds with echoed ACAO header
    let ok_resp = send_req(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1:7780\r\n\r\n",
    );
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
    assert!(ok_resp.contains("Access-Control-Allow-Origin: http://127.0.0.1:7780"));
    assert!(ok_resp.contains("\"csrf_guard\": true"));

    // 3. Embedded Web UI dashboard served at GET /
    let ui_resp = send_req("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(ui_resp.starts_with("HTTP/1.1 200 OK"), "got: {ui_resp}");
    assert!(ui_resp.contains("text/html"));
    assert!(ui_resp.contains("VHOLUME Mod Manager"));
}

#[test]
fn test_live_configurable_mod_template_and_hot_reapply() {
    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let clean_bytes = fs::read(&cache_path).expect("read clean cache");
    let pkg = VmodPackage::load("examples/04_configurable_mod_template.vmod.json")
        .expect("load 04_configurable_mod_template.vmod.json");

    let root = env::temp_dir().join("vholume_sdk_live_cfg_reapply_test");
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let fake_live = root.join("PrecompiledScript.Cache");
    let fake_backup = root.join("PrecompiledScript.Cache.vanilla.bak");
    let state_dir = root.join("state");
    fs::write(&fake_live, &clean_bytes).unwrap();

    let mgr = ModManager::new(fake_live.clone(), fake_backup, state_dir)
        .with_game_running_check(false);

    // Install with default coyote_seconds=0.55
    let inst = mgr.install(&pkg).expect("install configurable coyote mod");
    assert!(inst.verification.verified);
    let bytes_default = fs::read(&fake_live).unwrap();

    // Update coyote_seconds -> 0.85 via hot-recompile
    let rep = mgr
        .set_mod_config_value(
            "configurable-coyote-example",
            "coyote_seconds",
            serde_json::json!(0.85),
        )
        .expect("hot-recompile coyote_seconds=0.85");
    assert_eq!(rep.reapplied, vec!["configurable-coyote-example"]);
    assert!(rep.quarantined.is_empty());
    assert!(rep.verification.verified);

    let bytes_updated = fs::read(&fake_live).unwrap();
    assert_ne!(
        bytes_default, bytes_updated,
        "updated config value must produce different verified bytecode"
    );

    // Disabling the only bytecode mod must not promote patched bytes to vanilla.
    mgr.set_mod_enabled(&pkg.id, false).unwrap();
    assert_eq!(fs::read(&fake_live).unwrap(), clean_bytes);
    assert_eq!(fs::read(&mgr.vanilla_backup).unwrap(), clean_bytes);
    mgr.set_mod_enabled(&pkg.id, true).unwrap();
    assert_eq!(fs::read(&fake_live).unwrap(), bytes_updated);

    // A different manager sees already-patched bytes and must not claim them.
    let external = ModManager::new(fake_live.clone(), mgr.vanilla_backup.clone(), root.join("external"))
        .with_paks(root.join("other-paks"), None)
        .with_game_running_check(false);
    fs::write(&fake_live, &bytes_default).unwrap();
    let plan = external.plan_install(&pkg).unwrap();
    assert!(!plan.can_install);
    assert!(plan.bytecode_conflicts[0].contains("outside this manager"));
    assert!(external.install(&pkg).is_err());
    let pak = VmodPackage::load("examples/05_localized_pak_mod_template.vmod.json").unwrap();
    external.install(&pak).unwrap();
    external.set_locale("es").unwrap();
    external.switch_profile("vanilla").unwrap();
    assert_eq!(fs::read(&fake_live).unwrap(), bytes_default);
    assert_eq!(fs::read(&mgr.vanilla_backup).unwrap(), clean_bytes);

    // Simulate a Steam game update replacing live_cache with clean vanilla bytes -> check_game_update detects it!
    fs::write(&fake_live, &clean_bytes).unwrap();
    let upd = mgr.check_game_update().expect("check game update");
    assert!(upd.update_detected, "expected game update to be detected");

    // Reapply auto-ports installed mods cleanly and preserves the user's 0.85 config override!
    let re = mgr.reapply_all().expect("reapply after simulated update");
    assert!(re.game_update_detected);
    assert_eq!(re.reapplied, vec!["configurable-coyote-example"]);
    assert!(re.quarantined.is_empty());
    assert!(re.verification.verified);
    assert_eq!(
        fs::read(&fake_live).unwrap(),
        bytes_updated,
        "reapply must preserve persisted user config overrides"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_i18n_localization_and_locale_hot_reapply() {
    let root = env::temp_dir().join("vholume_sdk_ci_i18n_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    fs::create_dir_all(&paks_dir).unwrap();

    let pkg = VmodPackage::load("examples/05_localized_pak_mod_template.vmod.json")
        .expect("load 05_localized_pak_mod_template.vmod.json");

    let mgr = ModManager::new(
        root.join("unused.Cache"),
        root.join("unused.bak"),
        root.join("state"),
    )
    .with_paks(paks_dir.clone(), None)
    .with_game_running_check(false);

    // Install with default locale "en"
    let inst = mgr.install(&pkg).expect("install i18n mod");
    assert_eq!(inst.paks_installed.len(), 1);
    let pak_path = paks_dir.join(&inst.paks_installed[0].filename);
    let arc_en = PakArchive::open(&pak_path).unwrap();
    let txt_en = String::from_utf8(
        arc_en
            .read_entry("VHOLUME/Config/VholumeModBanner.ini")
            .unwrap(),
    )
    .unwrap();
    assert!(txt_en.contains("Message=Modded Practice Ready"), "got: {txt_en}");

    // Switch locale to "es-ES" -> falls back to "es" and hot-rebuilds _P.pak!
    let rep_es = mgr.set_locale("es-ES").expect("set_locale es-ES");
    assert_eq!(rep_es.reapplied, vec!["localized-hud-config-example"]);
    assert_eq!(mgr.get_locale().unwrap(), "es-ES");
    let arc_es = PakArchive::open(&pak_path).unwrap();
    let txt_es = String::from_utf8(
        arc_es
            .read_entry("VHOLUME/Config/VholumeModBanner.ini")
            .unwrap(),
    )
    .unwrap();
    assert!(txt_es.contains("Message=Practica con Mods Lista"), "got: {txt_es}");

    // Switch locale to "ja"
    mgr.set_locale("ja").expect("set_locale ja");
    let arc_ja = PakArchive::open(&pak_path).unwrap();
    let txt_ja = String::from_utf8(
        arc_ja
            .read_entry("VHOLUME/Config/VholumeModBanner.ini")
            .unwrap(),
    )
    .unwrap();
    assert!(txt_ja.contains("Message=MOD Renshuu Junbi Kanryou"), "got: {txt_ja}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_enable_disable_toggle_and_reverse_dep_guard() {
    let root = env::temp_dir().join("vholume_sdk_ci_toggle_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    fs::create_dir_all(&paks_dir).unwrap();

    let base_pkg = VmodPackage {
        id: "base-lib".into(),
        name: "BaseLib".into(),
        version: "1.0.0".into(),
        author: "test".into(),
        uploads_off: false,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "BaseLib".into(),
            mount_point: DEFAULT_MOUNT_POINT.into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/BaseLib.ini".into()),
                replacements: vec![],
                text_data: Some("base=1\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let addon_pkg = VmodPackage {
        id: "addon-mod".into(),
        name: "AddonMod".into(),
        version: "1.0.0".into(),
        author: "test".into(),
        uploads_off: false,
        dependencies: vec![ModDependency {
            id: "base-lib".into(),
            min_version: Some("1.0.0".into()),
            optional: false,
        }],
        pak_patches: vec![PakPatchRecipe {
            pak_name: "AddonMod".into(),
            mount_point: DEFAULT_MOUNT_POINT.into(),
            assets: vec![PakAssetPatch {
                source_path: None,
                target_path: Some("VHOLUME/Config/AddonMod.ini".into()),
                replacements: vec![],
                text_data: Some("addon=1\n".into()),
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mgr = ModManager::new(
        root.join("unused.Cache"),
        root.join("unused.bak"),
        root.join("state"),
    )
    .with_paks(paks_dir.clone(), None)
    .with_game_running_check(false);

    mgr.install(&base_pkg).unwrap();
    mgr.install(&addon_pkg).unwrap();
    assert!(paks_dir.join("VHOLUME_BaseLib_P.pak").exists());
    assert!(paks_dir.join("VHOLUME_AddonMod_P.pak").exists());

    // Disabling base-lib while addon-mod is enabled MUST be blocked!
    let err = mgr.set_mod_enabled("base-lib", false).unwrap_err();
    assert!(err.contains("addon-mod"), "unexpected error: {err}");

    // Disable addon-mod -> its _P.pak disappears, record stays installed with enabled=false!
    let off = mgr.set_mod_enabled("addon-mod", false).unwrap();
    assert!(!off.enabled);
    assert!(!paks_dir.join("VHOLUME_AddonMod_P.pak").exists());
    assert!(paks_dir.join("VHOLUME_BaseLib_P.pak").exists());
    let st = mgr.load_state().unwrap();
    assert_eq!(st.installed.len(), 2);
    assert!(!st.installed["addon-mod"].enabled);

    mgr.set_locale("es-ES").unwrap();
    mgr.save_profile("with-disabled").unwrap();
    mgr.switch_profile("vanilla").unwrap();
    mgr.switch_profile("with-disabled").unwrap();
    assert_eq!(mgr.get_locale().unwrap(), "es-ES");
    assert!(!mgr.load_state().unwrap().installed["addon-mod"].enabled);
    let addon_pak = paks_dir.join("VHOLUME_AddonMod_P.pak");
    assert!(!addon_pak.exists());
    fs::write(&addon_pak, b"external").unwrap();
    assert!(mgr.set_mod_enabled("addon-mod", true).is_err());
    assert_eq!(fs::read(&addon_pak).unwrap(), b"external");
    assert!(!mgr.load_state().unwrap().installed["addon-mod"].enabled);
    fs::remove_file(&addon_pak).unwrap();

    // Now disabling base-lib succeeds too
    mgr.set_mod_enabled("base-lib", false).unwrap();
    assert!(!paks_dir.join("VHOLUME_BaseLib_P.pak").exists());

    // Re-enabling addon-mod while base-lib is disabled MUST fail
    assert!(mgr.set_mod_enabled("addon-mod", true).is_err());

    // Re-enable base-lib then addon-mod -> both _P.paks restored cleanly!
    mgr.set_mod_enabled("base-lib", true).unwrap();
    mgr.set_mod_enabled("addon-mod", true).unwrap();
    assert!(paks_dir.join("VHOLUME_BaseLib_P.pak").exists());
    assert!(paks_dir.join("VHOLUME_AddonMod_P.pak").exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ci_dry_run_plan_install_conflicts_and_shared_pak() {
    let root = env::temp_dir().join("vholume_sdk_ci_plan_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    fs::create_dir_all(&paks_dir).unwrap();

    // Create a synthetic base pak containing a shared INI asset
    let base_pak_path = root.join("VHOLUME-Windows.pak");
    let mut pb = PakBuilder::new();
    pb.add_file("VHOLUME/Config/Shared.ini", b"a=1\nb=2\n".to_vec());
    pb.write_to(&base_pak_path).unwrap();

    let mod_a = VmodPackage {
        id: "mod-a".into(),
        name: "ModA".into(),
        version: "1.0.0".into(),
        author: "test".into(),
        uploads_off: false,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "ModA".into(),
            mount_point: DEFAULT_MOUNT_POINT.into(),
            assets: vec![PakAssetPatch {
                source_path: Some("VHOLUME/Config/Shared.ini".into()),
                target_path: None,
                replacements: vec![PakBytePatch::Utf8 {
                    find_utf8: "a=1".into(),
                    replace_utf8: "a=9".into(),
                    expected_count: 1,
                }],
                text_data: None,
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mod_b = VmodPackage {
        id: "mod-b".into(),
        name: "ModB".into(),
        version: "1.0.0".into(),
        author: "test".into(),
        uploads_off: false,
        load_order: 10,
        pak_patches: vec![PakPatchRecipe {
            pak_name: "ModB".into(),
            mount_point: DEFAULT_MOUNT_POINT.into(),
            assets: vec![PakAssetPatch {
                source_path: Some("VHOLUME/Config/Shared.ini".into()),
                target_path: None,
                replacements: vec![PakBytePatch::Utf8 {
                    find_utf8: "b=2".into(),
                    replace_utf8: "b=8".into(),
                    expected_count: 1,
                }],
                text_data: None,
                base64_data: None,
            }],
        }],
        ..VmodPackage::default()
    };

    let mgr = ModManager::new(
        root.join("unused.Cache"),
        root.join("unused.bak"),
        root.join("state"),
    )
    .with_paks(paks_dir.clone(), Some(base_pak_path))
    .with_game_running_check(false);

    mgr.install(&mod_a).unwrap();

    let merged = paks_dir.join(MERGED_PAK_FILENAME);
    fs::write(&merged, b"external").unwrap();
    assert!(!mgr.plan_install(&mod_b).unwrap().can_install);
    assert!(mgr.install(&mod_b).is_err());
    assert_eq!(fs::read(&merged).unwrap(), b"external");
    fs::remove_file(&merged).unwrap();

    // Dry-run plan for mod-b predicts automatic shared-asset merging without creating merged pak!
    let plan = mgr.plan_install(&mod_b).unwrap();
    assert!(plan.can_install);
    assert!(!plan.already_installed);
    assert_eq!(plan.shared_pak_assets, vec!["VHOLUME/Config/Shared.ini"]);
    assert!(
        !paks_dir.join(MERGED_PAK_FILENAME).exists(),
        "plan_install must remain strictly read-only"
    );

    // Dry-run plan for a mod with a missing dependency reports can_install=false
    let mut bad = mod_b.clone();
    bad.id = "mod-missing-dep".into();
    bad.dependencies.push(ModDependency {
        id: "nonexistent-core".into(),
        min_version: Some("2.0.0".into()),
        optional: false,
    });
    let bad_plan = mgr.plan_install(&bad).unwrap();
    assert!(!bad_plan.can_install);
    assert_eq!(bad_plan.dependency_errors.len(), 1);

    mgr.install(&mod_b).unwrap();
    let standalone = paks_dir.join("VHOLUME_ModA_P.pak");
    fs::write(&standalone, b"third party").unwrap();
    assert!(mgr.uninstall("mod-b").is_err());
    assert_eq!(fs::read(&standalone).unwrap(), b"third party");
    assert!(merged.exists());
    assert_eq!(mgr.load_state().unwrap().installed.len(), 2);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_live_gvas_save_inspector() {
    let Some(save_dir) = discover_save_dir() else {
        return;
    };
    let saves = list_saves(&save_dir).expect("list VHOLUME saves");
    assert!(!saves.is_empty(), "expected at least one .sav in SaveGames");
    let main_sav = save_dir.join("VHOLUME_Save1.sav");
    if main_sav.exists() {
        let rep = inspect_save_file(&main_sav).expect("inspect VHOLUME_Save1.sav");
        assert!(rep.header.engine_version.starts_with("5.4."));
        assert_eq!(rep.header.save_game_class, "/Script/Angelscript.NewSaveGame");
        assert!(!rep.properties.is_empty());
        assert!(rep.summary.contains_key("LastLevelUnlocked"));
    }
}

#[test]
fn test_live_xrefs_const_search_and_asm_macros() {
    let Some(cache_path) = find_local_clean_cache() else {
        return;
    };
    let cache = Cache::open(&cache_path).expect("open clean cache");

    // 1. XRef search for PlayJumpSound finds real callers in ANewParkourCharacter
    let xrefs = cache.find_xrefs("PlayJumpSound", 20);
    assert!(!xrefs.is_empty(), "expected xrefs to PlayJumpSound");

    // 2. Constant search for f64 0.15 (vanilla coyote time) & i32 1 finds real sites with occurrence indices
    let consts = cache.find_const_f64(0.15, 1e-6, 20);
    assert!(!consts.is_empty(), "expected f64 0.15 constant hits");
    let int_consts = cache.find_const_i32(1, 20);
    assert!(!int_consts.is_empty(), "expected i32 1 constant hits");

    // 3. New high-level VmAsm text macros assemble cleanly
    let mut asm = VmAsm::new(&cache, 0, 0);
    asm.emit_text(
        "GUARD_LOCAL_PLAYER done\n\
         SET_MOVEMENT_MODE Flying\n\
         PLAY_JUMP_SOUND 0\n\
         done:\n\
         RET 0\n",
    )
    .expect("emit macro text");
    let (bytes, _, words) = asm.finish().expect("finish macro asm");
    assert!(words > 5 && bytes.len() == words * 4);
}
