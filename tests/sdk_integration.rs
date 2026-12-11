use std::env;
use std::fs;
use std::path::PathBuf;
use vholume_mod_sdk::{
    apply_sites_in_memory, diff_caches, parse_steam_library_vdf, port_catalog, resolve_cache_path,
    resolve_pak_path, revert_sites_in_memory, Cache, ConstPatchRecipe, HookRecipe, KeySpec,
    ModBuilder, ModManager, ModRecipe, MovementMode, PakArchive, PakAssetPatch, PakBuilder,
    PakBytePatch, PakPatchRecipe, SiteSpec, VmodPackage,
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
fn test_ci_transactional_rollback_cleans_up_partial_paks() {
    let root = env::temp_dir().join("vholume_sdk_ci_rollback_test");
    let _ = fs::remove_dir_all(&root);
    let paks_dir = root.join("Paks");
    let state_dir = root.join("state");
    fs::create_dir_all(&paks_dir).expect("mkdir paks");

    // Place a directory at the second pak's destination so its atomic rename fails mid-transaction!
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
    };

    let mgr = ModManager::new(root.join("unused.Cache"), root.join("unused.bak"), state_dir)
        .with_paks(paks_dir.clone(), None)
        .with_game_running_check(false);

    let err = mgr
        .install(&pkg)
        .expect_err("mid-transaction failure must error and roll back");
    assert!(
        err.contains("rolled back"),
        "expected rollback message, got: {err}"
    );
    assert!(
        !paks_dir.join("VHOLUME_RollbackFirst_P.pak").exists(),
        "first _P.pak must be rolled back and deleted on mid-install failure"
    );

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
