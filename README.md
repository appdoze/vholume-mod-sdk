# `vholume-mod-sdk` & `vholume-mod-api`

Zero-unsafe (`#![forbid(unsafe_code)]`) **Rust SDK**, **Crash-Safe AngelScript VM Assembler**, **UE 5.4 `.pak` Modding Engine (Oodle/Zlib reader + `_P.pak` builder)**, **Portable `.vmod.json` Mod Manager**, and **Local HTTP/1.1 JSON REST API** for creating, verifying, and sharing **VHOLUME** mods.

> **Open-Source Mod-Creation Framework**: This repository ships **zero copyrighted game files**—only the SDK, CLI, HTTP API, minimal starter templates, and **one full working example mod** ([`UnlockAllLevels`](examples/unlock_all_levels.vmod.json)) so you can see a complete mod end to end. Official leaderboard & speedrun uploads are disabled by default (`uploads_off: true`).

---

## Why This Exists

Manually hex-patching Unreal Engine 5.4 AngelScript `PrecompiledScript.Cache` files is error-prone: one miscalculated `PSF` stack offset overlaps `FKey`/`FName`/`FVector` slots and triggers an instant `EXCEPTION_ACCESS_VIOLATION`, and game updates shift function pointers.

`vholume-mod-sdk` provides safe building blocks:
- **Automatic Downward-Stack Allocator** (`VmAsm`): Unreal AngelScript local frames grow *downward* (`PSF N` occupies `N .. N-K+1`). Typed handles (`SlotBool`, `SlotPtr`, `SlotFVec`, `SlotFRot`, `SlotFName`, `SlotFKey`) prevent stack-overlap crashes by construction.
- **Full Bytecode Verifier**: every build, install, and uninstall verifies all **120 modules / 2,935+ functions** in memory (~8 ms) before writing a single byte to disk via atomic rename.
- **Portable `.vmod.json` Packages**: share tiny declarative recipes (bytecode hooks, constant patches, and/or `_P.pak` asset overrides) on GitHub/Nexus/Thunderstore that compile fresh against the player's own game build—and automatically back up vanilla `PrecompiledScript.Cache` on first install.
- **Full UE 5.4 `.pak` Modding Engine** (`PakArchive` & `PakBuilder`): stream-index the 5.7 GB `VHOLUME-Windows.pak` in ~20 ms, extract Oodle/Zlib/uncompressed assets, apply verified byte/UTF-8 patches, and pack valid v11 `_P.pak` override archives with FNV1a-64 `PathHashIndex` and SHA-1 hashes.
- **Transactional Mod Safety**: `ModManager` blocks installs/uninstalls while VHOLUME is running (override with `--force`), acquires an exclusive `write.lock`, saves a pre-write `last_backup.cache` snapshot, and rolls back `_P.pak` + cache writes on mid-operation failure.
- **1-Command Update Porting**: `diff` and `port-catalog` automatically map old→new pointers, type IDs, and AngelScript function IDs across VHOLUME patches—supporting both standard `ModSpec` map catalogs (`mod_map_v1`) and offset-pinned `catalog.json` schemas (`offset_pinned_v2`).
- **Language-Agnostic HTTP JSON API**: build mods from Python, JavaScript/TypeScript, Go, C#, PowerShell, or web UIs via `http://127.0.0.1:7780/api/...`.

---

## Installation & Quick Start

Build from source (requires Rust 1.89+):
```bash
cargo build --release
```
The compiled single binary is at `target/release/vholume-mod-api.exe` (Windows) or `target/release/vholume-mod-api` (Linux/Steam Deck).

```bash
# 1. Auto-detect your Steam VHOLUME installation (no manual paths needed)
vholume-mod-api detect

# 2. Verify your cache health
vholume-mod-api info

# 3. Verify the full working example mod (UnlockAllLevels) without modifying game files
vholume-mod-api verify-vmod examples/unlock_all_levels.vmod.json

# 4. Install / uninstall any .vmod.json mod (auto-creates vanilla backup on first run)
vholume-mod-api install examples/unlock_all_levels.vmod.json
vholume-mod-api list
vholume-mod-api uninstall unlock-all-levels

# 5. Inspect, extract, or build UE 5.4 .pak / _P.pak override mods
vholume-mod-api pak info
vholume-mod-api pak list --filter Blueprints --limit 25
vholume-mod-api pak extract VHOLUME/Content/Blueprints/Gameplay/BP_flashlight.uasset --out BP_flashlight.uasset
vholume-mod-api pak pack ./my_assets_dir --out VHOLUME_MyMod_P.pak

# 6. Restore 100% clean vanilla cache & remove managed _P.pak mods anytime
vholume-mod-api restore-vanilla
```

Override auto-discovery anytime with `--cache <PATH>`, `VHOLUME_CACHE`, or `VHOLUME_DIR`.

---

## Examples & Starter Templates

See [`examples/README.md`](examples/README.md) for all runnable examples:

### 1. Full Working Example Mod (`UnlockAllLevels`)
- [`examples/unlock_all_levels.vmod.json`](examples/unlock_all_levels.vmod.json) — complete declarative `.vmod.json` mod unlocking all A-side & B-side levels locally without touching your save file (zero hardcoded hex bytes; works across game updates)
- [`examples/rust_unlock_all_levels.rs`](examples/rust_unlock_all_levels.rs) — the exact same full working mod built with the Rust `ModBuilder` API

### 2. Minimal Declarative `.vmod.json` Templates (Zero Programming)
- [`examples/01_constant_patch_template.vmod.json`](examples/01_constant_patch_template.vmod.json) — patch a single numeric constant (`const_patches`)
- [`examples/02_tail_hook_template.vmod.json`](examples/02_tail_hook_template.vmod.json) — minimal Hello-World symbolic VM tail hook (`SUSPEND` + `RET 3`)
- [`schema/vmod.schema.json`](schema/vmod.schema.json) — JSON Schema for VS Code autocomplete & validation

```json
{
  "$schema": "./schema/vmod.schema.json",
  "schema_version": 1,
  "id": "example-tail-hook",
  "name": "ExampleTailHook",
  "version": "0.1.0",
  "author": "your-name",
  "description": "Minimal Hello-World tail hook template",
  "uploads_off": true,
  "recipe": {
    "name": "ExampleTailHook",
    "hooks": [
      {
        "func": "ANewParkourCharacter::CrouchTick",
        "site_name": "ExampleHook",
        "script": "SUSPEND\nRET 3"
      }
    ]
  }
}
```

### 3. Type-Safe Rust SDK Starter (`vholume-mod-sdk`)

Add to your `Cargo.toml`:
```toml
[dependencies]
vholume-mod-sdk = { git = "https://github.com/appdoze/vholume-mod-sdk" }
```

Full runnable starter template in [`examples/rust_starter_template.rs`](examples/rust_starter_template.rs):
```rust
use vholume_mod_sdk::{resolve_cache_path, Cache, KeySpec, ModBuilder};

fn main() -> Result<(), String> {
    let cache = Cache::open(resolve_cache_path(None)?)?;

    let built = ModBuilder::new("MyCustomModTemplate")
        .hook_tail("ANewParkourCharacter::CrouchTick", "MyCustomHook", |asm| {
            let pc = asm.alloc_ptr();
            let key_down = asm.alloc_bool();

            asm.guard_local_player("exit")
                .acquire_player_controller(pc, "cleanup")
                .is_key_down(pc, KeySpec::Literal("F1"), key_down)
                .cmp_v1(key_down.0).jlow_z("cleanup")
                // Insert your custom VM actions here
                .suspend()
                .label("cleanup").release_ptr(pc)
                .label("exit").ret(3);
            Ok(())
        })
        .build(&cache)?;

    println!(
        "Verified {}/{} functions (0 issues)!",
        built.verification.complete, built.verification.functions
    );
    Ok(())
}
```

### 4. Local HTTP/1.1 JSON REST API (Python, JS/TS, Go, C#, Web UIs)

Start the zero-dependency local API server:
```bash
vholume-mod-api serve --port 7780
```

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Server health, loaded cache path, verification state |
| `GET` | `/api/info` | Module/class/function/symbol counts & VM verification report |
| `GET` | `/api/symbols?kind=funcs\|funcrefs\|globals\|staticnames\|props\|types&filter=...&limit=100` | Search any resolved AngelScript symbol table |
| `GET` | `/api/disasm?func=<NAME>&start=0&end=60` | Disassemble a function with resolved symbols & offsets |
| `GET` | `/api/unused-fields?class=ANewParkourCharacter` | Discover unused class fields & constructor init values for safe mod state |
| `POST` | `/api/asm` | Assemble symbolic AngelScript VM text to hex + disassembly |
| `POST` | `/api/splice` | Splice symbolic VM code into a function & verify all VM functions |
| `POST` | `/api/build-mod` | Compile a `ModRecipe` JSON -> verified `ModSpec` |
| `POST` | `/api/verify-vmod` | Validate & verify a `.vmod.json` package (bytecode + `pak_patches`) without touching disk |
| `GET` | `/api/pak/info?pak=` | Read UE 5.4 `.pak` version, compression methods, entry count & index SHA-1 validity |
| `GET` | `/api/pak/list?filter=&limit=100` | Search/list assets inside `VHOLUME-Windows.pak` or any `_P.pak` |
| `POST` | `/api/pak/extract` | Extract & decompress (Oodle/Zlib/None) any asset to disk or Base64 |
| `POST` | `/api/pak/pack` | Build a verified UE 5.4 `_P.pak` override archive from Base64/text files |
| `POST` | `/api/verify` | Verify any `PrecompiledScript.Cache` file on disk |
| `POST` | `/api/diff` | Diff two cache builds (changed functions & shifted class offsets) |
| `POST` | `/api/port-catalog` | Auto-port a JSON mod catalog across VHOLUME updates |

Zero-dependency starter clients:
- Python: [`examples/client_python.py`](examples/client_python.py)
- Node.js / JS: [`examples/client_node.mjs`](examples/client_node.mjs)

---

## Development & Testing

```bash
# Lint (0 warnings enforced)
cargo clippy --all-targets -- -D warnings

# Run CI-safe unit tests (plus live cache tests automatically if VHOLUME is installed)
cargo test --release

# Run Rust starter template
cargo run --release --example rust_starter_template
```

## License

MIT — see [`LICENSE`](LICENSE).
