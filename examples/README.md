# Examples & Starter Templates

This directory includes **one full working example mod** (`UnlockAllLevels`) so you can see a complete real-world mod end to end, plus minimal starter templates for building your own mods in JSON, Rust, Python, or Node.js.

## Full Working Example Mod

| File | What it does | How to run |
|---|---|---|
| [`unlock_all_levels.vmod.json`](unlock_all_levels.vmod.json) | Complete portable `.vmod.json` mod unlocking all A-side & B-side levels locally without touching your save file (zero hardcoded hex bytes; uploads disabled for fair play) | `vholume-mod-api verify-vmod examples/unlock_all_levels.vmod.json` (or `vholume-mod-api install examples/unlock_all_levels.vmod.json`) |
| [`rust_unlock_all_levels.rs`](rust_unlock_all_levels.rs) | The exact same full working `UnlockAllLevels` mod built with the Rust `ModBuilder` API | `cargo run --release --example rust_unlock_all_levels` |

## Minimal Starter Templates

| File | What it demonstrates | How to run |
|---|---|---|
| [`01_constant_patch_template.vmod.json`](01_constant_patch_template.vmod.json) | Minimal declarative `.vmod.json` template for patching a single numeric constant | `vholume-mod-api verify-vmod examples/01_constant_patch_template.vmod.json` |
| [`02_tail_hook_template.vmod.json`](02_tail_hook_template.vmod.json) | Minimal Hello-World `.vmod.json` template splicing a safe no-op symbolic VM tail hook | `vholume-mod-api verify-vmod examples/02_tail_hook_template.vmod.json` |
| [`03_pak_override_template.vmod.json`](03_pak_override_template.vmod.json) | Minimal `.vmod.json` template building a UE 5.4 `_P.pak` override archive | `vholume-mod-api verify-vmod examples/03_pak_override_template.vmod.json` |
| [`rust_starter_template.rs`](rust_starter_template.rs) | Rust SDK starter: auto-detect cache, inspect unused fields, downward-stack keybind hook template, in-memory VM verification | `cargo run --release --example rust_starter_template` |
| [`rust_pak_mod_example.rs`](rust_pak_mod_example.rs) | Rust `.pak` SDK starter: open 5.7 GB `VHOLUME-Windows.pak`, Oodle-decompress an asset, build a UE 5.4 `_P.pak` | `cargo run --release --example rust_pak_mod_example` |
| [`client_python.py`](client_python.py) | Zero-dependency Python client talking to `vholume-mod-api serve` | `python examples/client_python.py` |
| [`client_node.mjs`](client_node.mjs) | Zero-dependency Node.js client talking to `vholume-mod-api serve` | `node examples/client_node.mjs` |
