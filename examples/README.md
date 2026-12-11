# Starter Examples & Templates

This SDK ships **no pre-built gameplay mods**—only minimal, self-contained templates showing how to use each layer of the API to build your own mods.

| File | What it demonstrates | How to run |
|---|---|---|
| [`01_constant_patch_template.vmod.json`](01_constant_patch_template.vmod.json) | Minimal declarative `.vmod.json` template for patching a single numeric constant | `vholume-mod-api verify-vmod examples/01_constant_patch_template.vmod.json` |
| [`02_tail_hook_template.vmod.json`](02_tail_hook_template.vmod.json) | Minimal Hello-World `.vmod.json` template splicing a safe no-op symbolic VM tail hook | `vholume-mod-api verify-vmod examples/02_tail_hook_template.vmod.json` |
| [`rust_starter_template.rs`](rust_starter_template.rs) | Rust SDK starter: auto-detect cache, inspect unused fields, downward-stack keybind hook template, in-memory VM verification | `cargo run --release --example rust_starter_template` |
| [`client_python.py`](client_python.py) | Zero-dependency Python client talking to `vholume-mod-api serve` | `python examples/client_python.py` |
| [`client_node.mjs`](client_node.mjs) | Zero-dependency Node.js client talking to `vholume-mod-api serve` | `node examples/client_node.mjs` |
