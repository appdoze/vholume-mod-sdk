# Contributing to `vholume-mod-sdk`

Thank you for helping improve VHOLUME's open-source modding ecosystem!

## Ground Rules

1. **Zero `unsafe` Rust**: the crate enforces `#![forbid(unsafe_code)]`. Keep all parsing, patching, and networking 100% safe Rust.
2. **Never commit copyrighted game assets**: never add `PrecompiledScript.Cache`, `.bak`, `.pak`, `.ucas`, `.utoc`, or extracted game scripts to pull requests.
3. **Keep leaderboard fair-play guards intact**: gameplay-altering mods must default to `uploads_off: true` so modded runs never pollute official VHOLUME leaderboards or speedrun rankings.
4. **Zero compiler & clippy warnings**: run `cargo clippy --all-targets -- -D warnings` and `cargo test --release` before opening a PR.
5. **CI tests must pass without owning the game**: put unit tests that run on synthetic data in standard `#[test]` functions, and guard live-cache integration tests cleanly via `resolve_cache_path(None)` so they skip automatically on CI runners without game files.
