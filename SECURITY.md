# Security & Fair-Play Policy

## Design Safety Guarantees
- **Memory safety**: `#![forbid(unsafe_code)]` crate-wide.
- **No process injection**: `vholume-mod-sdk` never injects DLLs, hooks OS memory, or runs background drivers. It performs offline, fully verified patches on `PrecompiledScript.Cache` with atomic temp-file writes and automatic clean vanilla backups.
- **Localhost-only API by default**: `vholume-mod-api serve` binds strictly to `127.0.0.1:7780`. Do not bind `--host 0.0.0.0` on untrusted networks.
- **Fair play**: `ModBuilder`, `ModRecipe`, and `.vmod.json` packages enable `uploads_off` (`LeaderboardUpload` + `SpeedrunSubmit` disabled) by default so modded runs cannot submit tainted times to official VHOLUME leaderboards.

## Reporting Issues
Please open a GitHub Security Advisory (or issue for non-sensitive bugs) if you discover:
- A bytecode verification bypass or malformed cache parser panic
- An issue with stack-slot allocation or atomic cache backups
