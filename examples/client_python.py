"""Zero-dependency Python starter client for the local vholume-mod-api HTTP REST server.

Demonstrates inspecting symbols, finding safe unused class fields, and verifying a minimal
tail-hook recipe in memory (no pre-built gameplay mods; modifies zero files).

Usage:
  1. Start the server:  vholume-mod-api serve --port 7780
  2. Run this script:   python examples/client_python.py
"""

import json
import urllib.request

BASE = "http://127.0.0.1:7780"


def get_json(path: str) -> dict:
    with urllib.request.urlopen(f"{BASE}{path}") as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_json(path: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    health = get_json("/api/health")["data"]
    print(f"Connected: {health['service']} v{health['version']} ({health['functions']} VM functions)")

    unused = get_json("/api/unused-fields?class=ANewParkourCharacter")["data"]["unused_fields"]
    zero_fields = [f for f in unused if f["ctor_init_value"] == "0"]
    print(f"Found {len(zero_fields)} zero-initialized unused fields on ANewParkourCharacter:")
    for f in zero_fields[:5]:
        print(f"  {f['offset_hex']} ({f['size_bytes']} bytes, {f['write_op']})")

    # Build & verify a minimal no-op Hello-World hook template in memory
    built = post_json(
        "/api/build-mod",
        {
            "name": "PythonStarterHookTemplate",
            "uploads_off": True,
            "hooks": [
                {
                    "func": "ANewParkourCharacter::CrouchTick",
                    "site_name": "StarterHook",
                    "script": "SUSPEND\nRET 3",
                }
            ],
        },
    )["data"]

    vr = built["verification"]
    print(
        f"Verified template '{built['mod']['name']}': {len(built['mod']['sites'])} sites, "
        f"{vr['complete']}/{vr['functions']} functions ({len(vr['issues'])} issues)"
    )


if __name__ == "__main__":
    main()
