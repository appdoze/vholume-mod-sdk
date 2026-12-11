// Zero-dependency Node.js 18+ starter client for the local vholume-mod-api HTTP REST server.
//
// Demonstrates disassembling a function and verifying a minimal tail-hook template in memory
// (no pre-built gameplay mods; modifies zero files).
//
// Usage:
//   1. Start the server:  vholume-mod-api serve --port 7780
//   2. Run this script:   node examples/client_node.mjs

const BASE = "http://127.0.0.1:7780";

async function main() {
  const health = (await fetch(`${BASE}/api/health`).then((r) => r.json())).data;
  console.log(`Connected: ${health.service} v${health.version} (${health.functions} VM functions)`);

  const disasm = (
    await fetch(
      `${BASE}/api/disasm?func=${encodeURIComponent("ANewParkourCharacter::CrouchTick")}&start=0&end=20`
    ).then((r) => r.json())
  ).data;
  console.log(`${disasm.function}: ${disasm.words} words (showing first ${disasm.instructions.length} insns)`);

  // Build & verify a minimal no-op Hello-World hook template in memory
  const built = (
    await fetch(`${BASE}/api/build-mod`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "JsStarterHookTemplate",
        uploads_off: true,
        hooks: [
          {
            func: "ANewParkourCharacter::CrouchTick",
            site_name: "StarterHook",
            script: "SUSPEND\nRET 3",
          },
        ],
      }),
    }).then((r) => r.json())
  ).data;

  const vr = built.verification;
  console.log(
    `Verified template '${built.mod.name}': ${built.mod.sites.length} sites, ` +
      `${vr.complete}/${vr.functions} functions (${vr.issues.length} issues)`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
