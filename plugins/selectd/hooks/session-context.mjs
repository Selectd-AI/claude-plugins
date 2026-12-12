#!/usr/bin/env node
// SessionStart hook: prints the Selectd company security context for Claude Code, or nothing. Always exits 0.
// OP-61: also refreshes the prompt index (salted hashes) and sweeps the prompt item cache.
import { dataDir, hookOutput, keyStore, sessionText } from "./lib.mjs";
import { sweepItems, writeIndex } from "./prompt-lib.mjs";

const dir = dataDir();
try {
  try { sweepItems(dir, Date.now()); } catch { /* best effort */ }
  let cooldown = false;
  const text = await sessionText({ store: keyStore({ dir }), dir, log: (m) => process.stderr.write(`selectd: ${m}\n`),
    onCooldown: () => { cooldown = true; },
    onIndex: (apiKey, index, at) => writeIndex(dir, apiKey, index, at) });
  if (text) process.stdout.write(hookOutput(text, cooldown));
} catch {
  // fail-open: never block or break the session start
}
process.exit(0);
