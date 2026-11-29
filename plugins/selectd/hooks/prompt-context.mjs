#!/usr/bin/env node
// UserPromptSubmit hook (OP-61): adds the confirmed Selectd entries a prompt refers to and the session overview shortened, or
// nothing. Without a match it reads only the local index (no network, no credential store). Always exits 0 (fail-open).
import { dataDir, keyStore } from "./lib.mjs";
import { promptHookOutput, promptText } from "./prompt-lib.mjs";

const dir = dataDir();
try {
  let raw = "";
  for await (const chunk of process.stdin) { raw += chunk; if (raw.length > 512 * 1024) break; }
  const input = JSON.parse(raw || "{}");
  const text = await promptText({ input, store: keyStore({ dir, timeoutMs: 2500 }), dir, log: (m) => process.stderr.write(`selectd: ${m}\n`) });
  if (text) process.stdout.write(promptHookOutput(text));
} catch {
  // fail-open: never block a prompt
}
process.exit(0);
