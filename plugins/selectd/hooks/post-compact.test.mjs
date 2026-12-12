import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildPostCompactOutput, COMPACTION_GUARD_TEXT } from "./post-compact.mjs";

const hookPath = fileURLToPath(new URL("./post-compact.mjs", import.meta.url));

test("post-compact emits SessionStart additionalContext only for source=compact", () => {
  const out = buildPostCompactOutput(JSON.stringify({ hook_event_name: "SessionStart", source: "compact" }));
  assert.ok(out);
  assert.match(out, /export:agent_rules/);
  const parsed = JSON.parse(out);
  assert.equal(parsed.hookSpecificOutput.hookEventName, "SessionStart");
  assert.equal(parsed.hookSpecificOutput.additionalContext, COMPACTION_GUARD_TEXT);
  assert.ok(parsed.hookSpecificOutput.additionalContext.includes("scope: premises"));

  assert.equal(buildPostCompactOutput(JSON.stringify({ hook_event_name: "SessionStart", source: "startup" })), null);
  assert.equal(buildPostCompactOutput(JSON.stringify({ hook_event_name: "SessionStart", source: "resume" })), null);
  assert.equal(buildPostCompactOutput("not json"), null);
  assert.equal(buildPostCompactOutput(""), null);
});

test("post-compact CLI executes fail-silent without network, cache, or credential access", () => {
  const src = readFileSync(hookPath, "utf8");
  assert.equal(/\b(fetch|https?:|store-key|session_context|context_items)\b/.test(src), false);

  const okRun = spawnSync(process.execPath, [hookPath], {
    input: JSON.stringify({ hook_event_name: "SessionStart", source: "compact" }),
    encoding: "utf8",
  });
  assert.equal(okRun.status, 0);
  const parsed = JSON.parse(okRun.stdout);
  assert.equal(parsed.hookSpecificOutput.hookEventName, "SessionStart");
  assert.ok(parsed.hookSpecificOutput.additionalContext.includes("<selectd_compaction_guard>"));

  const skipRun = spawnSync(process.execPath, [hookPath], {
    input: JSON.stringify({ hook_event_name: "SessionStart", source: "clear" }),
    encoding: "utf8",
  });
  assert.equal(skipRun.status, 0);
  assert.equal(skipRun.stdout, "");
});
