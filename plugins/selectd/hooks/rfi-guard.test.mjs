import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { evaluateRfiPreToolUse } from "./rfi-guard.mjs";

const GUARD_PATH = fileURLToPath(new URL("./rfi-guard.mjs", import.meta.url));
const HOOKS_JSON_PATH = fileURLToPath(new URL("./hooks.json", import.meta.url));
const CONN_REF = "conn:0123456789abcdef";

function withTempStateDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rfi-guard-test-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("rfi-guard: ignores non-rfi-reader agents and main session tools", () => {
  assert.equal(
    evaluateRfiPreToolUse({
      agent_type: "Explore",
      tool_name: "Bash",
      tool_input: { command: "ls" },
    }),
    null,
  );
  assert.equal(
    evaluateRfiPreToolUse({
      tool_name: "mcp__plugin_selectd_selectd__get_security_context",
      tool_input: { scope: "controls:basics" },
    }),
    null,
  );
});

test("rfi-guard: allows 1 selectd_status then 1 rfi:summary read per agent_id and isolates subsequent runs", () => {
  withTempStateDir((stateDir) => {
    for (const [idx, pair] of [
      ["rfi-reader", ["mcp__plugin_selectd_selectd__selectd_status", "mcp__plugin_selectd_selectd__get_security_context"]],
      ["selectd:rfi-reader", ["mcp__selectd__selectd_status", "mcp__selectd__get_security_context"]],
    ].entries()) {
      const [agent, [statusTool, ctxTool]] = pair;
      const agent_id = `agent_${idx}`;
      assert.equal(
        evaluateRfiPreToolUse({ agent_type: agent, agent_id, session_id: "sess-1", tool_name: statusTool, tool_input: {} }, { stateDir }),
        null,
      );
      assert.equal(
        evaluateRfiPreToolUse({
          agent_type: agent,
          agent_id,
          session_id: "sess-1",
          tool_name: ctxTool,
          tool_input: { scope: "rfi:summary", expected_connection_ref: CONN_REF },
        }, { stateDir }),
        null,
      );
    }
  });
});

test("rfi-guard: enforces 2-call cap, Step-1-before-Step-2 ordering, and fail-closed id requirement", () => {
  withTempStateDir((stateDir) => {
    // Missing agent_id/session_id fails closed
    const noId = evaluateRfiPreToolUse({
      agent_type: "selectd:rfi-reader",
      tool_name: "mcp__plugin_selectd_selectd__selectd_status",
      tool_input: {},
    }, { stateDir });
    assert.equal(noId.hookSpecificOutput.permissionDecision, "deny");

    // Calling get_security_context before selectd_status is denied
    const outOfOrder = evaluateRfiPreToolUse({
      agent_type: "selectd:rfi-reader",
      agent_id: "agent-order",
      tool_name: "mcp__plugin_selectd_selectd__get_security_context",
      tool_input: { scope: "rfi:summary", expected_connection_ref: CONN_REF },
    }, { stateDir });
    assert.equal(outOfOrder.hookSpecificOutput.permissionDecision, "deny");
    assert.match(outOfOrder.hookSpecificOutput.permissionDecisionReason, /selectd_status first/);

    // Complete a valid 2-call run, then reject 3rd status OR 3rd context call
    const agent_id = "agent-cap";
    assert.equal(
      evaluateRfiPreToolUse({ agent_type: "selectd:rfi-reader", agent_id, tool_name: "mcp__plugin_selectd_selectd__selectd_status", tool_input: {} }, { stateDir }),
      null,
    );
    const secondStatus = evaluateRfiPreToolUse({ agent_type: "selectd:rfi-reader", agent_id, tool_name: "mcp__plugin_selectd_selectd__selectd_status", tool_input: {} }, { stateDir });
    assert.equal(secondStatus.hookSpecificOutput.permissionDecision, "deny");
    assert.match(secondStatus.hookSpecificOutput.permissionDecisionReason, /hard call cap/);

    assert.equal(
      evaluateRfiPreToolUse({
        agent_type: "selectd:rfi-reader",
        agent_id,
        tool_name: "mcp__plugin_selectd_selectd__get_security_context",
        tool_input: { scope: "rfi:summary", expected_connection_ref: CONN_REF },
      }, { stateDir }),
      null,
    );
    const secondCtx = evaluateRfiPreToolUse({
      agent_type: "selectd:rfi-reader",
      agent_id,
      tool_name: "mcp__plugin_selectd_selectd__get_security_context",
      tool_input: { scope: "rfi:summary", expected_connection_ref: CONN_REF },
    }, { stateDir });
    assert.equal(secondCtx.hookSpecificOutput.permissionDecision, "deny");
    assert.match(secondCtx.hookSpecificOutput.permissionDecisionReason, /hard call cap/);
  });
});

test("rfi-guard: denies disallowed scopes, missing expected_connection_ref, combined selectors, and non-read tools", () => {
  withTempStateDir((stateDir) => {
    const cases = [
      { tool_name: "mcp__plugin_selectd_selectd__get_security_context", tool_input: { scope: "controls:basics", expected_connection_ref: CONN_REF } },
      { tool_name: "mcp__plugin_selectd_selectd__get_security_context", tool_input: { scope: "theme:IAM", expected_connection_ref: CONN_REF } },
      { tool_name: "mcp__plugin_selectd_selectd__get_security_context", tool_input: { expected_connection_ref: CONN_REF } },
      { tool_name: "mcp__plugin_selectd_selectd__get_security_context", tool_input: { scope: "rfi:summary" } },
      { tool_name: "mcp__plugin_selectd_selectd__get_security_context", tool_input: { scope: "rfi:summary", expected_connection_ref: "conn:bad" } },
      { tool_name: "mcp__plugin_selectd_selectd__get_security_context", tool_input: { scope: "rfi:summary", expected_connection_ref: CONN_REF, item_id: "fact:control_mfa_all_users_cloud" } },
      { tool_name: "mcp__plugin_selectd_selectd__read_brain_tools", tool_input: {} },
      { tool_name: "mcp__plugin_selectd_selectd__propose_fact", tool_input: {} },
      { tool_name: "Bash", tool_input: { command: "echo pwned" } },
      { tool_name: "Read", tool_input: { file_path: "/etc/passwd" } },
    ];

    for (const [i, c] of cases.entries()) {
      const res = evaluateRfiPreToolUse({ agent_type: "selectd:rfi-reader", agent_id: `deny-${i}`, ...c }, { stateDir });
      assert.ok(res, `expected deny for ${JSON.stringify(c)}`);
      assert.equal(res.hookSpecificOutput.hookEventName, "PreToolUse");
      assert.equal(res.hookSpecificOutput.permissionDecision, "deny");
    }
  });
});

test("rfi-guard CLI: enforces 2-call order and cap on stdin JSON deny and allow deterministically", () => {
  const uniqueAgent = `cli-test-${Date.now()}-${Math.random()}`;
  const blocked = spawnSync(process.execPath, [GUARD_PATH], {
    input: JSON.stringify({
      agent_type: "selectd:rfi-reader",
      agent_id: uniqueAgent,
      tool_name: "mcp__plugin_selectd_selectd__get_security_context",
      tool_input: { scope: "controls:basics", expected_connection_ref: CONN_REF },
    }),
    encoding: "utf8",
  });
  assert.equal(blocked.status, 0);
  const blockedOut = JSON.parse(blocked.stdout);
  assert.equal(blockedOut.hookSpecificOutput.permissionDecision, "deny");

  const statusAllowed = spawnSync(process.execPath, [GUARD_PATH], {
    input: JSON.stringify({
      agent_type: "selectd:rfi-reader",
      agent_id: uniqueAgent,
      tool_name: "mcp__plugin_selectd_selectd__selectd_status",
      tool_input: {},
    }),
    encoding: "utf8",
  });
  assert.equal(statusAllowed.status, 0);
  assert.equal(statusAllowed.stdout, "");

  const ctxAllowed = spawnSync(process.execPath, [GUARD_PATH], {
    input: JSON.stringify({
      agent_type: "selectd:rfi-reader",
      agent_id: uniqueAgent,
      tool_name: "mcp__plugin_selectd_selectd__get_security_context",
      tool_input: { scope: "rfi:summary", expected_connection_ref: CONN_REF },
    }),
    encoding: "utf8",
  });
  assert.equal(ctxAllowed.status, 0);
  assert.equal(ctxAllowed.stdout, "");

  const thirdDenied = spawnSync(process.execPath, [GUARD_PATH], {
    input: JSON.stringify({
      agent_type: "selectd:rfi-reader",
      agent_id: uniqueAgent,
      tool_name: "mcp__plugin_selectd_selectd__get_security_context",
      tool_input: { scope: "rfi:summary", expected_connection_ref: CONN_REF },
    }),
    encoding: "utf8",
  });
  assert.equal(thirdDenied.status, 0);
  assert.equal(JSON.parse(thirdDenied.stdout).hookSpecificOutput.permissionDecision, "deny");

  const empty = spawnSync(process.execPath, [GUARD_PATH], { input: "", encoding: "utf8" });
  assert.equal(empty.status, 0);
  assert.equal(JSON.parse(empty.stdout).hookSpecificOutput.permissionDecision, "deny");

  // Clean up our CLI temp state file created in os.tmpdir()
  const key = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("selectd-rfi-guard-"));
  for (const f of key) {
    try { fs.rmSync(path.join(os.tmpdir(), f), { force: true }); } catch { /* ignore concurrent */ }
  }
});

test("hooks.json: PreToolUse rfi-guard configures fail-closed onFailure=block and exit 2 fallback", () => {
  const cfg = JSON.parse(fs.readFileSync(HOOKS_JSON_PATH, "utf8"));
  const pre = cfg.hooks?.PreToolUse?.[0]?.hooks?.[0];
  assert.ok(pre && pre.command.includes("rfi-guard.mjs"), "missing PreToolUse rfi-guard handler");
  assert.equal(pre.onFailure, "block");
  assert.ok(pre.command.includes("|| exit 2"), "PreToolUse command must exit 2 on interpreter failure");
  // The guard runs before EVERY tool call and blocks on timeout; shell + node start alone took 2.4 to 11.2 s on a loaded Windows machine (bash -c "node rfi-guard.mjs || exit 2", 16 runs, 2026-12-23).
  assert.ok(pre.timeout >= 60, "a short timeout blocks every tool of the session, not only rfi-reader");
});
