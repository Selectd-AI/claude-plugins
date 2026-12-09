#!/usr/bin/env node
// Fail-closed PreToolUse guard for selectd:rfi-reader: enforces read-only RFI scope, connection_ref, and max 2 calls (1 status -> 1 read).
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const RFI_READER_RE = /^(?:selectd:)?rfi-reader$/;
const STATUS_TOOLS = new Set([
  "mcp__plugin_selectd_selectd__selectd_status",
  "mcp__selectd__selectd_status",
]);
const CONTEXT_TOOLS = new Set([
  "mcp__plugin_selectd_selectd__get_security_context",
  "mcp__selectd__get_security_context",
]);
const CONN_REF_RE = /^conn:[0-9a-f]{16}$/;
const FORBIDDEN_CONTEXT_KEYS = [
  "item_id",
  "topic",
  "incident_scope",
  "incident_cursor",
  "incident_view",
  "incident_offset",
  "intent",
];
const STATE_PREFIX = "selectd-rfi-guard-";

function deny(reason) {
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: reason,
    },
  };
}

function nonEmptyString(v) {
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : null;
}

function runKey(payload) {
  const id =
    nonEmptyString(payload.agent_id) ??
    nonEmptyString(payload.agent_transcript_path) ??
    nonEmptyString(payload.session_id);
  if (!id) return null;
  return crypto.createHash("sha256").update(id, "utf8").digest("hex").slice(0, 24);
}

function readAndUpdateCallState(stateDir, key, kind) {
  let realDir;
  try {
    realDir = fs.realpathSync(stateDir);
    if (!fs.lstatSync(realDir).isDirectory()) {
      return { ok: false, reason: "Invalid PreToolUse state directory." };
    }
  } catch {
    return { ok: false, reason: "PreToolUse state directory unavailable." };
  }
  const filePath = path.join(realDir, `${STATE_PREFIX}${key}.json`);

  let state = { statusCalls: 0, contextCalls: 0 };
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > 4096) {
      return { ok: false, reason: "Untrusted PreToolUse call-counter state file." };
    }
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (
      !parsed || typeof parsed !== "object" ||
      !Number.isInteger(parsed.statusCalls) || parsed.statusCalls < 0 ||
      !Number.isInteger(parsed.contextCalls) || parsed.contextCalls < 0
    ) {
      return { ok: false, reason: "Corrupted PreToolUse call-counter state." };
    }
    state = { statusCalls: parsed.statusCalls, contextCalls: parsed.contextCalls };
  } catch (err) {
    if (!err || err.code !== "ENOENT") {
      return { ok: false, reason: "Failed to read PreToolUse call-counter state." };
    }
  }

  if (kind === "status") {
    if (state.statusCalls >= 1 || state.contextCalls >= 1) {
      return { ok: false, reason: "rfi-reader hard call cap: selectd_status may run only once before the RFI summary read (max 2 calls total)." };
    }
    state.statusCalls += 1;
  } else {
    if (state.statusCalls < 1) {
      return { ok: false, reason: "rfi-reader must call selectd_status first to bind company and connection_ref before calling get_security_context." };
    }
    if (state.contextCalls >= 1 || state.statusCalls + state.contextCalls >= 2) {
      return { ok: false, reason: "rfi-reader hard call cap: get_security_context(rfi:summary) may run only once per RFI check (max 2 calls total)." };
    }
    state.contextCalls += 1;
  }

  try {
    const tmp = `${filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ ...state, updatedAt: Date.now() }), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, filePath);
  } catch {
    return { ok: false, reason: "Failed to persist PreToolUse call-counter state." };
  }
  return { ok: true };
}

export function evaluateRfiPreToolUse(payload, opts = {}) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return deny("Invalid or missing PreToolUse hook payload.");
  }
  const agentType = typeof payload.agent_type === "string" ? payload.agent_type : "";
  if (!RFI_READER_RE.test(agentType)) {
    return null;
  }

  const key = runKey(payload);
  if (!key) {
    return deny("rfi-reader requires agent_id or session_id in PreToolUse payload to enforce the 2-call cap.");
  }
  const stateDir = opts.stateDir ?? os.tmpdir();

  const toolName = typeof payload.tool_name === "string" ? payload.tool_name : "";
  if (STATUS_TOOLS.has(toolName)) {
    const res = readAndUpdateCallState(stateDir, key, "status");
    return res.ok ? null : deny(res.reason);
  }
  if (!CONTEXT_TOOLS.has(toolName)) {
    return deny(`rfi-reader may only call selectd_status or rfi:summary get_security_context (blocked tool: ${toolName || "unknown"}).`);
  }

  const input = payload.tool_input && typeof payload.tool_input === "object" && !Array.isArray(payload.tool_input)
    ? payload.tool_input
    : {};
  if (input.scope !== "rfi:summary") {
    return deny("rfi-reader requires scope='rfi:summary' (controls:basics, theme:*, and unscoped overview are blocked).");
  }
  if (typeof input.expected_connection_ref !== "string" || !CONN_REF_RE.test(input.expected_connection_ref)) {
    return deny("rfi-reader requires expected_connection_ref matching ^conn:[0-9a-f]{16}$ from selectd_status.");
  }
  for (const k of FORBIDDEN_CONTEXT_KEYS) {
    if (input[k] !== undefined && input[k] !== null) {
      return deny(`rfi-reader cannot combine rfi:summary with ${k}.`);
    }
  }
  for (const k of Object.keys(input)) {
    if (k !== "scope" && k !== "expected_connection_ref") {
      return deny(`rfi-reader passed unsupported argument ${k}.`);
    }
  }

  const res = readAndUpdateCallState(stateDir, key, "context");
  return res.ok ? null : deny(res.reason);
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  let raw = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => {
    raw += chunk;
  });
  process.stdin.on("end", () => {
    let payload = null;
    const cleaned = raw.replace(/^\uFEFF/, "").trim();
    if (!cleaned) {
      process.stdout.write(JSON.stringify(deny("Empty PreToolUse hook payload.")));
      return;
    }
    try {
      payload = JSON.parse(cleaned);
    } catch {
      process.stdout.write(JSON.stringify(deny("Malformed PreToolUse payload for rfi-reader.")));
      return;
    }
    const verdict = evaluateRfiPreToolUse(payload);
    if (verdict) {
      process.stdout.write(JSON.stringify(verdict));
    }
  });
}
