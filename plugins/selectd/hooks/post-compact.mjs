import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const COMPACTION_GUARD_TEXT =
  "<selectd_compaction_guard>Context was compacted; earlier get_security_context results may be stale or missing. " +
  "Before any security, architecture, deploy, backup, access, secrets, or system change, call get_security_context " +
  "(scope: premises with action and subjects) and separately scope: export:agent_rules. Stop on omitted or truncated rules. On error (429/blocked) or unclear/conflicting premise, " +
  "stop the change and state the reason.</selectd_compaction_guard>";

/** Returns SessionStart additionalContext payload strictly for source="compact", or null otherwise. */
export function buildPostCompactOutput(rawInput) {
  let data;
  try {
    data = JSON.parse(String(rawInput || "{}"));
  } catch {
    return null;
  }
  if (!data || data.source !== "compact") return null;
  return JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "SessionStart",
      additionalContext: COMPACTION_GUARD_TEXT,
    },
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  let raw = "";
  try {
    raw = readFileSync(0, "utf8");
  } catch {
    process.exit(0);
  }
  const out = buildPostCompactOutput(raw);
  if (out) process.stdout.write(out);
}
