// Selectd session context for Claude Code (SessionStart hook). No dependencies, Node >= 18.
// Security rules: the read-only key (sak_) lives only in the OS credential store and moves between processes only over stdin/stdout,
// never as an argument or environment variable; the local cache is encrypted with a key derived from it (HKDF-SHA256, AES-256-GCM);
// there is no plaintext fallback. Every failure is silent towards the session (fail-open): the hook prints nothing and exits 0.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export const ENDPOINT = "https://selectd.ai/api/v2/session_context";
export const KEY_SHAPE = /^sak_[0-9a-f]{64}$/;
export const MAX_CONTEXT_CHARS = 9500; // Claude Code 2.1.328 passed hook context whole up to 9,500 characters and moved 10,500 to a file (Selectd probe 2026-11-24); server cap 9,000
export const CACHE_TTL_MS = 15 * 60 * 1000;
export const HTTP_TIMEOUT_MS = 8000; // Prod overview took 3.6-7.4 s warm (Selectd measurement 2026-11-24); the server reads overview + priorities
export const STORE_TIMEOUT_MS = 4000; // Windows DPAPI via PowerShell took 0.5-1.75 s per call in Selectd tests (2026-11-24); headroom for cold starts
export const WARN_AFTER_DAYS = 76; // keys live at most 90 days
const SERVICE = "selectd-session-context";

/** Pasted keys arrive with bracketed-paste markers (ESC[200~ ... ESC[201~) in raw mode; strip escape sequences and whitespace. */
export function cleanKeyInput(raw) {
  const ESC = String.fromCharCode(27);
  return String(raw ?? "").split(ESC).map((part, i) => (i === 0 ? part : part.replace(/^\[[0-9;]*[A-Za-z~]/, ""))).join("").trim();
}

// Domain-separated 64-bit identifier (16 hex chars) from the 256-bit API key, independent of the server's raw SHA-256 token hash.
export const keyId = (key) =>
  Buffer.from(hkdfSync("sha256", Buffer.from(key, "utf8"), Buffer.from("selectd-session-key-id-v1"), Buffer.from("key-id"), 8)).toString("hex");

export function dataDir(env = process.env, platform = process.platform) {
  if (platform === "win32") return join(env.LOCALAPPDATA || join(homedir(), "AppData", "Local"), "selectd");
  return join(env.XDG_CACHE_HOME || join(homedir(), ".cache"), "selectd");
}

// ---- cache: AES-256-GCM, key = HKDF-SHA256(api key, salt, fixed info per RFC 5869 §3.2); file = iv(12) | tag(16) | ciphertext ----
function cacheKey(apiKey) {
  return Buffer.from(hkdfSync("sha256", Buffer.from(apiKey, "utf8"), Buffer.from("selectd-session-cache-v2"), Buffer.from("cache-encryption"), 32));
}
export function encryptCache(apiKey, obj) {
  const iv = randomBytes(12); const c = createCipheriv("aes-256-gcm", cacheKey(apiKey), iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]);
}
export function decryptCache(apiKey, buf) {
  try {
    const d = createDecipheriv("aes-256-gcm", cacheKey(apiKey), buf.subarray(0, 12)); d.setAuthTag(buf.subarray(12, 28));
    const o = JSON.parse(Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString("utf8"));
    return o && typeof o.text === "string" && typeof o.fetchedAt === "number" ? o : null;
  } catch { return null; }
}
export const cacheFile = (dir, apiKey) => join(dir, `session-${keyId(apiKey)}.bin`);
// OP-61 (prompt relevance): index.json (salted word hashes only) and items/ (plaintext lines that were injected) - see prompt-lib.mjs.
export const indexFile = (dir) => join(dir, "index.json");
export const itemsDir = (dir) => join(dir, "items");
export function readCache(dir, apiKey) {
  const f = cacheFile(dir, apiKey);
  try { return existsSync(f) ? decryptCache(apiKey, readFileSync(f)) : null; } catch { return null; }
}
export function writeCache(dir, apiKey, obj) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(cacheFile(dir, apiKey), encryptCache(apiKey, obj), { mode: 0o600 });
}
export function removeCache(dir, apiKey) { try { rmSync(cacheFile(dir, apiKey), { force: true }); } catch { /* nothing to remove */ } }
/** All session caches, also those of earlier keys (renewal, --remove), plus the prompt index and the item cache. */
export function removeAllCaches(dir) {
  try { for (const f of readdirSync(dir)) if (/^session-[0-9a-f]{16}\.bin$/.test(f)) rmSync(join(dir, f), { force: true }); } catch { /* no dir */ }
  removePromptState(dir);
}
/** Removes superseded session-*.bin files (e.g., pre-0.8.6 legacy hash names or older keys), keeping only the active key's cache. */
function pruneOtherCaches(dir, apiKey) {
  const keep = `session-${keyId(apiKey)}.bin`;
  try { for (const f of readdirSync(dir)) if (/^session-[0-9a-f]{16}\.bin$/.test(f) && f !== keep) rmSync(join(dir, f), { force: true }); } catch { /* no dir */ }
}
/** Prompt index and item cache (key change, --remove, 401, not_available). */
export function removePromptState(dir) {
  try { rmSync(indexFile(dir), { force: true }); } catch { /* none */ }
  try { rmSync(itemsDir(dir), { recursive: true, force: true }); } catch { /* none */ }
}

// ---- key metadata (not secret): when the key was stored, for the expiry note ----
export const metaFile = (dir) => join(dir, "session-key.json");
export function readMeta(dir) { try { return JSON.parse(readFileSync(metaFile(dir), "utf8")); } catch { return null; } }
export function writeMeta(dir, meta) { mkdirSync(dir, { recursive: true, mode: 0o700 }); writeFileSync(metaFile(dir), JSON.stringify(meta), { mode: 0o600 }); }

// ---- OS credential store; the secret only ever crosses process borders on stdin/stdout ----
const PS_STORE = "$s=[Console]::In.ReadToEnd().Trim(); ConvertTo-SecureString $s -AsPlainText -Force | ConvertFrom-SecureString";
const PS_READ = "$b=[Console]::In.ReadToEnd().Trim(); $ss=ConvertTo-SecureString $b; " +
  "[Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss))";
export function keyStore({ platform = process.platform, run = spawnSync, dir = dataDir(), timeoutMs = STORE_TIMEOUT_MS } = {}) {
  const STORE_TIMEOUT_MS = timeoutMs; // the prompt hook passes a shorter budget (prompt-lib.mjs)
  const ps = (script, input) => {
    // Let Windows PowerShell locate its own DPAPI cmdlets when the parent runs PowerShell 7.
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== "psmodulepath"));
    return run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script],
      { input, env, encoding: "utf8", timeout: STORE_TIMEOUT_MS, windowsHide: true });
  };
  const blob = join(dir, "session-key.dpapi");
  if (platform === "win32") return {
    name: "Windows DPAPI (current user)",
    get() { if (!existsSync(blob)) return null; const r = ps(PS_READ, readFileSync(blob, "utf8")); return r.status === 0 ? String(r.stdout).trim() : null; },
    set(key) { const r = ps(PS_STORE, key); if (r.status !== 0 || !String(r.stdout).trim()) throw new Error("store_failed"); mkdirSync(dir, { recursive: true, mode: 0o700 }); writeFileSync(blob, String(r.stdout).trim(), { mode: 0o600 }); },
    remove() { rmSync(blob, { force: true }); },
  };
  if (platform === "darwin") return {
    name: "macOS Keychain",
    get() { const r = run("security", ["find-generic-password", "-a", "selectd", "-s", SERVICE, "-w"], { encoding: "utf8", timeout: STORE_TIMEOUT_MS }); return r.status === 0 ? String(r.stdout).trim() : null; },
    // security -i reads the command from stdin, so the key never shows up in the process list
    set(key) { const r = run("security", ["-i"], { input: `add-generic-password -U -a selectd -s ${SERVICE} -w ${key}\n`, encoding: "utf8", timeout: STORE_TIMEOUT_MS }); if (r.status !== 0) throw new Error("store_failed"); },
    remove() { run("security", ["delete-generic-password", "-a", "selectd", "-s", SERVICE], { encoding: "utf8", timeout: STORE_TIMEOUT_MS }); },
  };
  return {
    name: "Secret Service (secret-tool)",
    get() { const r = run("secret-tool", ["lookup", "service", SERVICE, "account", "selectd"], { encoding: "utf8", timeout: STORE_TIMEOUT_MS }); return r.status === 0 ? String(r.stdout).trim() : null; },
    set(key) { const r = run("secret-tool", ["store", "--label=Selectd session context key", "service", SERVICE, "account", "selectd"], { input: key, encoding: "utf8", timeout: STORE_TIMEOUT_MS }); if (r.error || r.status !== 0) throw new Error("no_secret_store"); },
    remove() { run("secret-tool", ["clear", "service", SERVICE, "account", "selectd"], { encoding: "utf8", timeout: STORE_TIMEOUT_MS }); },
  };
}

// ---- endpoint call ----
export async function fetchContext(apiKey, etag, { fetchImpl = fetch, url = ENDPOINT, timeoutMs = HTTP_TIMEOUT_MS } = {}) {
  const ac = new AbortController(); const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetchImpl(url, { method: "POST", signal: ac.signal, redirect: "error",
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json", "x-selectd-prompt-index": "2", ...(etag ? { "if-none-match": etag } : {}) }, body: "{}" });
    if (r.status === 304) return { kind: "unchanged" };
    if (r.status === 401) return { kind: "unauthorized" };
    if (r.status !== 200) return { kind: "error", status: r.status };
    const b = await r.json();
    if (b?.status === "not_available") return { kind: "not_available" };
    if (b?.status !== "ok" || typeof b.text !== "string") return { kind: "error", status: 200 };
    return { kind: "ok", text: b.text, etag: typeof b.etag === "string" ? b.etag : null, index: b.index ?? null };
  } catch { return { kind: "error", status: 0 }; } finally { clearTimeout(t); }
}

export function expiryNote(meta, now = Date.now()) {
  const at = Date.parse(meta?.storedAt ?? "");
  if (!Number.isFinite(at)) return "";
  const days = Math.floor((now - at) / 86400000);
  return days >= WARN_AFTER_DAYS
    ? `\nNote for the user: the Selectd session key was stored ${days} days ago; keys expire after at most 90 days. Renew it with the Selectd setup skill (section "Session context").`
    : "";
}

/** Decides what the hook prints. Returns the context text or null (print nothing). Never throws. */
export async function sessionText({ store, dir, now = Date.now(), fetchImpl = fetch, url = ENDPOINT, log = () => {}, onIndex = () => {}, onCooldown = () => {} } = {}) {
  let apiKey = null;
  try { apiKey = store.get(); } catch { apiKey = null; }
  if (!apiKey || !KEY_SHAPE.test(apiKey)) return null; // not set up: silent
  let cached = readCache(dir, apiKey);
  if (cached && cached.fetchedAt > now) cached = { ...cached, fetchedAt: Number.NEGATIVE_INFINITY }; // clock set back: treat as stale, never pin it
  const note = expiryNote(readMeta(dir), now);
  // Never slice a context in the middle of a row or drop its closing tag and change guard.
  const withNote = (text) => {
    if (text.length > MAX_CONTEXT_CHARS) return null;
    if (text.length + note.length <= MAX_CONTEXT_CHARS) return text + note;
    log("Session key renewal due. Expiry reminder omitted to keep the overview intact.");
    return text;
  };
  // OP-61: the prompt index follows the context it belongs to (terms stay in the encrypted cache; index.json gets fresh salted hashes)
  const index = (terms, at) => { try { onIndex(apiKey, terms, at); } catch { log("prompt index not writable"); } };
  // requestedIndex records the attempted version. The negotiated version is cached.index.v.
  const upgrade = cached?.index?.v === 1 && cached.requestedIndex !== 2;
  // Keep the paid-read cooldown. A local TTL alone cannot authorize a replay.
  if (cached && !upgrade && now - cached.fetchedAt < CACHE_TTL_MS) {
    onCooldown();
    return withNote("Selectd overview not refreshed during the 15-minute cooldown. Check current evidence with get_security_context. Before changes use scope premises with intent.");
  }
  // Re-negotiate at the next scheduled read even if an old server ignored the v2 header.
  const etag = cached?.index?.v === 1 ? null : cached?.etag ?? null;
  const r = await fetchContext(apiKey, etag, { fetchImpl, url });
  if (r.kind === "ok") {
    if (r.text.length > MAX_CONTEXT_CHARS) { log("context larger than the hook limit, not shown"); return null; }
    safeWriteCache(dir, apiKey, { text: r.text, etag: r.etag, fetchedAt: now, requestedIndex: 2, index: r.index }, log); index(r.index, now); return withNote(r.text);
  }
  if (r.kind === "unchanged" && cached && etag) { safeWriteCache(dir, apiKey, { ...cached, fetchedAt: now }, log); index(cached.index ?? null, now); return withNote(cached.text); }
  if (r.kind === "unauthorized") { removeAllCaches(dir); log("Selectd session key refused (revoked or expired); renew it with the setup skill"); return null; }
  if (r.kind === "not_available") { removeAllCaches(dir); return null; }
  log(`Selectd session context unavailable (${r.status ?? "?"})`);
  // Never reuse an overview when authorization could not be revalidated.
  try { rmSync(indexFile(dir), { force: true }); } catch { /* leave session counters intact */ }
  return null;
}

function safeWriteCache(dir, apiKey, obj, log) { try { writeCache(dir, apiKey, obj); pruneOtherCaches(dir, apiKey); } catch { log("cache not writable; context shown without caching"); } }

/** Stores the key and reads it back; a store that reports success without keeping the key fails (macOS security -i risk). */
export function storeAndVerify(store, key) { store.set(key); let back = null; try { back = store.get(); } catch { back = null; } if (back !== key) throw new Error("the credential store did not keep the key"); }

// v0.8.2: a server from asa-agent-api v5 puts the live company rules into the overview as one line "RULES rev <8 hex> (...)" at
// line start (company data lines always start with "- " or a fixed title). Only then is the separate export:agent_rules read
// optional. Without that line (older server, rules incomplete or unavailable, cooldown notice, any error) the full reminder stays.
export const LIVE_RULES = /^RULES rev [0-9a-f]{8} \(\d+, live; receipt: export:agent_rules\):$/m;
export const FULL_REMINDER = "Before a change, call get_security_context with scope: export:agent_rules and separately scope: premises with action and subjects. Use live rules, never a cached file alone. Stop on errors, omissions, truncation or conflicts.";
export const RULES_PRESENT_REMINDER = "Company rules above are live for this session. Follow the premises rule above. Stop on errors, omissions, truncation or conflicts.";
// Only a fixed notice may enter the user-facing channel. Company data stays in agent context.
export const hookOutput = (text, cooldown = false) => JSON.stringify({
  hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: text + "\n" + (!cooldown && LIVE_RULES.test(text) ? RULES_PRESENT_REMINDER : FULL_REMINDER) },
  ...(cooldown ? { systemMessage: "Selectd skipped the overview refresh during the 15-minute cooldown. Ask for a current check if needed." } : {}),
});
