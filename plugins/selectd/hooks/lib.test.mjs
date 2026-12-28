// node --test plugins/selectd/hooks/lib.test.mjs  (no network, no real credential store)
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { indexFile, cleanKeyInput, HTTP_TIMEOUT_MS, removeAllCaches, storeAndVerify, cacheFile, decryptCache, encryptCache, expiryNote, hookOutput, keyId, keyStore, readCache, sessionText, writeCache, writeMeta, CACHE_TTL_MS, MAX_CONTEXT_CHARS } from "./lib.mjs";

const KEY_A = "sak_" + "a".repeat(64), KEY_B = "sak_" + "b".repeat(64);
const dir = () => mkdtempSync(join(tmpdir(), "selectd-hook-"));
const store = (key) => ({ get: () => key });
const reply = (status, body) => Promise.resolve(new Response(body === undefined ? null : JSON.stringify(body), { status }));
const counter = (fn) => { const f = (...a) => { f.calls.push(a); return fn(...a); }; f.calls = []; return f; };

test("cache is encrypted, authenticated and bound to the key that wrote it", () => {
  const d = dir(); writeCache(d, KEY_A, { text: "SECRET-CONTEXT", etag: '"e"', fetchedAt: 1 });
  const raw = readFileSync(cacheFile(d, KEY_A));
  assert.equal(raw.includes(Buffer.from("SECRET-CONTEXT")), false, "no plaintext on disk");
  assert.equal(readCache(d, KEY_A).text, "SECRET-CONTEXT");
  assert.equal(decryptCache(KEY_B, raw), null, "another key cannot read it");
  const tampered = Buffer.from(raw); tampered[tampered.length - 1] ^= 1;
  assert.equal(decryptCache(KEY_A, tampered), null, "tampering is detected");
  assert.equal(readCache(d, KEY_B), null, "key B has its own file and sees nothing");
});

test("not set up or malformed key: nothing printed, no network", async () => {
  const f = counter(() => reply(200, {}));
  assert.equal(await sessionText({ store: store(null), dir: dir(), fetchImpl: f }), null);
  assert.equal(await sessionText({ store: store("sao_" + "a".repeat(64)), dir: dir(), fetchImpl: f }), null);
  assert.equal(f.calls.length, 0);
});

test("fresh fetch prints the text and caches it; within 15 min no replay or network; after it If-None-Match and 304 reuse", async () => {
  const d = dir(); const f = counter((_u, init) => init.headers["if-none-match"] ? reply(304) : reply(200, { status: "ok", text: "CTX", etag: '"e1"' }));
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: 1000, fetchImpl: f }), "CTX");
  const gap = await sessionText({ store: store(KEY_A), dir: d, now: 1000 + CACHE_TTL_MS - 1, fetchImpl: f });
  assert.match(gap, /not refreshed/);
  assert.doesNotMatch(gap, /CTX/);
  assert.equal(f.calls.length, 1);
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: 1000 + CACHE_TTL_MS + 1, fetchImpl: f }), "CTX");
  assert.equal(f.calls.length, 2); assert.equal(f.calls[1][1].headers["if-none-match"], '"e1"');
  assert.equal(f.calls[0][1].headers["x-selectd-prompt-index"], "2");
  assert.equal(f.calls[0][1].headers.authorization, `Bearer ${KEY_A}`); assert.equal(f.calls[0][1].method, "POST");
});

test("401 deletes the cache and prints nothing; not_available prints nothing", async () => {
  const d = dir(); writeCache(d, KEY_A, { text: "OLD", etag: '"e"', fetchedAt: 0 });
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: CACHE_TTL_MS * 2, fetchImpl: () => reply(401, { error: "unauthorized" }) }), null);
  assert.equal(readCache(d, KEY_A), null);
  assert.equal(await sessionText({ store: store(KEY_A), dir: dir(), fetchImpl: () => reply(200, { status: "not_available" }) }), null);
});

test("network failure or timeout: no stale context; never throws", async () => {
  const d = dir(); writeCache(d, KEY_A, { text: "STALE", etag: null, fetchedAt: 0 });
  writeFileSync(indexFile(d), "{}");
  const boom = () => Promise.reject(new Error("offline"));
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: CACHE_TTL_MS + 5, fetchImpl: boom }), null);
  assert.equal(existsSync(indexFile(d)), false, "no stale index after refresh failure");
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: 25 * 3600 * 1000, fetchImpl: boom }), null);
  const hang = (_u, init) => new Promise((_r, rej) => init.signal.addEventListener("abort", () => rej(new Error("aborted"))));
  const t0 = Date.now();
  assert.equal(await sessionText({ store: store(KEY_A), dir: dir(), fetchImpl: hang }), null);
  assert.ok(Date.now() - t0 < HTTP_TIMEOUT_MS + 1000, "gives up after the HTTP budget");
  assert.equal(await sessionText({ store: { get: () => { throw new Error("store broken"); } }, dir: dir(), fetchImpl: boom }), null);
});

test("context above the hook limit is not printed (Claude Code would move it to a file)", async () => {
  const big = "x".repeat(MAX_CONTEXT_CHARS + 1);
  assert.equal(await sessionText({ store: store(KEY_A), dir: dir(), fetchImpl: () => reply(200, { status: "ok", text: big, etag: null }) }), null);
});

test("expiry note from day 76 after storing, and the hook output is the SessionStart JSON form", async () => {
  const day = 86400000; const stored = Date.parse("2026-01-01T00:00:00Z");
  assert.equal(expiryNote({ storedAt: "2026-01-01T00:00:00Z" }, stored + 75 * day), "");
  assert.match(expiryNote({ storedAt: "2026-01-01T00:00:00Z" }, stored + 80 * day), /stored 80 days ago/);
  const d = dir(); writeMeta(d, { storedAt: "2026-01-01T00:00:00Z" });
  const t = await sessionText({ store: store(KEY_A), dir: d, now: stored + 80 * day, fetchImpl: () => reply(200, { status: "ok", text: "CTX", etag: null }) });
  assert.match(t, /^CTX\nNote for the user/);
  const start = JSON.parse(hookOutput("T")).hookSpecificOutput;
  assert.equal(start.hookEventName, "SessionStart");
  assert.ok(start.additionalContext.startsWith("T\n"));
  assert.match(start.additionalContext, /export:agent_rules.*scope: premises/);
});

test("key store passes the key only on stdin, never as an argument (all three platforms)", () => {
  const calls = []; const run = (cmd, args, opts) => { calls.push({ cmd, args, input: opts?.input }); return { status: 0, stdout: "BLOB" }; };
  const d = dir();
  for (const platform of ["win32", "darwin", "linux"]) keyStore({ platform, run, dir: d }).set(KEY_A);
  for (const c of calls) assert.equal(c.args.some((a) => a.includes(KEY_A)), false, `${c.cmd} got the key as an argument`);
  assert.ok(calls.every((c) => typeof c.input === "string" && c.input.includes(KEY_A)), "key goes over stdin");
});

test("review fixes: unwritable cache still shows the context; future fetchedAt is stale; all caches removed; store verified", async () => {
  const fileNotDir = join(dir(), "plain-file"); writeFileSync(fileNotDir, "x");
  assert.equal(await sessionText({ store: store(KEY_A), dir: fileNotDir, fetchImpl: () => reply(200, { status: "ok", text: "CTX", etag: null }) }), "CTX");
  const d = dir(); writeCache(d, KEY_A, { text: "OLD", etag: null, fetchedAt: 10 * CACHE_TTL_MS });
  const f = counter(() => reply(200, { status: "ok", text: "NEW", etag: null }));
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: 1000, fetchImpl: f }), "NEW"); assert.equal(f.calls.length, 1);
  writeCache(d, KEY_B, { text: "B", etag: null, fetchedAt: 1 }); removeAllCaches(d);
  assert.deepEqual(readdirSync(d).filter((x) => x.startsWith("session-")), []);
  assert.throws(() => storeAndVerify({ set() {}, get: () => null }, KEY_A), /did not keep/);
  storeAndVerify({ v: null, set(k) { this.v = k; }, get() { return this.v; } }, KEY_A);
});

// hermetic only on Windows (DPAPI blob under the overridden LOCALAPPDATA); elsewhere it would read the real Keychain/Secret Service
test("hook script: without a stored key it prints nothing and exits 0", { skip: process.platform !== "win32" }, () => {
  const empty = dir(); const script = fileURLToPath(new URL("./session-context.mjs", import.meta.url));
  const r = spawnSync(process.execPath, [script], { encoding: "utf8", timeout: 15000, env: { ...process.env, LOCALAPPDATA: empty, XDG_CACHE_HOME: empty } });
  assert.equal(r.status, 0); assert.equal(r.stdout, "");
  assert.equal(existsSync(join(empty, "selectd", "session-key.dpapi")), false);
});

test("review 2: bracketed paste and other escape sequences around the key are removed", () => {
  const ESC = String.fromCharCode(27); const key = "sak_" + "c".repeat(64);
  assert.equal(cleanKeyInput(ESC + "[200~" + key + ESC + "[201~"), key);
  assert.equal(cleanKeyInput("  " + key + String.fromCharCode(13)), key);
});

test("review 2: the Selectd call gets 8 s (Prod overview measured 3.6-7.4 s warm)", () => { assert.equal(HTTP_TIMEOUT_MS, 8000); });

test("v2 upgrade bypasses old v1 ETag once; fallback to an older server retains the cache TTL", async () => {
  const d = dir(), index = { v: 1, entries: [] };
  writeCache(d, KEY_A, { index, text: "legacy", etag: '"legacy"', fetchedAt: 100 });
  const f = counter(() => reply(200, { status: "ok", text: "fresh", index, etag: '"fresh"' }));
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: 200, fetchImpl: f }), "fresh");
  assert.match(await sessionText({ store: store(KEY_A), dir: d, now: 300, fetchImpl: f }), /not refreshed/);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0][1].headers["if-none-match"], undefined);
  const retry = counter(() => reply(200, { status: "ok", text: "v2", index: {v:2, entries:[]} }));
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: 201 + CACHE_TTL_MS, fetchImpl: retry }), "v2");
  assert.equal(retry.calls[0][1].headers["if-none-match"], undefined);
  assert.equal(readCache(d, KEY_A).index.v, 2);
});

test("review: refresh failure and renewal note never push a legacy context past the client ceiling", async () => {
  const d = dir(), now = Date.parse("2026-03-25T00:00:00Z");
  writeMeta(d, { storedAt: "2026-01-01T00:00:00Z" });
  writeCache(d, KEY_A, { text: "x".repeat(9400), fetchedAt: now - CACHE_TTL_MS - 1, etag: '"old"' });
  const t = await sessionText({ store: store(KEY_A), dir: d, now, fetchImpl: () => reply(503, {}) });
  assert.equal(t, null);
  const logs = [];
  const fresh = await sessionText({ store: store(KEY_A), dir: d, now, log: msg => logs.push(msg),
    fetchImpl: () => reply(200, { status: "ok", text: "z".repeat(MAX_CONTEXT_CHARS) }) });
  assert.equal(fresh, "z".repeat(MAX_CONTEXT_CHARS));
  assert.equal(logs.length, 1);
  assert.match(logs[0], /renew/i);
});

test("two SessionStart processes: cooldown reaches user and agent without a second read or cached data", () => {
  const root = dir();
  const data = join(root, "selectd");
  mkdirSync(data);
  writeFileSync(join(data, "session-key.dpapi"), "fixture");
  const script = fileURLToPath(new URL("./session-context.mjs", import.meta.url));
  // Isolate both OS credential access and HTTP before loading the actual hook.
  const setup = `
    import child from "node:child_process";
    import { syncBuiltinESMExports } from "node:module";
    import { appendFileSync } from "node:fs";
    child.spawnSync = () => ({ status: 0, stdout: "sak_" + "a".repeat(64) });
    syncBuiltinESMExports();
    globalThis.fetch = async () => {
      appendFileSync("reads", "1");
      return Response.json({status:"ok", text:"<selectd_company_context>PRIVATE</selectd_company_context>",
        index:{v:2, entries:[]}, etag:'"demo"'});
    };
  `;
  const start = () => {
    const run = spawnSync(process.execPath, ["--import", "data:text/javascript," + encodeURIComponent(setup), script], {
      cwd: root, encoding: "utf8", timeout: 15000,
      env: { ...process.env, LOCALAPPDATA: root, XDG_CACHE_HOME: root },
    });
    assert.equal(run.status, 0);
    assert.equal(run.stderr, "");
    return JSON.parse(run.stdout);
  };
  const initial = start();
  assert.match(initial.hookSpecificOutput.additionalContext, /PRIVATE/);
  assert.equal(initial.systemMessage, undefined);
  const next = start();
  assert.equal(readFileSync(join(root, "reads"), "utf8"), "1");
  assert.equal(next.hookSpecificOutput.hookEventName, "SessionStart");
  assert.match(next.hookSpecificOutput.additionalContext, /not refreshed.*get_security_context/);
  assert.doesNotMatch(JSON.stringify(next), /PRIVATE|selectd_company_context|sak_/);
  assert.match(next.hookSpecificOutput.additionalContext, /scope: export:agent_rules.*scope: premises/);
  assert.doesNotMatch(next.systemMessage, /export:agent_rules/);
  assert.match(next.systemMessage, /Selectd.*15/);
});

test("Windows store isolates the module path for both read and write without changing the parent", () => {
  const prior = process.env.PSModulePath;
  try {
    process.env.PSModulePath = "synthetic-modules";
    const store = keyStore({ platform:"win32", dir:dir(), run: (_cmd, _args, opts) => {
      assert(!Object.keys(opts.env).some(k => k.toLowerCase() === "psmodulepath"));
      assert.equal(process.env.PSModulePath, "synthetic-modules");
      return { status:0, stdout:opts.input === KEY_A ? "encrypted" : KEY_A };
    } });
    store.set(KEY_A);
    assert.equal(store.get(), KEY_A);
    store.remove();
  } finally {
    if (prior === undefined) delete process.env.PSModulePath;
    else process.env.PSModulePath = prior;
  }
});

// v0.8.2: the export:agent_rules read becomes optional only with a live RULES line from the server. Harm if wrong: an agent edits
// without the company rules (older server, incomplete rules, cooldown) believing it has them.
test("rules reminder: optional export:agent_rules only with a live RULES line; every other case keeps the full reminder", () => {
  const live = "<selectd_company_context as_of=\"x\" ref=\"y\">\n- data\n</selectd_company_context>\nRULES rev 3fa9ead4 (7, live; receipt: export:agent_rules):\n- Deploy only from main.\n…[cut]: rule";
  const ctx = (t, cooldown) => JSON.parse(hookOutput(t, cooldown)).hookSpecificOutput.additionalContext;
  assert.ok(ctx(live).endsWith("Company rules above are live for this session. Follow the premises rule above. Stop on errors, omissions, truncation or conflicts."));
  assert.doesNotMatch(ctx(live), /scope: export:agent_rules/);
  for (const t of [
    "CTX without rules",                                                                     // older server
    "RULES: incomplete here. Call get_security_context scope export:agent_rules before changes.",
    "RULES: not in this overview. Call get_security_context scope export:agent_rules before changes.",
    "- RULES rev 3fa9ead4 (7, live; receipt: export:agent_rules):",                           // inside a data row: never trusted
    "RULES rev 3FA9EAD4 (7, live; receipt: export:agent_rules):",                             // malformed revision
  ]) assert.match(ctx(t), /scope: export:agent_rules and separately scope: premises/, t);
  // a cooldown notice never relaxes, even if a stale text carried the line
  assert.match(ctx(live, true), /scope: export:agent_rules and separately scope: premises/);
});

test("v0.8.6: keyId matches independent RFC 5869 HKDF-SHA256 vector and differs from raw SHA-256", () => {
  // Independent RFC 5869 HMAC-SHA256 Extract+Expand(salt="selectd-session-key-id-v1", ikm=KEY_A, info="key-id", L=8)
  assert.equal(keyId(KEY_A), "d7224d0cc7f18a89");
  assert.notEqual(keyId(KEY_A), "7a7aa67db93f0650", "must not equal raw SHA-256 prefix of KEY_A");
  assert.match(keyId(KEY_B), /^[0-9a-f]{16}$/);
  assert.notEqual(keyId(KEY_A), keyId(KEY_B));
});

test("v0.8.6: upgrade refresh and 401/not_available remove superseded legacy session-*.bin files", async () => {
  const d = dir();
  const legacy = join(d, "session-7a7aa67db93f0650.bin");
  writeFileSync(legacy, "legacy-v085-cache");
  assert.equal(await sessionText({ store: store(KEY_A), dir: d, now: 1000, fetchImpl: () => reply(200, { status: "ok", text: "FRESH", etag: '"e"' }) }), "FRESH");
  assert.equal(existsSync(legacy), false, "legacy raw-SHA256 cache file removed after upgrade refresh");
  assert.equal(existsSync(cacheFile(d, KEY_A)), true, "new HKDF cache file written");
  assert.deepEqual(readdirSync(d).filter((x) => x.startsWith("session-")), [`session-${keyId(KEY_A)}.bin`]);

  const d2 = dir();
  const legacy2 = join(d2, "session-7a7aa67db93f0650.bin");
  writeFileSync(legacy2, "legacy-v085-cache");
  assert.equal(await sessionText({ store: store(KEY_A), dir: d2, now: 1000, fetchImpl: () => reply(401, { error: "unauthorized" }) }), null);
  assert.equal(existsSync(legacy2), false, "legacy cache file removed on 401");

  const d3 = dir();
  const legacy3 = join(d3, "session-7a7aa67db93f0650.bin");
  writeFileSync(legacy3, "legacy-v085-cache");
  writeCache(d3, KEY_A, { text: "OLD", etag: '"e"', fetchedAt: 0 });
  writeFileSync(indexFile(d3), "{}");
  assert.equal(await sessionText({ store: store(KEY_A), dir: d3, now: CACHE_TTL_MS * 2, fetchImpl: () => reply(200, { status: "not_available" }) }), null);
  assert.equal(existsSync(legacy3), false, "legacy cache file removed on not_available");
  assert.equal(existsSync(cacheFile(d3, KEY_A)), false, "active cache file removed on not_available");
  assert.equal(existsSync(indexFile(d3)), false, "index file removed on not_available");
});
