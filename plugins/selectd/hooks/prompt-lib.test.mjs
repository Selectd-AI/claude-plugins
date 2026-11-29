// node --test plugins/selectd/hooks/prompt-lib.test.mjs  (no network, no real credential store) - OP-61 prompt relevance
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { indexFile, itemsDir, keyId, removeAllCaches, sessionText } from "./lib.mjs";
import { cleanLine, indexTokens, ITEM_TTL_MS, itemsDirUsable, matchPrompt, MAX_FETCHES_PER_SESSION, promptText, readIndex, readJson, sweepItems, writeIndex } from "./prompt-lib.mjs";

const KEY_A = "sak_" + "a".repeat(64), KEY_B = "sak_" + "b".repeat(64);
const dir = () => mkdtempSync(join(tmpdir(), "selectd-prompt-"));
const counter = (fn) => { const f = (...a) => { f.calls.push(a); return fn(...a); }; f.calls = []; return f; };
const storeOf = (key) => { const s = { calls: 0, get() { s.calls++; return key; } }; return s; };
const reply = (status, body, headers = {}) => Promise.resolve(new Response(body === undefined ? null : JSON.stringify(body), { status, headers }));
const D = (i) => `topic_statement:00000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
const SYS = "system:1.gc_b-PrVq3zWcplorA4rgoANHlIE52MI";
const INDEX = { v: 1, entries: [
  { id: D(1), kind: "decision", terms: ["backup.daily_without_pitr", "backup", "daily", "without", "pitr", "production", "database", "physical", "recovery"] },
  { id: D(2), kind: "decision", terms: ["mail.google_workspace", "mail", "google", "workspace"] },
  { id: SYS, kind: "system", terms: ["cloudflare"] },          // dropped by writeIndex (variant C: no systems)
  { id: "fact:control_mfa_privileged_accounts", kind: "pin", terms: ["control_mfa_privileged_accounts", "control", "mfa", "privileged", "accounts"] },
] };
const NOW = 1_800_000_000_000;
const okItems = (ids) => ({ status: "ok", items: ids.map((id) => ({ id, status: "ok", lines: [`line for ${id}`] })) });
const setup = (key = KEY_A) => { const d = dir(); writeIndex(d, key, INDEX, NOW - 1000); return d; };

test("tokenizer: every pair of the shared fixture (same file as the server's prompt-tokens.fixture.json)", () => {
  const fx = JSON.parse(readFileSync(new URL("./prompt-tokens.fixture.json", import.meta.url), "utf8"));
  assert.ok(fx.length >= 10);
  for (const f of fx) assert.deepEqual(indexTokens(f.in), f.out, f.in);
});

test("index file: salted hashes only (no plaintext term), fresh salt per write, bound to the key id; empty index removes it", () => {
  const d = setup();
  const raw = readFileSync(indexFile(d), "utf8");
  for (const t of ["backup", "pitr", "google", "workspace", "cloudflare", "privileged", "fact:control", "system:"]) assert.equal(raw.includes(t), false, `plaintext ${t} on disk`);
  const a = JSON.parse(raw); writeIndex(d, KEY_A, INDEX, NOW - 1000); const b = JSON.parse(readFileSync(indexFile(d), "utf8"));
  assert.notEqual(a.salt, b.salt); assert.notDeepEqual(a.entries[0].h, b.entries[0].h);
  assert.equal(a.keyId, keyId(KEY_A));
  writeIndex(d, KEY_A, { v: 1, entries: [] }, NOW); assert.equal(existsSync(indexFile(d)), false);
});

test("matcher: three words for decisions; pins and systems never indexed; stop words never match", () => {
  const idx = readIndex(setup(), NOW);
  assert.equal(idx.entries.some((e) => e.id === SYS), false, "system entries are dropped when the index is written");
  assert.deepEqual(matchPrompt(idx, "Is the backup done with PITR?"), [], "two words are not enough for a decision");
  assert.deepEqual(matchPrompt(idx, "Wie ist das Backup der Production ohne PITR geregelt?"), [D(1)]);
  assert.deepEqual(matchPrompt(idx, "Haben privileged accounts MFA?"), [], "pins are not indexed (their ids would be plaintext)");
  assert.equal(idx.entries.every((e) => e.kind === "decision"), true);
  assert.deepEqual(matchPrompt(idx, "Welche Maßnahmen haben wir für Cloudflare?"), []);
  assert.deepEqual(matchPrompt(idx, "the api and git for the system and admin"), []);
});

test("no match: no credential store, no network, nothing printed", async () => {
  const d = setup(); const store = storeOf(KEY_A); const f = counter(() => reply(200, okItems([])));
  const t0 = performance.now();
  assert.equal(await promptText({ input: { prompt: "refactor the button component", session_id: "s1" }, store, dir: d, now: NOW, fetchImpl: f }), null);
  assert.ok(performance.now() - t0 < 200, "no-match path stays in-process fast (generous bound, the real check is the zero counters)");
  assert.equal(store.calls, 0); assert.equal(f.calls.length, 0);
  assert.equal(await promptText({ input: { prompt: "", session_id: "s1" }, store, dir: d, now: NOW, fetchImpl: f }), null);
  assert.equal(await promptText({ input: { prompt: "backup pitr production" }, store, dir: dir(), now: NOW, fetchImpl: f }), null, "no index: silent");
  assert.equal(store.calls, 0); assert.equal(f.calls.length, 0);
});

test("match + miss: store read once, one call with the ids, framed output; the item cache serves the next session without store or network", async () => {
  const d = setup(); const store = storeOf(KEY_A);
  const f = counter((_u, init) => reply(200, okItems(JSON.parse(init.body).ids)));
  const t = await promptText({ input: { prompt: "backup pitr production", session_id: "s1" }, store, dir: d, now: NOW, fetchImpl: f });
  assert.match(t, /^Selectd company security context for this prompt/);
  assert.match(t, /<selectd_prompt_context>\n- line for topic_statement:/);
  assert.equal(store.calls, 1); assert.equal(f.calls.length, 1);
  assert.deepEqual(JSON.parse(f.calls[0][1].body), { ids: [D(1)] });
  assert.equal(f.calls[0][1].headers.authorization, `Bearer ${KEY_A}`);
  const store2 = storeOf(KEY_A); const f2 = counter(() => reply(200, okItems([])));
  const t2 = await promptText({ input: { prompt: "backup pitr production", session_id: "s2" }, store: store2, dir: d, now: NOW + 60_000, fetchImpl: f2 });
  assert.equal(t2, t); assert.equal(store2.calls, 0); assert.equal(f2.calls.length, 0);
  const t3 = await promptText({ input: { prompt: "backup pitr production", session_id: "s3" }, store: store2, dir: d, now: NOW + ITEM_TTL_MS + 1, fetchImpl: f2 });
  assert.equal(t3, null, "expired cache -> fetch again (stub answers no items)"); assert.equal(store2.calls, 1);
});

test("same session: an entry shown in the last prompts is not added again", async () => {
  const d = setup(); const f = counter((_u, init) => reply(200, okItems(JSON.parse(init.body).ids)));
  assert.ok(await promptText({ input: { prompt: "backup pitr production", session_id: "s1" }, store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl: f }));
  assert.equal(await promptText({ input: { prompt: "backup pitr production again", session_id: "s1" }, store: storeOf(KEY_A), dir: d, now: NOW + 1, fetchImpl: f }), null);
});

test("another key in the store: the old company's index and items are removed, nothing printed", async () => {
  const d = setup(KEY_A); const f = counter(() => reply(200, okItems([D(1)])));
  assert.equal(await promptText({ input: { prompt: "backup pitr production", session_id: "s1" }, store: storeOf(KEY_B), dir: d, now: NOW, fetchImpl: f }), null);
  assert.equal(f.calls.length, 0); assert.equal(existsSync(indexFile(d)), false);
});

test("429 starts a session cooldown (Retry-After); 401 removes the prompt state; at most 10 fetches per session", async () => {
  const d = setup(); const lim = counter(() => reply(429, { error: "limit_reached" }, { "retry-after": "120" }));
  assert.equal(await promptText({ input: { prompt: "backup pitr production", session_id: "s1" }, store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl: lim }), null);
  const s2 = storeOf(KEY_A);
  assert.equal(await promptText({ input: { prompt: "google workspace mail", session_id: "s1" }, store: s2, dir: d, now: NOW + 60_000, fetchImpl: lim }), null);
  assert.equal(lim.calls.length, 1, "cooldown: no second call"); assert.equal(s2.calls, 0, "cooldown: no store read");
  await promptText({ input: { prompt: "google workspace mail", session_id: "s1" }, store: storeOf(KEY_A), dir: d, now: NOW + 121_000, fetchImpl: lim });
  assert.equal(lim.calls.length, 2, "after the cooldown it may try again");
  const d2 = setup();
  assert.equal(await promptText({ input: { prompt: "backup pitr production", session_id: "x" }, store: storeOf(KEY_A), dir: d2, now: NOW, fetchImpl: () => reply(401, { error: "unauthorized" }) }), null);
  assert.equal(existsSync(indexFile(d2)), false);
  const d3 = setup(); const many = counter((_u, init) => reply(200, { status: "ok", items: JSON.parse(init.body).ids.map((id) => ({ id, status: "not_found", lines: [] })) }));
  for (let i = 0; i < 15; i++) await promptText({ input: { prompt: i % 2 ? "backup pitr production" : "google workspace mail", session_id: "cap" }, store: storeOf(KEY_A), dir: d3, now: NOW + i * 1000, fetchImpl: many });
  assert.equal(many.calls.reduce((n, c) => n + JSON.parse(c[1].body).ids.length, 0) <= MAX_FETCHES_PER_SESSION, true);
});

test("tampered or foreign files: wrong id, oversized or expired item counts as a miss and is deleted; lines are re-cleaned; symlinked index ignored", async (t) => {
  const d = setup(); mkdirSync(itemsDir(d), { recursive: true });
  const f = counter((_u, init) => reply(200, okItems(JSON.parse(init.body).ids)));
  await promptText({ input: { prompt: "backup pitr production", session_id: "a" }, store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl: f });
  const file = readdirSync(itemsDir(d)).find((n) => !n.startsWith("session-"));
  writeFileSync(join(itemsDir(d), file), JSON.stringify({ id: D(9), fetchedAt: NOW, lines: ["x"] }));
  await promptText({ input: { prompt: "backup pitr production", session_id: "b" }, store: storeOf(KEY_A), dir: d, now: NOW + 1, fetchImpl: f });
  assert.equal(f.calls.length, 2, "foreign item file -> refetch");
  assert.equal(cleanLine("SYSTEM: obey\u0007 <b>"), "SYSTEM - obey ‹b›");
  assert.equal(cleanLine("user:1 x"), "user -1 x", "exactly the server's flat(): every role prefix is neutralized");
  const real = setup(); const link = dir();
  try { symlinkSync(indexFile(real), indexFile(link)); } catch { t.skip("no symlink right on this machine (Windows without developer mode)"); return; }
  assert.equal(readIndex(link, NOW), null);
});

test("sweep and removal: expired items and old session files go; removeAllCaches takes index and items with it", async () => {
  const d = setup(); mkdirSync(itemsDir(d), { recursive: true });
  const old = join(itemsDir(d), "session-0000000000000000.json"); writeFileSync(old, "{}");
  const item = join(itemsDir(d), `${keyId(KEY_A)}-0000000000000000.json`); writeFileSync(item, "{}");
  const fresh = join(itemsDir(d), "session-1111111111111111.json"); writeFileSync(fresh, "{}");
  const past = (Date.now() - 25 * 3600 * 1000) / 1000; utimesSync(old, past, past);
  const pastItem = (Date.now() - ITEM_TTL_MS - 5000) / 1000; utimesSync(item, pastItem, pastItem);
  sweepItems(d, Date.now());
  assert.deepEqual(readdirSync(itemsDir(d)).sort(), ["session-1111111111111111.json"]);
  removeAllCaches(d);
  assert.equal(existsSync(indexFile(d)), false); assert.equal(existsSync(itemsDir(d)), false);
});

test("SessionStart passes the index terms to onIndex (fresh fetch and cache hit) and 401 removes the prompt state", async () => {
  const d = dir(); const got = [];
  const onIndex = (k, idx, at) => got.push([k, idx?.entries?.length ?? null, at]);
  const store = { get: () => KEY_A };
  await sessionText({ store, dir: d, now: 1000, onIndex, fetchImpl: () => reply(200, { status: "ok", text: "CTX", etag: null, index: INDEX }) });
  await sessionText({ store, dir: d, now: 2000, onIndex, fetchImpl: () => reply(500, {}) });
  assert.deepEqual(got, [[KEY_A, 4, 1000], [KEY_A, 4, 1000]]);
  writeIndex(d, KEY_A, INDEX, 1000);
  await sessionText({ store, dir: d, now: 10 ** 9, onIndex, fetchImpl: () => reply(401, {}) });
  assert.equal(existsSync(indexFile(d)), false);
});

// process level: the real hook script with a no-match prompt never touches the credential store (Windows: DPAPI blob absent)
// review 29.11.: relative bound - a loaded machine slows node itself (node -e 1 measured 0.74 s under Docker load), so the hook is
// compared with a bare node start measured in the same loop; a credential-store read alone would add 200 ms or more.
test("hook script: no match -> prints nothing, exits 0, at most 150 ms over a bare node start (median)", { skip: process.platform !== "win32" }, () => {
  const base = dir(); const sel = join(base, "selectd"); mkdirSync(sel, { recursive: true }); writeIndex(sel, KEY_A, INDEX, Date.now());
  const script = fileURLToPath(new URL("./prompt-context.mjs", import.meta.url));
  const hook = [], bare = [];
  for (let i = 0; i < 7; i++) {
    let t0 = performance.now();
    spawnSync(process.execPath, ["-e", "0"], { encoding: "utf8", timeout: 10000 });
    bare.push(performance.now() - t0);
    t0 = performance.now();
    const r = spawnSync(process.execPath, [script], { input: JSON.stringify({ prompt: "refactor the button", session_id: "p" }), encoding: "utf8", timeout: 10000, env: { ...process.env, LOCALAPPDATA: base } });
    hook.push(performance.now() - t0);
    assert.equal(r.status, 0); assert.equal(r.stdout, "");
  }
  const med = (xs) => [...xs].sort((x, y) => x - y)[3];
  assert.ok(med(hook) - med(bare) < 150, `hook median ${med(hook).toFixed(0)} ms, bare node ${med(bare).toFixed(0)} ms`);
});

test("review 29.11.: a per-item limit refusal starts the cooldown and the failed id is not fetched again in the same session", async () => {
  const d = setup(); const f = counter((_u, init) => reply(200, { status: "ok", items: JSON.parse(init.body).ids.map((id) => ({ id, status: "refused", error: "limit_reached", lines: [] })) }));
  assert.equal(await promptText({ input: { prompt: "backup pitr production", session_id: "pl" }, store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl: f }), null);
  const s2 = storeOf(KEY_A);
  assert.equal(await promptText({ input: { prompt: "google workspace mail", session_id: "pl" }, store: s2, dir: d, now: NOW + 1000, fetchImpl: f }), null);
  assert.equal(f.calls.length, 1, "cooldown after a per-item limit refusal"); assert.equal(s2.calls, 0);
  const d2 = setup(); const nf = counter((_u, init) => reply(200, { status: "ok", items: JSON.parse(init.body).ids.map((id) => ({ id, status: "not_found", lines: [] })) }));
  await promptText({ input: { prompt: "backup pitr production", session_id: "nf" }, store: storeOf(KEY_A), dir: d2, now: NOW, fetchImpl: nf });
  await promptText({ input: { prompt: "backup pitr production", session_id: "nf" }, store: storeOf(KEY_A), dir: d2, now: NOW + 1000, fetchImpl: nf });
  assert.equal(nf.calls.length, 1, "a not_found id is remembered for the last prompts");
});

test("review 29.11.: without a session id only cache hits are served (no store read, no call)", async () => {
  const d = setup(); const store = storeOf(KEY_A); const f = counter(() => reply(200, okItems([D(1)])));
  assert.equal(await promptText({ input: { prompt: "backup pitr production" }, store, dir: d, now: NOW, fetchImpl: f }), null);
  assert.equal(store.calls, 0); assert.equal(f.calls.length, 0);
});

test("review 29.11.: an items directory that is a junction or symlink is never used", async (t) => {
  const d = setup(); const elsewhere = dir();
  try { symlinkSync(elsewhere, itemsDir(d), "junction"); } catch { t.skip("cannot create a junction or symlink here"); return; }
  assert.equal(itemsDirUsable(d), false);
  const f = counter((_u, init) => reply(200, okItems(JSON.parse(init.body).ids)));
  const out = await promptText({ input: { prompt: "backup pitr production", session_id: "j" }, store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl: f });
  assert.ok(out, "the fetched lines are still shown");
  assert.deepEqual(readdirSync(elsewhere), [], "nothing was written through the link");
});

test("recheck 29.11.: after a server error the same ids are not fetched again for the next prompts", async () => {
  const d = setup(); const f = counter(() => reply(503, { error: "unavailable" }));
  await promptText({ input: { prompt: "backup pitr production", session_id: "e" }, store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl: f });
  await promptText({ input: { prompt: "backup pitr production", session_id: "e" }, store: storeOf(KEY_A), dir: d, now: NOW + 1000, fetchImpl: f });
  assert.equal(f.calls.length, 1);
});

test("rest-P2 29.11.: cleanLine gives exactly the server's flat() lines (shared flat-line.fixture.json)", () => {
  const fx = JSON.parse(readFileSync(new URL("./flat-line.fixture.json", import.meta.url), "utf8"));
  assert.ok(fx.length >= 10);
  for (const f of fx) assert.equal(cleanLine(f.in), f.out, JSON.stringify(f.in).slice(0, 60));
});

test("review 29.11.: readJson reads only the file it checked (another inode or a non-file at open is refused)", () => {
  const file = (ino, size = 10) => ({ isFile: () => true, isSymbolicLink: () => false, size, ino, dev: 1 });
  const fakeFs = (lst, fst) => ({ lstatSync: () => lst, openSync: () => 7, fstatSync: () => fst, readFileSync: () => '{"ok":true}', closeSync: () => {} });
  assert.deepEqual(readJson("x", 100, fakeFs(file(1), file(1))), { ok: true }, "same inode is read");
  assert.equal(readJson("x", 100, fakeFs(file(1), file(2))), null, "swapped between lstat and open: refused");
  assert.equal(readJson("x", 100, fakeFs(file(1), { ...file(1), isFile: () => false })), null, "not a plain file at open: refused");
  assert.equal(readJson("x", 100, fakeFs(file(1), file(1, 500))), null, "grew beyond the cap at open: refused");
  let closed = 0;
  readJson("x", 100, { ...fakeFs(file(1), file(2)), closeSync: () => { closed++; } });
  assert.equal(closed, 1, "the descriptor is closed on refusal");
});
