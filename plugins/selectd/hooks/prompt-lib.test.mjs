// node --test plugins/selectd/hooks/prompt-lib.test.mjs  (no network, no real credential store) - OP-61 prompt relevance
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { indexFile, itemsDir, keyId, removeAllCaches, sessionText } from "./lib.mjs";
import { concepts, cleanLine, indexTokens, ITEM_TTL_MS, itemsDirUsable, matchPrompt, MAX_FETCHES_PER_SESSION, promptText, readIndex, readJson, sweepItems, writeIndex } from "./prompt-lib.mjs";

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
  assert.equal(a.keyId, `v2:${keyId(KEY_A)}`);
  assert.equal(readIndex(d, NOW).keyId, keyId(KEY_A));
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

test("match + miss: store read once, one call with the ids, framed output; next session must reauthorize", async () => {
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
  assert.equal(t2, null); assert.equal(store2.calls, 1); assert.equal(f2.calls.length, 1);
  const t3 = await promptText({ input: { prompt: "backup pitr production", session_id: "s3" }, store: store2, dir: d, now: NOW + ITEM_TTL_MS + 1, fetchImpl: f2 });
  assert.equal(t3, null, "expired cache -> fetch again (stub answers no items)"); assert.equal(store2.calls, 2);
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

test("tampered or foreign files: legacy plaintext ignored; lines are re-cleaned; symlinked index ignored", async (t) => {
  const d = setup(); mkdirSync(itemsDir(d), { recursive: true });
  const f = counter((_u, init) => reply(200, okItems(JSON.parse(init.body).ids)));
  await promptText({ input: { prompt: "backup pitr production", session_id: "a" }, store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl: f });
  assert(readdirSync(itemsDir(d)).every(n => n.startsWith("session-")));
  const file = "legacy.json";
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

test("SessionStart passes the index terms to onIndex (fresh fetch and authorized 304) and 401 removes the prompt state", async () => {
  const d = dir(); const got = [];
  const onIndex = (k, idx, at) => got.push([k, idx?.entries?.length ?? null, at]);
  const store = { get: () => KEY_A };
  await sessionText({ store, dir: d, now: 1000, onIndex, fetchImpl: () => reply(200, { status: "ok", text: "CTX", etag: '"v1"', index: { ...INDEX, v: 2 } }) });
  await sessionText({ store, dir: d, now: 2000000, onIndex, fetchImpl: (_url, init) => init.headers["if-none-match"] ? reply(304) : reply(400, {}) });
  assert.deepEqual(got, [[KEY_A, 4, 1000], [KEY_A, 4, 2000000]]);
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

test("review 29.11.: without a session id the hook stays silent (no store read, no call)", async () => {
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

test("v2 concepts match the server and do not duplicate synonyms", () => {
  for (const f of JSON.parse(readFileSync(new URL("./prompt-concepts.fixture.json", import.meta.url), "utf8"))) {
    assert.deepEqual(concepts(f.in), f.out);
  }
});

test("v2: system and rationale alone stay silent, a specific pair matches once, no plaintext on disk", async () => {
  const d = dir(), id = D(1).replace("topic_statement:", "measure:");
  const source = { v: 2, entries: [{ id, kind: "measure", terms: ["database", "backup"], support: ["payroll", "pitr"] },
    { id: SYS, kind: "system", terms: ["payroll", "pitr"] }] };
  writeIndex(d, KEY_A, source, NOW);
  const raw = readFileSync(indexFile(d), "utf8");
  assert.doesNotMatch(raw, /payroll|backup|database|pitr|system:/);
  const ix = readIndex(d, NOW);
  for (const q of ["Payroll PITR", "Backup Sicherung Datensicherung", "Payroll Backup", "Not-Aus"]) assert.deepEqual(matchPrompt(ix, q), []);
  assert.deepEqual(matchPrompt(ix, "Datenbank-Backup"), [id]);
  const fetchImpl = counter(() => reply(200, okItems([id])));
  const opts = { store: storeOf(KEY_A), dir: d, now: NOW, fetchImpl };
  for (const session_id of ["first", "second"]) {
    assert(await promptText({ ...opts, input: { session_id, prompt: "Datenbank-Backup" } }));
  }
  assert.equal(fetchImpl.calls.length, 2, "revalidate measures instead of replaying a potentially revoked control");
});

test("v2: security IDs outrank word matches, support breaks ties and at most three IDs are returned", () => {
  const d = dir();
  const entries = [1, 2, 3, 4].map((i) => ({
    id: D(i), kind: "decision", terms: ["database", "backup"], support: i === 4 ? ["dnssec"] : [],
  }));
  entries.push({ id: D(5), kind: "decision", terms: ["cve-2026-12345"], support: [] });
  writeIndex(d, KEY_A, { v: 2, entries }, NOW);
  const ix = readIndex(d, NOW);
  assert.deepEqual(matchPrompt(ix, "CVE-2026-12345 Datenbank-Backup DNSSEC"), [D(5), D(4), D(1)]);
  assert.deepEqual(matchPrompt(ix, "backup backup backups Sicherung DNSSEC"), []);
});

test("review: after five other hits suppress same-session measure bursts without replaying plaintext", async () => {
  const d = dir(), id = D(1).replace("topic_statement:", "measure:");
  const entries = [{ id, kind: "measure", terms: ["database", "backup"] },
    ...Array.from({ length: 5 }, (_, i) => ({ id: D(i + 2), kind: "decision", terms: ["dnssec", "record" + i] }))];
  writeIndex(d, KEY_A, { v: 2, entries }, NOW);
  const f = counter((_u, init) => reply(200, okItems(JSON.parse(init.body).ids)));
  const store = storeOf(KEY_A);
  const ask = (prompt, elapsed) => promptText({ input: { prompt, session_id: "one" }, dir: d, now: NOW + elapsed, store, fetchImpl: f });
  assert.ok(await ask("Datenbank-Backup", 0));
  for (let i = 0; i < 5; i++) assert.ok(await ask("dnssec record" + i, 1000 + i));
  assert.equal(await ask("Datenbank-Backup", 59999), null);
  assert.equal(f.calls.length, 6);
  assert.equal(store.calls, 6);
  assert.ok(await ask("Datenbank-Backup", 60000));
  assert.equal(f.calls.length, 7);
});

test("v2: local intent needs an anchor and a unique primary evidence pair", () => {
  const d = dir();
  const entry = (i, terms, support = []) => ({ id: D(i), kind: "decision", terms, support });
  const match = (entries, q) => {
    writeIndex(d, KEY_A, { v: 2, entries }, NOW);
    return matchPrompt(readIndex(d, NOW), q);
  };
  const b = entry(1, ["backup", "pitr"]);
  assert.deepEqual(match([b], "Datensicherung und Wiederherstellung prüfen"), [D(1)]);
  assert.deepEqual(match([b], "Backup"), []);
  assert.deepEqual(match([entry(1, ["backup", "pitr", "azure"])], "AWS backup restore"), []);
  assert.deepEqual(match([entry(1, ["backup", "database"], ["azure"])], "AWS database backup"), []);
  assert.deepEqual(match([entry(1, ["backup", "database"], ["azure"])], "Azure database backup"), [D(1)]);
  assert.deepEqual(match([b, entry(2, ["backup", "recovery"])], "Backup restore"), []);
  assert.deepEqual(match([entry(1, ["backup"], ["pitr"])], "Backup restore"), []);
  assert.deepEqual(match([entry(1, ["mfa", "platform"])], "Admin MFA bei Okta"), []);
  assert.deepEqual(match([entry(1, ["mfa", "account"], ["okta"])], "Admin MFA bei Okta"), [D(1)]);
  assert.deepEqual(match([entry(1, ["github", "branch"])], "Deploy via GitLab"), []);
  assert.deepEqual(match([entry(1, ["github", "branch"])], "Deployment via GitHub"), [D(1)]);
  assert.deepEqual(match([entry(1, ["canary", "exfiltration"])], "Köderfirma und Abflussalarm"), [D(1)]);
  const direct = entry(3, ["github", "deployment", "approvals"]);
  const related = entry(4, ["github", "secret"]);
  const query = "GitHub deployment approvals";
  assert.deepEqual(match([direct, related], query), [D(3), D(4)]);
  assert.deepEqual(match([direct, related, entry(5, ["github", "branch"])], query), [D(3)]);
  assert.deepEqual(match([direct, entry(6, ["gitlab", "secret"])], query), [D(3)]);
  assert.deepEqual(match([b, entry(2, ["cve-2026-12345"])], "Backup restore CVE-2026-12345"), [D(2)]);
});

test("provider anchors use the same normalized words for CamelCase, provider names and mismatches", () => {
  const d = dir();
  const entries = [
    { id: D(1), kind: "decision", terms: ["aws", "secret"] },
    { id: D(2), kind: "decision", terms: ["github", "branch"] },
    { id: D(3), kind: "decision", terms: ["azure", "backup", "database"] },
  ];
  writeIndex(d, KEY_A, { v: 2, entries }, NOW);
  const ix = readIndex(d, NOW);
  for (const prompt of ["aws key", "awsKey", "AWSKey"]) assert.deepEqual(matchPrompt(ix, prompt), [D(1)], prompt);
  for (const prompt of ["GitHub deployment", "githubDeployment", "GitHubDeployment"]) {
    assert.deepEqual(matchPrompt(ix, prompt), [D(2)], prompt);
  }
  for (const prompt of ["AWS database backup", "awsDatabase backup", "githubToken database backup", "GitHub database backup"]) {
    assert.deepEqual(matchPrompt(ix, prompt), [], prompt);
  }
});

test("a missing or revoked credential cannot replay a previously delivered decision", async () => {
  const d = setup();
  const run = (session_id, key, fetchImpl) => promptText({
    input: { prompt: "backup pitr production", session_id }, store: storeOf(key), dir: d, now: NOW, fetchImpl,
  });
  assert.ok(await run("initial", KEY_A, () => reply(200, okItems([D(1)]))));
  const denied = counter(() => reply(401, {}));
  assert.equal(await run("missing", null, denied), null);
  assert.equal(denied.calls.length, 0);
  assert.equal(await run("revoked", KEY_A, denied), null);
  assert.equal(denied.calls.length, 1);
  assert.equal(existsSync(indexFile(d)), false);
});

test("transient measure failure permits the next prompt to retry within the session budget", async () => {
  const d = dir(), id = D(1).replace("topic_statement:", "measure:");
  writeIndex(d, KEY_A, { v: 2, entries: [{ id, kind: "measure", terms: ["database","backup"] }] }, NOW);
  let count = 0;
  const ask = () => promptText({ input: { prompt: "Datenbank-Backup", session_id: "one" }, dir: d, now: NOW,
    store: storeOf(KEY_A), fetchImpl: () => ++count === 1 ? reply(503, {}) : reply(200, okItems([id])) });
  assert.equal(await ask(), null);
  assert.ok(await ask());
  assert.equal(await ask(), null);
  assert.equal(count, 2);
});

test("v0.8.6: legacy v0.8.5 index is ignored without wiping session counters; v2 index is ignored by v0.8.5 regex", async () => {
  const d = dir();
  // Seed a v0.8.5-format index.json (bare 16-hex keyId without "v2:") and an existing session counter file.
  writeFileSync(indexFile(d), JSON.stringify({ v: 1, keyId: "7a7aa67db93f0650", salt: "0".repeat(32), fetchedAt: NOW - 1000, entries: [{ id: D(1), kind: "decision", h: ["0".repeat(12)] }] }));
  mkdirSync(itemsDir(d), { recursive: true });
  const sessFile = join(itemsDir(d), "session-1111111111111111.json");
  const sessPayload = JSON.stringify({ measures: [], recent: [], fetches: 7, cooldownUntil: NOW + 60_000 });
  writeFileSync(sessFile, sessPayload);

  assert.equal(readIndex(d, NOW), null, "legacy v0.8.5 index is rejected before any store read");
  const s = storeOf(KEY_A);
  const f = counter(() => reply(200, okItems([D(1)])));
  assert.equal(await promptText({ input: { prompt: "backup pitr production", session_id: "s1" }, store: s, dir: d, now: NOW, fetchImpl: f }), null);
  assert.equal(s.calls, 0, "no credential store read on legacy index");
  assert.equal(f.calls.length, 0);
  assert.equal(existsSync(sessFile), true, "shared session counters preserved");
  assert.equal(readFileSync(sessFile, "utf8"), sessPayload);

  // A v0.8.6 index.json must NOT match v0.8.5's /^[0-9a-f]{16}$/ keyId regex so concurrent v0.8.5 exits before removePromptState.
  writeIndex(d, KEY_A, INDEX, NOW);
  const written = JSON.parse(readFileSync(indexFile(d), "utf8"));
  assert.equal(/^[0-9a-f]{16}$/.test(written.keyId), false, "v0.8.5 readIndex rejects v2-prefixed keyId cleanly");
  assert.match(written.keyId, /^v2:[0-9a-f]{16}$/);
});
