// Guards the OpenAI directory package against two failures no other check sees: a rejected submission
// (field limits, missing icons, forbidden hooks, MCP auth shape) and a skill that sends the model to a skill
// missing from the package. Run: node --test scripts/build-openai-plugin.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";
import { build, checkPackage, rewriteDescription } from "./build-openai-plugin.mjs";

const root = resolve(import.meta.dirname, "..");
const stage = () => {
  const dir = mkdtempSync(join(tmpdir(), "selectd-openai-"));
  cpSync(join(root, "openai"), dir, { recursive: true });
  return dir;
};
const edit = (dir, file, change) => {
  const json = JSON.parse(readFileSync(join(dir, file), "utf8"));
  change(json);
  writeFileSync(join(dir, file), JSON.stringify(json));
};
const ui = (p) => p.extensions["com.openai"].interface;
const auth = (m) => m.mcpServers.selectd.extensions["com.openai"].auth;
const refuses = (code, mutate) => {
  const dir = stage();
  mutate(dir);
  assert.ok(checkPackage(dir, { draft: true }).includes(code), code);
};

test("the draft package builds; the submission build needs the demo video", () => {
  const out = mkdtempSync(join(tmpdir(), "selectd-openai-out-"));
  assert.match(build(out, { draft: true }), /selectd-openai-\d+\.\d+\.\d+-draft\.zip$/);
  assert.deepEqual(checkPackage(stage(), { draft: true }), []);
  const noVideo = stage();
  edit(noVideo, "plugin.json", (p) => { p.extensions["com.openai"].review.demo_recording_url = ""; });
  assert.ok(checkPackage(noVideo).includes("demo_recording_url"));
  assert.ok(!checkPackage(stage()).includes("demo_recording_url"));
});

test("routing hints in shared skills are rewritten; without the rewrite the dangling skill is refused", () => {
  const out = mkdtempSync(join(tmpdir(), "selectd-openai-out-"));
  build(out, { draft: true });
  const text = readFileSync(join(out, "selectd-openai", "skills", "priorities", "SKILL.md"), "utf8");
  assert.ok(!text.includes("weekly-run"));
  refuses("priorities -> missing skill weekly-run", (dir) =>
    cpSync(join(root, "plugins", "selectd", "skills", "priorities"), join(dir, "skills", "priorities"), { recursive: true }));
  refuses("brain-interview -> missing skill submit-inventory", (dir) =>
    cpSync(join(root, "plugins", "selectd", "skills", "brain-interview"), join(dir, "skills", "brain-interview"), { recursive: true }));
});

test("directory fields: name, limits, icons, test cases, no hooks or agents", () => {
  refuses("displayName", (d) => edit(d, "plugin.json", (p) => { ui(p).displayName = "Selectd Plugin"; }));
  refuses("shortDescription", (d) => edit(d, "plugin.json", (p) => { ui(p).shortDescription = "x".repeat(31); }));
  refuses("logo", (d) => rmSync(join(d, "assets", "logo.png")));
  refuses("test_cases", (d) => edit(d, "plugin.json", (p) => { p.extensions["com.openai"].review.test_cases.negative.pop(); }));
  refuses("test_cases", (d) => edit(d, "plugin.json", (p) => { p.extensions["com.openai"].review.test_cases.positive[0].expected_behavior = " "; }));
  refuses("test_cases", (d) => edit(d, "plugin.json", (p) => { p.extensions["com.openai"].review.test_cases.negative[0].prompt = ""; }));
  refuses("test_cases", (d) => edit(d, "plugin.json", (p) => { p.extensions["com.openai"].review.test_cases.positive[0].tools_triggered = ["check_cve"]; }));
  refuses("hooks", (d) => cpSync(join(root, "plugins", "selectd", "hooks"), join(d, "hooks"), { recursive: true }));
  refuses("agents", (d) => cpSync(join(root, "plugins", "selectd", "agents"), join(d, "agents"), { recursive: true }));
});

test("MCP: one https server without headers, OAuth with https endpoints and a client mode", () => {
  refuses("mcpServers", (d) => edit(d, "mcp.json", (m) => { m.mcpServers.second = { ...m.mcpServers.selectd }; }));
  refuses("mcpServers", (d) => edit(d, "mcp.json", (m) => { m.mcpServers.selectd.headers = { authorization: "x" }; }));
  refuses("mcpServers", (d) => edit(d, "mcp.json", (m) => { m.mcpServers.selectd.url = "http://selectd.ai/mcp"; }));
  refuses("auth", (d) => edit(d, "mcp.json", (m) => { delete auth(m).client; }));
  refuses("auth", (d) => edit(d, "mcp.json", (m) => { auth(m).tokenUrl = "http://selectd.ai/oauth/token"; }));
});

test("description rewrite: only a single-line front matter description, never a block scalar or body text", () => {
  const skill = "---\nname: x\ndescription: old\n---\n\ndescription: body line stays\n";
  assert.equal(rewriteDescription(skill, "new"), "---\nname: x\ndescription: new\n---\n\ndescription: body line stays\n");
  assert.throws(() => rewriteDescription("---\nname: x\ndescription: >\n  folded\n---\n", "new"), /single-line/);
  assert.throws(() => rewriteDescription("---\nname: x\n---\ndescription: only in body\n", "new"), /single-line/);
});

// The portal reads the ZIP, not the stage folder: a folder dropped from the archive list, or a wrapping folder,
// would reach the submission while every stage check stays green.
const listZip = (zip) => (process.platform === "win32"
  ? execFileSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe"), ["-tf", zip], { encoding: "utf8" })
  : execFileSync("unzip", ["-Z1", zip], { encoding: "utf8" }))
  .split(/\r?\n/).map((l) => l.replace(/\/$/, "")).filter(Boolean);

test("the submission ZIP has plugin.json at its root and every packaged skill, icon and nothing else", () => {
  const out = mkdtempSync(join(tmpdir(), "selectd-openai-zip-"));
  const zip = build(out);
  const version = JSON.parse(readFileSync(join(root, "openai", "plugin.json"), "utf8")).version;
  assert.equal(zip, join(out, `selectd-openai-${version}.zip`));
  const entries = listZip(zip);
  for (const f of ["plugin.json", "mcp.json"]) assert.ok(entries.includes(f), f);
  const plugin = JSON.parse(readFileSync(join(root, "openai", "plugin.json"), "utf8"));
  const icons = Object.values(plugin.extensions["com.openai"].interface).filter((v) => typeof v === "string" && v.endsWith(".png"));
  assert.ok(icons.length > 0);
  for (const icon of icons) assert.ok(entries.includes(icon.replace(/^\.\//, "")), icon);
  const skills = entries.filter((e) => /^skills\/[^/]+\/SKILL\.md$/.test(e)).map((e) => e.split("/")[1]).sort();
  assert.deepEqual(skills, ["check-cve", "handover", "ingest-questionnaire", "priorities", "setup", "status-report"]);
  assert.ok(!entries.some((e) => /^(hooks|agents)(\/|$)/.test(e) || e.endsWith("skill-descriptions.json")), "no Claude-only parts");
  assert.ok(entries.every((e) => /^(plugin\.json|mcp\.json|assets|skills)(\/|$)/.test(e)), "no wrapping folder or stray file");
});

test("a skill without name matching its folder or without description is refused", () => {
  refuses("setup frontmatter", (dir) => {
    const f = join(dir, "skills", "setup", "SKILL.md");
    writeFileSync(f, readFileSync(f, "utf8").replace(/^description:.*$/m, "description:"));
  });
  refuses("setup frontmatter", (dir) => {
    const f = join(dir, "skills", "setup", "SKILL.md");
    writeFileSync(f, readFileSync(f, "utf8").replace(/^name:.*$/m, "name: other"));
  });
});
