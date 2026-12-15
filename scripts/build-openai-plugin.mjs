// Builds the OpenAI plugin directory package (ChatGPT + Codex) from openai/ and the shared skills in plugins/selectd/skills.
// One source for the skills: only the allowlisted, shell-free skills are copied; hooks and agents are Claude Code only
// and cannot be submitted. Usage: node scripts/build-openai-plugin.mjs [outDir]  ->  <outDir>/selectd-openai-<version>.zip
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Shell-free skills that work in ChatGPT and Codex. setup, questionnaire-check (subagent), submit-inventory and weekly-run
// (shell) and advisory-check stay in the Claude Code plugin.
// brain-interview stays too: it relies on the submit-inventory entry format. The onboarding skill openai/skills/setup
// replaces the Claude Code setup skill under the same name, so "run the setup skill" resolves in every package.
// ingest-pentest-report and ingest-scanner-export need findings:submit and whole report files; they follow after the
// first directory review (v1.0.0 keeps to what the review tenant can run).
export const SHARED_SKILLS = ["check-cve", "priorities", "status-report", "handover", "ingest-questionnaire"];

export function checkPackage(dir, { draft = false } = {}) {
  const errors = [];
  const plugin = JSON.parse(readFileSync(join(dir, "plugin.json"), "utf8"));
  const mcp = JSON.parse(readFileSync(join(dir, "mcp.json"), "utf8"));
  const ui = plugin.extensions?.["com.openai"]?.interface ?? {};
  const review = plugin.extensions?.["com.openai"]?.review ?? {};
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(plugin.name) || plugin.name.length > 64) errors.push("name");
  if (!ui.displayName || ui.displayName.length > 30 || /mcp|plugin/i.test(ui.displayName)) errors.push("displayName");
  if (!ui.shortDescription || ui.shortDescription.length > 30) errors.push("shortDescription");
  if ((ui.longDescription ?? "").length > 4000 || (plugin.description ?? "").length > 4000) errors.push("description length");
  if ((plugin.keywords ?? []).length > 25) errors.push("keywords");
  for (const k of ["websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL"]) {
    if (!/^https:\/\//.test(ui[k] ?? "")) errors.push(k);
  }
  for (const k of ["logo", "logoDark", "composerIcon", "composerIconDark"]) {
    if (!ui[k] || !existsSync(join(dir, ui[k])) || statSync(join(dir, ui[k])).size > 5 * 1024 * 1024) errors.push(k);
  }
  const filled = (v) => typeof v === "string" && v.trim().length > 0;
  const positive = review.test_cases?.positive ?? [], negative = review.test_cases?.negative ?? [];
  if (positive.length !== 5 || negative.length !== 3
    || !positive.every((c) => filled(c.description) && filled(c.prompt) && filled(c.expected_behavior)
      && filled(c.tools_triggered))  // the portal wants a string ("check_cve, get_finding"), not an array
    || !negative.every((c) => filled(c.description) && filled(c.prompt))) errors.push("test_cases");
  const onboarding = plugin.extensions?.["com.openai"]?.onboardingSkill;
  if (!onboarding || !existsSync(join(dir, onboarding))) errors.push("onboardingSkill");
  const servers = Object.values(mcp.mcpServers ?? {});
  if (servers.length !== 1 || !/^https:\/\//.test(servers[0].url ?? "") || servers[0].headers) errors.push("mcpServers");
  // auth sits on the server entry (the portal does not count a server whose auth is only at the file root)
  const auth = servers[0]?.extensions?.["com.openai"]?.auth ?? {};
  if (auth.type !== "oauth" || !/^https:\/\//.test(auth.authorizationUrl ?? "") || !/^https:\/\//.test(auth.tokenUrl ?? "")
    || !auth.client?.mode) errors.push("auth");
  for (const forbidden of ["hooks", "agents", ".app.json"]) if (existsSync(join(dir, forbidden))) errors.push(forbidden);
  // A skill must not send the model to a skill that is not in this package ("use the weekly-run skill",
  // "run the **setup** skill"): every skill name of the Claude Code plugin counts, in any wording.
  const skillsDir = join(dir, "skills");
  const packaged = existsSync(skillsDir) ? readdirSync(skillsDir) : [];
  const known = readdirSync(join(root, "plugins", "selectd", "skills"));
  for (const skill of packaged) {
    const text = readFileSync(join(skillsDir, skill, "SKILL.md"), "utf8");
    // front matter: name equals the folder, description is a non-empty single line
    const front = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(text)?.[1] ?? "";
    const field = (k) => new RegExp(`^${k}:[ \\t]*(.*)$`, "m").exec(front)?.[1]?.trim().replace(/^["']|["']$/g, "") ?? "";
    if (field("name") !== skill || field("description").length === 0) errors.push(`${skill} frontmatter`);
    for (const other of known) {
      if (other !== skill && !packaged.includes(other) && new RegExp(`(^|[^a-z-])${other}([^a-z-]|$)`).test(text)) {
        errors.push(`${skill} -> missing skill ${other}`);
      }
    }
  }
  // The demo video is a submission field; a draft (developer upload to test sign-in) may lack it.
  if (!draft && !/^https:\/\//.test(review.demo_recording_url ?? "")) errors.push("demo_recording_url");
  return errors;
}

// Only a single-line description in the front matter is replaced; a block scalar (| or >) or a missing line fails.
export function rewriteDescription(text, description, skill = "skill") {
  const front = /^---\r?\n[\s\S]*?\r?\n---\r?\n/.exec(text)?.[0] ?? "";
  if (!/^description: (?![|>]).+$/m.test(front)) throw new Error(`no single-line description in ${skill}`);
  return front.replace(/^description: .*$/m, () => `description: ${description}`) + text.slice(front.length);
}

export function build(outDir = join(root, "dist"), { draft = false } = {}) {
  const plugin = JSON.parse(readFileSync(join(root, "openai", "plugin.json"), "utf8"));
  const stage = join(outDir, "selectd-openai");
  rmSync(stage, { recursive: true, force: true });
  mkdirSync(stage, { recursive: true });
  cpSync(join(root, "openai"), stage, { recursive: true });
  rmSync(join(stage, "skill-descriptions.json"), { force: true });
  const descriptions = JSON.parse(readFileSync(join(root, "openai", "skill-descriptions.json"), "utf8"));
  for (const skill of SHARED_SKILLS) {
    cpSync(join(root, "plugins", "selectd", "skills", skill), join(stage, "skills", skill), { recursive: true });
    // Routing hints that name Claude Code-only skills are replaced with the package's own description.
    if (descriptions[skill]) {
      const file = join(stage, "skills", skill, "SKILL.md");
      const text = readFileSync(file, "utf8");
      const next = rewriteDescription(text, descriptions[skill], skill);
      writeFileSync(file, next);
    }
  }
  const errors = checkPackage(stage, { draft });
  if (errors.length) throw new Error("package check failed: " + errors.join(", "));
  const zip = join(outDir, `selectd-openai-${plugin.version}${draft ? "-draft" : ""}.zip`);
  rmSync(zip, { force: true });
  // plugin.json at the ZIP root (no wrapping folder). bsdtar writes zip with --format zip; on Windows use the system
  // bsdtar, never a GNU tar from Git Bash on PATH. Elsewhere use zip.
  if (process.platform === "win32") {
    execFileSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe"), ["--format", "zip", "-c", "-f", zip, "plugin.json", "mcp.json", "assets", "skills"], { cwd: stage, stdio: "inherit" });
  } else {
    // needs the zip command (Info-ZIP); a missing one fails here with ENOENT
    execFileSync("zip", ["-q", "-r", zip, "plugin.json", "mcp.json", "assets", "skills"], { cwd: stage, stdio: "inherit" });
  }
  return zip;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const out = args.find((a) => !a.startsWith("--"));
  console.log(build(out ? resolve(out) : undefined, { draft: args.includes("--draft") }));
}
