# Selectd plugins for Claude Code

Plugin marketplace of [Selectd](https://selectd.ai). One plugin: **selectd**.

## What it does

- **check_cve** – ask "Are we affected by CVE-…?" and get Selectd's verdict for your company (affected / not affected in the checked scope / unknown with the open question). Every plan.
- **submit_inventory** – Claude collects the software of the server it works on (services, runtimes, web apps, OpenSSL/OpenSSH, kernel) and sends the list to Selectd for review. Nothing changes until an owner or admin takes it over in Selectd. Pro plan, explicit permission.
- **Weekly run** (`weekly-run` skill) – Claude fetches the open findings of a security tool connected to it (for example Aikido or Greenbone/OpenVAS), hands them over with `submit_findings` and shows Selectd's weekly priority list (`get_priorities`, `get_finding`). The first hand-over per tool waits for an owner/admin in Selectd. Pro plan, explicit permission.

- **Customer questionnaires / RFIs** (`questionnaire-check` skill) – ask to review an unfilled customer security questionnaire or vendor RFI (ISO 27001, NIS2, SIG Lite, CAIQ) and get an internal decision template (`belegt` / `teilweise` / `unbekannt`, sources, dates, gaps) from an isolated read-only `rfi-reader` subagent (`context:read`, `selectd_status` + `scope: "rfi:summary"`, `connection_ref`-bound). Never writes back and never outputs external customer commitments.
- **Advisory check** (`advisory-check` skill) - run `/selectd:advisory-check` to assess all 20 recommendations in FBI FLASH-20261113-001. Use a Selectd connection with `context:read`. Copy the body for another assistant or use its request and verdict rules in a REST v2 client. See the [advisory-check recipe](plugins/selectd/skills/advisory-check/SKILL.md).
- **Compaction resilience (`read_before_change`)** – after context compaction, a network- and cache-free `SessionStart` (`compact`) hook reminds Claude to re-query `get_security_context` (`scope: "premises"`) before any security, architecture, deploy, backup, access, secrets, or system change and stop on error or conflict.

## Install (Claude Code)

```
/plugin marketplace add selectd-ai/claude-plugins
/plugin install selectd@selectd
/reload-plugins
/selectd:setup
```

`/selectd:setup` opens the Selectd sign-in in your browser. Pick your company (owner/admin) and approve the permissions. Connections last 90 days and can be revoked anytime in Selectd → Settings → Integrations → AI assistants.

Guide: https://selectd.ai/docs/ai-assistants/claude-code

## ChatGPT and Codex

**ChatGPT and Codex (OpenAI plugin directory).** The package in `openai/` is built for the plugin directory OpenAI shares
between ChatGPT and Codex: `node scripts/build-openai-plugin.mjs` writes `dist/selectd-openai-<version>.zip` (`--draft` without the demo video, for a developer upload; tests: `node --test scripts/build-openai-plugin.test.mjs`) with the
manifest, the MCP server (`https://selectd.ai/mcp`, browser sign-in, no token) and the shell-free skills. Until the
directory entry is published, connect ChatGPT with a custom MCP server: https://selectd.ai/docs/ai-assistants

**Codex from this marketplace:**

```
codex plugin marketplace add selectd-ai/claude-plugins
codex plugin add selectd@selectd
codex mcp login selectd
```

Measured 2026-12-14 with codex-cli 0.167.0: the marketplace adds, `selectd@selectd` installs and `codex mcp list`
shows the `selectd` server at `https://selectd.ai/mcp`. This installs the Claude Code plugin; its hooks are Claude Code
hooks and whether Codex runs them is not tested yet.

## Data

Your AI service receives the assessments you ask for and, when you send a software list, the list including the host name. Selectd does not search your systems and stores the host name only as a keyed fingerprint.

---

## Deutsch

**check_cve**: „Sind wir von CVE-… betroffen?“ – Selectds Einschätzung für Ihre Firma (alle Tarife).
**submit_inventory**: Claude erfasst die Software des Servers und sendet die Liste zur Prüfung; wirksam erst nach Übernahme durch Owner/Admin in Selectd (Pro, ausdrückliche Freigabe).
**Wochenlauf** (`weekly-run`): Claude holt die offenen Funde eines angebundenen Security-Tools (z. B. Aikido, Greenbone/OpenVAS), übergibt sie mit `submit_findings` und zeigt Selectds Wochenliste (`get_priorities`, `get_finding`); die erste Übergabe je Tool bestätigt ein Owner/Admin in Selectd (Pro, ausdrückliche Freigabe).

**Kunden-Fragebögen / RFIs** (`questionnaire-check`): Leere Kunden-Sicherheitsfragebögen oder RFIs im isolierten Nur-Lese-Subagenten (`rfi-reader`, `context:read`, `selectd_status` + `scope: "rfi:summary"`, durchgängige `connection_ref`-Bindung) als interne Entscheidungsvorlage (`belegt` / `teilweise` / `unbekannt` inkl. Quellen, Alter und Lücken) vorprüfen lassen. Schreibt nie zurück und erzeugt keine Zusage nach außen.
**FBI-Prüfliste** (`advisory-check`): Mit `/selectd:advisory-check` die 20 Empfehlungen aus FBI FLASH-20261113-001 prüfen. Benötigt eine Selectd-Verbindung mit `context:read`. Für andere Assistenten den Text des [Prüfrezepts](plugins/selectd/skills/advisory-check/SKILL.md) kopieren. REST-v2-Clients können daraus die Abruf- und Belegregeln übernehmen.
**Compaction-Resilienz (`read_before_change`)**: Nach einer Kontext-Komprimierung erinnert ein netzwerk- und cache-freier `SessionStart`-Hook (`compact`) daran, vor jeder sicherheits- oder systemrelevanten Änderung `get_security_context` (`scope: "premises"`) neu abzurufen und bei Fehler oder Widerspruch anzuhalten.

Installation: siehe oben, danach `/selectd:setup` – Anmeldung im Browser. Verbindungen gelten 90 Tage und lassen sich in Selectd jederzeit widerrufen.
Datenhinweis: Ihr KI-Dienst erhält die angefragten Bewertungen und, beim Senden, die Softwareliste samt Hostname. Selectd durchsucht Ihre Systeme nicht.
