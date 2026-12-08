# AI Readiness Scan: rules for Claude

**Goal:** a read-only Microsoft 365 scan that shows a small business what AI
assistants such as Copilot could expose: overshared files, weak sign-ins and
AI apps with data access. It writes a plain-English report and a monthly
"what changed" comparison. The aim is a sellable product: a free scan, a paid
report, and paid monthly monitoring.

This project is separate from the user's Sentinel trading-research project.
Don't mix the two.

**This repo is the one home of the business** (since 2026-12-06): the scan,
the PC check, AI Guard, the agent that proposes fixes (`agent/`) and the
console app (`console/`). The `claude-agent-factory` repo is the user's
study/showcase project for the Claude developer certification, not part of
the product.

## Current state (2026-11-24)
- **Prototype v0.1 works:**
  - Collectors in `aiready/collect.py` (Graph, GET only).
  - Rules and score in `aiready/rules.py`.
  - HTML/PDF report in `aiready/report.py`.
  - Monthly diff in `aiready/diff.py`.
  - CLI in `aiready/cli.py`.
- **Testing so far:**
  - Only against fake data: `examples/` demo snapshots, and a mock company
    in `aiready/mock.py` that simulates paging, throttling, 403s and a
    missing licence.
  - It has **not** run against a real tenant yet.
- **Sales assets:**
  - Sales page: `site/index.html`.
  - Sample PDF: `site/sample-report.pdf` (made-up data).
  - Neither is hosted anywhere yet.
- **AI Guard browser extension (added 2026-11-24):** `extension/`.
  - Chrome Manifest V3 prototype, v0.3.1. Pauses sends to ChatGPT, Claude,
    Gemini and Copilot that contain keys, cards, SSNs, passwords or injection
    phrases. Detection rules in `extension/detector.js`, send check in
    `extension/content.js`.
  - Runs entirely in the browser. Its only network calls are the popup's
    breach checks (Pwned Passwords, HIBP), and only on the user's click.
    Keep it that way: no server, no analytics, never send message text.
  - Tests: `node extension\test\detector.test.js` and
    `node extension\test\breach.test.js`.
  - Tested only on a local imitation chat page, not the live sites.
    Copilot hosts (copilot.microsoft.com, copilot.com, m365.cloud.microsoft)
    were added without inspecting the signed-in chat page.
- **Check-MyPC device check (added 2026-12-04, branch `feat/device-check`):** `device/`.
  - `device/Check-MyPC.ps1`: read-only, offline PowerShell check of one Windows PC,
    including AI on the PC (Recall, Copilot policy, AI desktop apps). `-Json` writes
    results for the report; the PC is named `PC-<hash of install id>` unless `-Label`.
  - Advice and severities live in `aiready/devices.py` (area "Devices", ids DEV-xx,
    AI-01 Recall, AI-02 AI desktop apps). `aiready devices <json...>` makes a PCs-only
    report; `aiready report ... --devices <json...>` merges them into a tenant report.
  - Tests: `tests/test_devices.py` (script stays read-only/offline; loader treats
    files as untrusted; findings and diff). Tested on one Windows 11 Home PC.
  - A demo copy lives in the claude-agent-factory study repo (`checker/`); this
    copy is the product version.
- **Report dashboard (added 2026-12-04):** `aiready/dashboard.py` draws the tiles at
  the top of the report (score meter and change since last scan, problems by
  severity, new vs fixed, problems by area, items per PC). Plain inline SVG with
  `<title>` tooltips, no script, so it prints to PDF. Severity uses the status
  colours (critical/serious/warning), always with a legend. `site/sample-report.pdf`
  predates it; regenerate with `aiready pdf --out site/sample-report.pdf`.
- **One command (added 2026-12-04):** `aiready run` (`aiready/run.py`) = PC check +
  tenant scan if `aiready.local.json` (git-ignored) sets tenant/client_id + report
  (`reports/latest.html`, `reports/latest-summary.md`). Snapshots go to `snapshots/`,
  PC results to `pcs/`; a run compares only with the last run of the same kind.
  The console's "Run full check" button calls it; sending the summary to the
  agent is a separate opt-in button with a confirmation.
- **Agent (moved in 2026-12-06 from claude-agent-factory):** `agent/`, same layout as
  before so the workspace lock file still resolves.
  - `agent/factory/run_task.py` runs one task on Claude Managed Agents in the
    client's own Anthropic workspace (`ant` profile `client-<name>`), with a dollar
    cap, uploads read-only copies of files, and saves the agent's output to
    `agent/runs/<client>/<session>/` (git-ignored).
  - `agent/agents/operations-agent.md` (the agent), `agent/environments/sandbox.yaml`
    (offline sandbox), `agent/clients/<name>.yaml` + `.claude-lock.json` (one per
    client), `agent/scripts/new-client.ps1` and `apply-client.ps1`,
    `agent/samples/demo-dev/` (fictional test files with planted problems).
  - Tests: `tests/agent/` (`test_definitions.py` enforces the safety rules below).
- **Console (moved in 2026-12-06):** `console/index.html`, published as the
  "AI Readiness Console" artifact https://claude.ai/artifact/5DdB5CMqdrYu4cKJY3LyM1
  and installable as a desktop app. One folder (this repo): Run full check
  (`aiready run`), Ask the agent for fixes (opt-in), Run a task, and approve /
  reject / later for each proposal (decisions saved in the artifact's database:
  proposal number and title only, never proposal text). After editing it, copy it
  to a folder the session can read and republish the artifact.
- **Azure checks, phase 1 (added 2026-12-07):** `aiready/azure.py` (read-only ARM
  client: GETs plus Resource Graph queries only, token never sent outside
  management.azure.com; collects storage, Key Vault, Azure AI and Defender plans)
  and `aiready/azure_rules.py` (findings `AZ-*`). Opt-in with `--azure` or
  `"azure": true`; needs Azure Service Management `user_impersonation` + Reader.
  Key Vault items: names, enabled flag and expiry only, never values. Tests:
  `tests/test_azure.py` (fake ARM). Next phases follow the SC-500 study book:
  network/SQL/VMs, then governance/app platform/Sentinel, then Entra additions.
- **Azure checks, phase 2 (added 2026-12-07):** NSGs (first matching inbound rule
  by priority, internet sources only), VM exposure (public IP + every NSG on the
  path; no NSG is open only for Basic public IPs), Azure SQL (firewall, Entra-only,
  auditing, TLS, TDE), Defender for Servers / Azure SQL plans. No IP addresses or
  firewall rule values are kept. Tests: `tests/test_azure_phase2.py`. Not yet run
  against a real subscription (the user hasn't built the lab yet).
- **Azure checks, phase 3 (added 2026-12-07):** governance (owners/UAA > 3, no PIM
  eligibility, no policy assignments, policy non-compliance via the
  `policyresources` table, delete locks on Key Vaults, backup vaults, SQL servers
  and VNets, activity log export), backup vault soft delete / immutability / MUA,
  App Service, container registries, AKS, and security logging (Microsoft
  Sentinel onboarding and connectors, retention, Entra sign-in/audit log export).
  Tests: `tests/test_azure_phase3.py`. "Microsoft Sentinel" here is Microsoft's
  SIEM, unrelated to the user's Sentinel trading project.
- **Fix pack (added 2026-12-08):** `aiready/fixpack.py` turns findings into a
  Markdown file of Azure CLI commands per resource: check, fix, undo, what can
  break, cost, irreversible. Written by `scan` (`snapshots/<date>-fixpack.md`),
  `run` (`reports/latest-fixpack.md`, logged as `FIXPACK:`) and `aiready fixpack
  <snapshot>`. Findings without a safe command (Entra, SQL firewall, RBAC) fall
  back to the finding's manual steps. Tests: `tests/test_fixpack.py`. Commands
  not yet run against live resources: try them on the sc500-lab scan target.
- **Entra checks, phase 4 (added 2026-12-07):** in `collect.py` / `rules.py`:
  SMS/Voice enabled (ID-07), no phishing-resistant MFA policy for admins (ID-08),
  all global admins permanent when PIM is readable (ID-09, quiet without P2), P2
  licensed but no risk policies (ID-10), Graph application permissions that
  escalate (APP-05) or read everyone's data (APP-06), secrets valid > 1 year
  (APP-07). No new Graph scopes. Older snapshots skip these (marker:
  `identity.auth_methods`). Tests: `tests/test_entra.py`.
- **Lab:** private repo `lucasbench/sc500-lab` (local folder `C:/Users/miche/sc500-lab`):
  the user's SC-500 runbook and lab-as-code, plus `scan-target/` (deliberately
  weak resources, expected findings, `check_scan.py`). Not deployed yet.
- **GitHub checks:** `.github/workflows/checks.yml` runs pytest and the node tests,
  offline, with no credentials.
- **Planning doc:** the "AI Hardening for Small Businesses" Claude doc at
  https://claude.ai/artifact/FUgEkauXnTZVRU6fMZBd8H (niche research,
  checklist, automation scope, cautions).
- **GitHub:** private repo `lucasbench/ai-readiness`, branch `main`.

## Commands (Windows, project venv)
```powershell
.venv\Scripts\python.exe -m pytest                 # tests
.venv\Scripts\python.exe -m aiready mock           # real scanner vs fake company -> reports\mock-report.html
.venv\Scripts\python.exe -m aiready demo           # demo report with "what changed"
.venv\Scripts\python.exe -m aiready pdf            # PDF via headless Edge/Chrome
.venv\Scripts\python.exe -m aiready scan --tenant <domain> --client-id <app id>   # real tenant, device-code sign-in
```
**New machine setup:**
```powershell
python -m venv .venv; .venv\Scripts\python.exe -m pip install msal requests anthropic pyyaml pytest
```
**Agent** (only when the user asks for that specific action; it costs money):
```powershell
cd agent; ..\.venv\Scripts\python.exe factory/run_task.py --client demo-dev --task "..." --file samples\demo-dev\firewall-rules.csv
```

## Hard rules
1. **Read-only, always.** The scanner never writes to a tenant: no POST,
   PATCH, PUT or DELETE. A test enforces this. Any future "fix" feature must
   need explicit per-change human approval, and must be discussed first.
   The fix pack (`aiready/fixpack.py`, added 2026-12-08 at the user's request)
   only writes Markdown; nothing in this repo runs its commands. Keep it that way.
2. **Authorized tenants only.** Scan only a tenant the user owns, or one
   whose owner has given written permission. Never the user's employer's
   tenant or its clients' tenants. The same goes for Check-MyPC: only PCs
   the user owns or has written permission to check. It stays read-only and
   offline (`tests/test_devices.py` enforces this).
3. **Employer conflict.** The user works as a systems engineer at an MSP that
   sells AI advisory and security services.
   - Never use the employer's materials, documents, client knowledge or
     branding.
   - Don't target the employer's market (investment firms). The target is
     small law, accounting and dental/medical offices.
   - Before any public launch or outreach, remind the user to finish
     checking their employment agreement (non-compete, IP assignment,
     non-solicitation, outside-work policy).
   - Don't name the employer in committed files.
4. **No real data in git.** `snapshots/`, `reports/` and `pcs/` (PC check
   results) hold real names and paths and are git-ignored. Never commit them. Stage explicit paths only,
   never `git add -A` or `git add .`.
5. **Secrets:** access tokens stay in memory only. Any future certificate or
   secret goes in Windows Credential Manager (`keyring`) or a key vault,
   never in files.
6. **Git:** show the diff and ask before committing or pushing. No
   destructive git. Never commit `agent/runs/` (downloaded client outputs).
7. **Agent safety** (`tests/agent/test_definitions.py` enforces 7.1 and 7.2):
   1. **Human approval for writes.** The agent reads uploaded copies and writes
      proposals. Any tool that reaches a client's real systems must use
      `permission_policy: always_ask`. Never weaken that test.
   2. **Sandbox stays offline:** `agent/environments/sandbox.yaml` on `limited`
      networking with no allowed hosts, web tools disabled, unless the user asks
      for a specific site.
   3. **One workspace per client:** its own Anthropic workspace, `ant` profile and
      lock file. Never run one client's work with another client's profile.
   4. **No credentials in the repo.** Sign-in is `ant auth login` profiles. Never
      read, print, create or commit API keys, tokens or vault credentials.
   5. **No changes in Anthropic workspaces from here:** don't run `ant apply`
      without `--dry-run`, `run_task.py`, or anything that creates, archives or
      deletes agents, environments, sessions, files or vaults, unless the user
      asks for that specific action.
8. **Honest claims.**
   - The report "lowers risk". It is never a certification or compliance
     audit.
   - The site says "Not affiliated with Microsoft".
   - Prices on the site are the user's guesses to test, not market data.

## Open items
- [ ] User checks their employment agreement, ideally with an employment lawyer.
- [ ] Validate demand: ask 3–5 small MSPs or office managers whether they'd pay.
- [ ] Site placeholders: replace `hello@yourdomain.com` and set a business name.
- [ ] First real scan, on a test tenant the user owns (Business Premium trial
      under a personal email; the free developer sandbox is hard to qualify for).
- [ ] Next build, the "connector":
  - multi-tenant Entra app with an admin-consent link;
  - app-only scanning with a certificate;
  - scheduled monthly scans;
  - storage with delete-on-disconnect;
  - email delivery and alerts on new High findings;
  - Microsoft publisher verification (needs a registered business).
- **Known scanner limits:** see README "Known limits". Site-level
  "Everyone except external users", application-permission grants and AI
  website discovery aren't covered yet.

## Talking to the user
The user lets Claude do the work but wants to stay oriented. After each piece
of work, say plainly:
- what changed;
- which file does it;
- what is only local, and what is pushed or live.

Never imply something has been tested on a real tenant, or sold, when it
hasn't.
