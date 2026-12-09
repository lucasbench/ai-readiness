# AI Readiness Scan (prototype)

A **read-only** check of a Microsoft 365 tenant before turning on AI
assistants such as Copilot. It finds what an AI assistant would expose
(overshared files, weak sign-ins, AI apps with data access) and writes a
plain-English report a business owner can act on, plus a month-to-month
"what changed" section.

**What it never does:** change anything in the tenant. The Graph client
has only GET methods (a test enforces this). The access token stays in
memory and is never written to disk.

## For reviewers: a five-minute tour

**What it is:** a portfolio project. A read-only check of a small firm's Microsoft
365 tenant, Entra ID, Azure subscriptions and Windows PCs before it turns on AI
assistants. It writes a scored, plain-English report, shows what changed since
last month, and adds a fix pack: the commands to fix each finding, with what
they can break, what they cost and how to undo them.

**Try it with no tenant:** `python -m aiready demo` (sample report) or
`python -m aiready mock` (the real scanner against a fake company).

**Where to look:**

| | |
|---|---|
| Microsoft 365 and Entra ID checks | `aiready/collect.py`, `aiready/rules.py` |
| Azure checks (about 60, mapped to the SC-500 exam objectives) | `aiready/azure.py`, `aiready/azure_rules.py` |
| Fix pack | `aiready/fixpack.py` |
| Tests (100+, fake Graph and Azure APIs, no network) | `tests/` |
| Lab to test against | [`lucasbench/sc500-lab`](https://github.com/lucasbench/sc500-lab): a deliberately weak Azure resource group and the findings it must produce |

**Design decisions:**

- **Read-only by construction.** The Graph client has only GET; the Azure client
  allows GET plus one Resource Graph query endpoint, and refuses to send its
  token to any other host. Tests enforce both.
- **A missing permission is a note, not a crash.** Each section is collected on its
  own; anything the account can't read becomes "Couldn't check" in the report.
- **No data kept.** Snapshots hold names, settings and counts; never file contents,
  secret values or IP addresses.
- **A person makes every change.** The fix pack is text and the AI agent only
  proposes. Both state the risk and the undo for each fix.

**What the first real scan taught me:** the test data passed, but the first scan of
a live tenant found four bugs: Graph timestamps with 7 fraction digits crashed
Python 3.10, the scanner flagged its own app registration, and two Azure "404"
answers meant "turned off" rather than "couldn't check". All four are fixed, with
tests shaped like the real responses.

**Status:** a prototype. The Azure fix commands follow the CLI's documentation but
haven't all been run against live resources yet.

## Everything in this repo

| Part | What it does | Folder |
|---|---|---|
| Scan | Read-only Microsoft 365, Entra ID and Azure checks, scored report, monthly "what changed" | `aiready/` |
| Fix pack | Commands to fix each finding: check, fix, undo, what can break, cost | `aiready/fixpack.py` |
| PC check | Read-only check of one Windows PC, including AI on the PC | `device/` |
| One command | PC check + scan + report: `python -m aiready run` | `aiready/run.py` |
| Agent | Reads the findings and proposes fixes; a person approves each one | `agent/` |
| Console | The app with the buttons: run, read the report, approve fixes | `console/` |
| AI Guard | Browser extension that pauses secrets pasted into AI chats | `extension/` |
| Sales page | Draft site and a sample PDF (made-up data) | `site/` |

## Try it without a tenant

```powershell
.venv\Scripts\python.exe -m aiready demo
```

This writes `reports\demo-report.html` from made-up data in `examples\`.

To run the **real scanner end to end** against a fake company:

```powershell
.venv\Scripts\python.exe -m aiready mock
```

The fake company lives in `aiready\mock.py`. It imitates Graph paging,
throttling, missing permissions and a missing licence. The tests in
`tests\test_mock_tenant.py` check that the scan finds exactly the problems
that were planted.

## Scan a test tenant

**Use only a tenant you own, or one you have written permission to scan.**

1. **Register the app** in Entra ID: App registrations > New registration.
   - Single tenant.
   - Under Authentication, set "Allow public client flows" to **Yes**.
2. **Add delegated Microsoft Graph permissions,** then click "Grant admin
   consent":
   - `Policy.Read.All`, `RoleManagement.Read.Directory`, `User.Read.All`,
     `AuditLog.Read.All`, `Directory.Read.All`, `Reports.Read.All`
   - `Sites.Read.All`, `Files.Read.All`, `SharePointTenantSettings.Read.All`,
     `InformationProtectionPolicy.Read`
3. **Sign in with a Global Reader account** (a read-only admin role) when
   prompted. Run:

```powershell
.venv\Scripts\python.exe -m aiready scan --tenant yourtenant.onmicrosoft.com --client-id <application id>
```

Output goes to `snapshots\`: a dated JSON snapshot and an HTML report. Run it
again next month and the report shows what's new and what's fixed.

**If a check lacks a permission or licence,** the report says "Couldn't
check" instead of failing. For example, guest sign-in activity needs
Entra ID P1.

### Add Azure (optional)

Add `--azure` to also check the tenant's Azure subscriptions, read-only:

1. In the same app registration, add the delegated permission **Azure Service
   Management > `user_impersonation`** and grant admin consent.
2. Give the account you sign in with the **Reader** role on each subscription
   (and nothing higher, ideally).
3. Run `scan ... --azure`, or put `"azure": true` in `aiready.local.json` for
   `aiready run`. If the app has consent, the same sign-in covers Azure;
   otherwise you're asked for a second code.

No subscriptions found is a note, not a problem: most small offices that only
use Microsoft 365 have none.

**Testing the Azure checks:** the private `lucasbench/sc500-lab` repo has a
deliberately weak "scan target" (one resource per check), the findings it should
produce, and `scan-target/check_scan.py` to compare a real scan against them.
Deploy it only in a lab subscription and tear it down the same day.

## What it checks (v0.1)

| Area | Checks |
|---|---|
| Identity | MFA enforced for all users, MFA registration, legacy sign-in blocked, global admin count, stale guests, SMS/voice codes allowed, phishing-resistant MFA for admins, permanent global admins with no PIM (P2 only), risk-based policies missing when P2 is licensed |
| Sharing | Tenant "Anyone" setting, Anyone links, company-wide links, items shared with "Everyone" groups |
| Data protection | Sensitivity labels published |
| AI apps | User consent setting, AI apps with delegated access, other apps with broad file or mail access, apps with application permissions that can make themselves admin or read everyone's mail/files/chats, app registrations with secrets valid over a year |
| Azure storage (`--azure`) | Account keys (Shared Key) allowed, anonymous blob access, open to all networks, TLS below 1.2, HTTP allowed |
| Key Vault (`--azure`) | Soft delete, purge protection, access policies vs Azure RBAC, open to all networks, expired or never-expiring secrets and keys (dates only, never values) |
| Azure AI (`--azure`) | Azure OpenAI / AI services accepting API keys, open to all networks, model deployments with Prompt Shields off |
| Azure network (`--azure`) | NSG rules that let the internet reach RDP, SSH, WinRM, database or file-sharing ports (the first matching rule by priority decides); subnets without an NSG |
| Azure VMs (`--azure`) | VMs whose RDP/SSH/WinRM is actually reachable from the internet (public IP plus every NSG on the path), other VMs with a public IP, Trusted launch, encryption at host |
| Azure SQL (`--azure`) | Firewall open to the whole internet, "Allow Azure services", SQL passwords still allowed (not Entra-only), auditing off, TLS below 1.2, databases with TDE off |
| Azure governance (`--azure`) | More than 3 owners per subscription, permanent owners with no PIM (needs Entra ID P2; skipped quietly without it), no Azure Policy assigned, Azure Policy non-compliance (note), Key Vaults, backup vaults, SQL servers and virtual networks without a delete lock |
| Azure backup (`--azure`) | Backup vaults with soft delete off, not immutable, or without multi-user authorization |
| Azure apps (`--azure`) | App Service / Functions: HTTP allowed, TLS below 1.2, plain FTP, remote debugging, publishing passwords, no managed identity. Container registries: admin user, anonymous pull. AKS: local accounts, public API server, no network policy, no Azure Policy add-on |
| Security logging (`--azure`) | No Microsoft Sentinel, workspaces keeping logs under 90 days, Sentinel with no data connectors, Entra ID sign-in and audit logs not sent to a workspace, Azure activity log not exported |
| Defender for Cloud (`--azure`) | Defender for Storage, Key Vault, AI services, Servers, Azure SQL, App Service and Containers off where those resources exist; secure score as a note |

The Azure checks are phases 1 to 3 of covering the SC-500 exam topics (more
Entra ID checks come next). The
report doesn't claim SC-500 or any other compliance.

## Known limits

- **Sharing scan:** it reads up to `--max-sites` sites and `--max-items`
  items per library. Large tenants are only partly scanned, and the report
  says so.
- **Site-level "Everyone except external users":** this membership isn't
  read yet, only item-level grants. Use SharePoint's data access governance
  reports for site level.
- **AI apps:** detection is by name keywords. Microsoft Graph application
  permissions are covered; application permissions on other APIs (such as
  Exchange or SharePoint's own) and AI websites used in a browser aren't seen
  (the latter needs Defender for Cloud Apps).
- **Entra Agent ID** (agent identities) isn't checked yet: its API is still in
  preview.
- **Real tenants:** the prototype has been tested only against fake Graph
  responses, not a live tenant yet. The Azure checks have been tested only
  against fake Azure Resource Manager responses.
- **Azure:** Key Vault certificates aren't listed (only secrets and keys).
  Prompt Shields is reported only when the deployment's content filter is
  listed; deployments on a built-in filter the API doesn't return are skipped.
  VM exposure covers NSGs only: Azure Firewall, network virtual appliances and
  Azure Virtual Network Manager admin rules aren't read yet, so a VM shown as
  exposed may in fact be filtered further along.
  Sentinel data connectors are read from the Sentinel connector API; newer
  content-hub connectors may not be listed, so that list is a note, not a
  finding. Reading the Entra ID diagnostic settings needs an Entra role such as
  Security Reader as well as Azure Reader; without it the report says so.
  Owners are shown by object ID (Azure doesn't return names).

## Data handling

Snapshots contain user names and file names, never file contents. Treat
them as confidential, and delete them after delivering the report.
`snapshots/` and `reports/` are git-ignored.

The report lowers risk. It isn't a security certification or a compliance
audit.

## Browser extension: AI Guard (`extension/`)

The scan covers the company side: what an AI assistant can reach in
Microsoft 365. AI Guard covers the people side: what staff paste or type
into AI chats.

It's a Chrome extension (Manifest V3, prototype v0.3.1). It pauses a message
to ChatGPT, Claude, Gemini or Microsoft Copilot that contains an API key, card number, SSN,
password or prompt-injection phrase. The user picks "Edit message" or
"Send anyway". All checks run in the browser; nothing is sent to a server.
See `extension/README.md` for the rules, install steps and limits.

It has been tested only on a local imitation chat page, not the live
sites. Copilot's send button label is a guess (its chat needs a sign-in to
inspect); a generic form fallback and the Enter-key check cover it meanwhile.

## One command: `aiready run`

```powershell
.venv\Scripts\python.exe -m aiready run
```

It checks this PC with Check-MyPC, scans Microsoft 365 if a tenant is set,
and builds one report from the tenant scan and every PC result in `pcs\`
from the last 60 days. It compares with the last run of the same kind and
writes `reports\latest.html` plus `reports\latest-summary.md` (the findings as
text, for the agent). To include a tenant, create `aiready.local.json`
(git-ignored):

```json
{"tenant": "yourtenant.onmicrosoft.com", "client_id": "<application id>", "label": "Office PC"}
```

Add `"azure": true` to include the Azure checks (see "Add Azure" above).

The console's **Run full check** button runs this command. Asking the agent
for fixes is a separate, opt-in button there.

## Fix pack: commands to fix what it found

Every scan also writes `snapshots\<date>-fixpack.md` (and `aiready run` writes
`reports\latest-fixpack.md`). For each finding and each resource it names:

- **Check:** a command that shows the current value,
- **Fix** and **Undo** commands, with the exact resource group, name and subscription,
- **Can break:** what stops working (for example, apps still using storage account keys),
- **Costs money** (Defender plans, longer log retention) and **Can't be undone**
  (Key Vault purge protection), so those get a decision rather than a reflex.

The scanner stays read-only: the fix pack is text, and nothing runs it. An admin
signs in with their own account (`az login`), runs one fix at a time, and scans
again. Findings with no safe one-line command (most Entra ID settings, SQL
firewall rules, RBAC) get the report's manual steps instead.

```powershell
.venv\Scripts\python.exe -m aiready fixpack snapshots6-12-08.json
```

Azure fixes use the Azure CLI. The commands follow the CLI's documented
parameters but haven't all been run against live resources yet; the sc500-lab
scan target is where to try them.

## The agent: proposed fixes (`agent/`)

An AI agent on Claude Managed Agents reads the report's findings (or any files
you give it) and writes **proposals**: each fix with its evidence, its risk and
how to undo it. It can't change anything. A person approves each proposal in
the console, and a person makes the change.

- Each client has its own Anthropic workspace, `ant` sign-in profile and spend
  cap (`agent/clients/<name>.yaml`). No API key is stored anywhere in the repo.
- The agent runs in an offline sandbox and sees only read-only copies of the
  files it's given. Its output is saved to `agent/runs/` (git-ignored).
- Every run is billed to that client's workspace; the demo runs cost about $0.15.

```powershell
cd agent
..\.venv\Scripts\python.exe factory/run_task.py --client demo-dev --task "Review the firewall rules and propose fixes" --file samples\demo-dev\firewall-rules.csv
```

New client: `agent\scripts\new-client.ps1 -Name <name>`, create its workspace
in the Claude Console, `ant auth login --profile client-<name>`, then
`agent\scripts\apply-client.ps1 -Client <name>`.

## The console (`console/`)

`console/index.html` is the **AI Readiness Console**, a claude.ai artifact you
can install as a desktop app. Point it at this folder once, then:

- **Run full check**: runs `aiready run` and shows the report.
- **Ask the agent for fixes** (optional): shows what will be sent to Anthropic
  and what it may cost, then runs the agent on `reports\latest-summary.md`.
- **Run a task**: any task and files, for any client.
- **Review**: approve, reject or park each proposal, with a note. Only the
  decision, the proposal's number and title, who and when are saved.

## PC check: Check-MyPC (`device/`)

The third side: each Windows PC. `device/Check-MyPC.ps1` is a read-only,
offline PowerShell script. It checks updates, antivirus, firewall, exposed
ports, remote access, file sharing, accounts and disk encryption. It also
checks AI on the PC: Windows Recall, the Copilot in Windows policy, and the AI
desktop apps installed. With `-Json` it writes results the report can use:

```powershell
.venv\Scripts\python.exe -m aiready devices pcs\*.json                          # PCs only, no tenant
.venv\Scripts\python.exe -m aiready report snapshots\<date>.json --devices pcs\*.json   # tenant + PCs
```

PC findings join the same score and monthly "what changed" list. The demo
report includes three made-up PCs (`examples\devices\`). See
`device/README.md`.

## Tests

```powershell
.venv\Scripts\python.exe -m pytest        # scanner, PC check, run, agent definitions and runner
node extension\test\detector.test.js      # AI Guard detection rules
node extension\test\breach.test.js        # AI Guard breach-check helpers
```
