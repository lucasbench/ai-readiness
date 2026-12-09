"""
Fix pack: the commands an admin can review and run to fix what the scan found.

The scanner stays read-only. This only *writes text*: for each finding and each
resource it names, a command to see the current value, the fix, the undo, what
the fix can break, and what it costs. Nothing here runs a command or holds
write access; the admin runs each fix with their own sign-in, one at a time.

Findings without a safe one-line command (Entra ID settings, SQL firewall rules,
RBAC, ...) get the report's manual steps instead.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Fix:
    target: str
    fix: list                       # command(s), in order
    check: str = ""                 # shows the current value; run it first
    undo: str = ""                  # empty: see `irreversible` or the manual note
    breaks: str = ""
    cost: str = ""
    irreversible: str = ""          # set when the fix cannot be turned back
    before: list = field(default_factory=list)   # commands to run first (e.g. allow your own IP)


def _sub(row):
    return f"--subscription {row['subscription_id']}"


def _rg_n(row):
    return f"-g {row['resource_group']} -n {row['name']} {_sub(row)}"


def _rid(row, provider):
    return (f"/subscriptions/{row['subscription_id']}/resourceGroups/{row['resource_group']}"
            f"/providers/{provider}/{row['name']}")


def _label(row):
    return f"{row['resource_group']}/{row['name']} ({row.get('subscription') or row['subscription_id']})"


# ---------- one recipe per finding id: row -> Fix ----------

def _storage(flag, on, off, breaks, query):
    return lambda r: Fix(
        _label(r), [f"az storage account update {_rg_n(r)} {flag} {on}"],
        check=f"az storage account show {_rg_n(r)} --query {query}",
        undo=f"az storage account update {_rg_n(r)} {flag} {off}", breaks=breaks)


def _vault(flag, on, off, breaks, query):
    return lambda r: Fix(
        _label(r), [f"az keyvault update {_rg_n(r)} {flag} {on}"],
        check=f"az keyvault show {_rg_n(r)} --query {query}",
        undo=f"az keyvault update {_rg_n(r)} {flag} {off}" if off else "", breaks=breaks)


def _resource_set(provider, prop, on, off, breaks):
    return lambda r: Fix(
        _label(r), [f"az resource update --ids {_rid(r, provider)} --set properties.{prop}={on}"],
        check=f"az resource show --ids {_rid(r, provider)} --query properties.{prop}",
        undo=f"az resource update --ids {_rid(r, provider)} --set properties.{prop}={off}", breaks=breaks)


def _webapp_config(flag, on, off, breaks, query):
    return lambda r: Fix(
        _label(r), [f"az webapp config set {_rg_n(r)} {flag} {on}"],
        check=f"az webapp config show {_rg_n(r)} --query {query}",
        undo=f"az webapp config set {_rg_n(r)} {flag} {off}", breaks=breaks)


def _publishing(r):
    def cmd(policy, allow):
        return (f"az resource update -g {r['resource_group']} {_sub(r)} --namespace Microsoft.Web "
                f"--resource-type basicPublishingCredentialsPolicies --parent sites/{r['name']} "
                f"--name {policy} --set properties.allow={allow}")
    return Fix(_label(r), [cmd("scm", "false"), cmd("ftp", "false")],
               check=(f"az resource show -g {r['resource_group']} {_sub(r)} --namespace Microsoft.Web "
                      f"--resource-type basicPublishingCredentialsPolicies --parent sites/{r['name']} "
                      "--name scm --query properties.allow"),
               undo=f"{cmd('scm', 'true')}  (and the same with ftp)",
               breaks="Deployments that use a publish profile, FTP or the Kudu password stop working. "
                      "Move them to GitHub Actions with OpenID Connect, or to a deployment with Entra ID.")


ALLOW_MY_IP = "Run the First step with your own public IP, or you lock yourself out."

RECIPES = {
    "AZ-ST-01": _storage("--allow-shared-key-access", "false", "true",
                         "Anything that signs in with the account key, a connection string or a key-signed SAS "
                         "stops working at once. Check the account's logs for key use first.",
                         "allowSharedKeyAccess"),
    "AZ-ST-02": _storage("--allow-blob-public-access", "false", "true",
                         "Containers set to public stop serving files to anonymous visitors (public images, "
                         "downloads, static sites).", "allowBlobPublicAccess"),
    "AZ-ST-03": lambda r: Fix(
        _label(r), [f"az storage account update {_rg_n(r)} --default-action Deny"],
        check=f"az storage account show {_rg_n(r)} --query networkRuleSet.defaultAction",
        undo=f"az storage account update {_rg_n(r)} --default-action Allow",
        before=[f"az storage account network-rule add -g {r['resource_group']} --account-name {r['name']} "
                f"{_sub(r)} --ip-address <your public IP>"],
        breaks="Only allowed networks and trusted Azure services can reach it. Apps outside those, the "
               "portal's data browser and your own PC lose access. " + ALLOW_MY_IP),
    "AZ-ST-04": _storage("--min-tls-version", "TLS1_2", "TLS1_0",
                         "Very old clients (TLS 1.0/1.1 only) can no longer connect.", "minimumTlsVersion"),
    "AZ-ST-05": _storage("--https-only", "true", "false",
                         "Clients using http:// links are refused.", "enableHttpsTrafficOnly"),
    "AZ-KV-02": lambda r: Fix(
        _label(r), [f"az keyvault update {_rg_n(r)} --enable-purge-protection true"],
        check=f"az keyvault show {_rg_n(r)} --query properties.enablePurgeProtection",
        breaks="Nothing in use. But a deleted vault can't be purged until its retention period ends, and "
               "its name can't be reused until then.",
        irreversible="Purge protection can never be turned off again on this vault."),
    "AZ-KV-03": _vault("--enable-rbac-authorization", "true", "false",
                       "Everyone who uses the vault through an access policy loses access until they hold a Key "
                       "Vault RBAC role. Assign roles first (for apps usually 'Key Vault Secrets User').",
                       "properties.enableRbacAuthorization"),
    "AZ-KV-04": lambda r: Fix(
        _label(r), [f"az keyvault update {_rg_n(r)} --default-action Deny"],
        check=f"az keyvault show {_rg_n(r)} --query properties.networkAcls.defaultAction",
        undo=f"az keyvault update {_rg_n(r)} --default-action Allow",
        before=[f"az keyvault network-rule add {_rg_n(r)} --ip-address <your public IP>"],
        breaks="Only allowed networks, private endpoints and trusted Azure services can reach it. Apps "
               "outside those and your own PC lose access. " + ALLOW_MY_IP),
    "AZ-AI-01": _resource_set("Microsoft.CognitiveServices/accounts", "disableLocalAuth", "true", "false",
                              "Apps and tools using an API key get 401 errors. Move them to Entra ID first (a "
                              "managed identity with the 'Cognitive Services OpenAI User' role)."),
    "AZ-AI-02": _resource_set("Microsoft.CognitiveServices/accounts", "publicNetworkAccess", "Disabled",
                              "Enabled",
                              "Only private endpoints can reach it. Apps, notebooks and portals calling it from "
                              "the internet, including from your PC, stop working."),
    "AZ-APP-01": lambda r: Fix(
        _label(r), [f"az webapp update {_rg_n(r)} --https-only true"],
        check=f"az webapp show {_rg_n(r)} --query httpsOnly",
        undo=f"az webapp update {_rg_n(r)} --https-only false",
        breaks="http:// requests are redirected to https://. Clients that can't follow redirects fail."),
    "AZ-APP-02": _webapp_config("--min-tls-version", "1.2", "1.0",
                                "Very old clients (TLS 1.0/1.1 only) can no longer connect.", "minTlsVersion"),
    "AZ-APP-03": _webapp_config("--ftps-state", "FtpsOnly", "AllAllowed",
                                "Plain FTP uploads fail; FTPS still works. Use Disabled if nobody deploys by FTP.",
                                "ftpsState"),
    "AZ-APP-04": _webapp_config("--remote-debugging-enabled", "false", "true",
                                "Visual Studio can't attach a remote debugger until it's turned on again.",
                                "remoteDebuggingEnabled"),
    "AZ-APP-05": _publishing,
    "AZ-APP-06": lambda r: Fix(
        _label(r), [f"az webapp identity assign {_rg_n(r)}"],
        check=f"az webapp identity show {_rg_n(r)}",
        undo=f"az webapp identity remove {_rg_n(r)}",
        breaks="Nothing by itself. Then give the identity only the roles it needs, and remove the "
               "passwords and keys it replaces from the app settings."),
    "AZ-ACR-01": lambda r: Fix(
        _label(r), [f"az acr update {_rg_n(r)} --admin-enabled false"],
        check=f"az acr show {_rg_n(r)} --query adminUserEnabled",
        undo=f"az acr update {_rg_n(r)} --admin-enabled true",
        breaks="'docker login' with the admin user and its passwords stops working. Use Entra ID "
               "(az acr login) or a managed identity with the AcrPull role."),
    "AZ-ACR-02": lambda r: Fix(
        _label(r), [f"az acr update {_rg_n(r)} --anonymous-pull-enabled false"],
        check=f"az acr show {_rg_n(r)} --query anonymousPullEnabled",
        undo=f"az acr update {_rg_n(r)} --anonymous-pull-enabled true",
        breaks="Anyone pulling images without signing in is refused."),
    "AZ-BK-01": lambda r: Fix(
        _label(r), [f"az backup vault backup-properties set {_rg_n(r)} --soft-delete-feature-state Enable"],
        check=f"az backup vault backup-properties show {_rg_n(r)}",
        undo=f"az backup vault backup-properties set {_rg_n(r)} --soft-delete-feature-state Disable",
        breaks="Nothing. Deleted backup data is kept for 14 days before it's really gone."),
    "AZ-LOG-02": lambda r: Fix(
        _label(r), [f"az monitor log-analytics workspace update {_rg_n(r)} --retention-time 90"],
        check=f"az monitor log-analytics workspace show {_rg_n(r)} --query retentionInDays",
        undo=f"az monitor log-analytics workspace update {_rg_n(r)} --retention-time <the old value>",
        breaks="Nothing.",
        cost="Retention past the included period is billed per GB per month; with Microsoft Sentinel on "
             "the workspace, 90 days is included. Check the price for your data volume."),
    "AZ-SQL-03": lambda r: Fix(
        _label(r), [f"az sql server ad-only-auth enable -g {r['resource_group']} --name {r['name']} {_sub(r)}"],
        check=f"az sql server ad-only-auth get -g {r['resource_group']} --name {r['name']} {_sub(r)}",
        undo=f"az sql server ad-only-auth disable -g {r['resource_group']} --name {r['name']} {_sub(r)}",
        breaks="Every SQL login (user name + password) stops working, including the server admin. Move apps "
               "to Entra ID or managed identities first, and make sure an Entra admin is set."),
    "AZ-SQL-05": lambda r: Fix(
        _label(r), [f"az sql server update {_rg_n(r)} --minimal-tls-version 1.2"],
        check=f"az sql server show {_rg_n(r)} --query minimalTlsVersion",
        undo=f"az sql server update {_rg_n(r)} --minimal-tls-version 1.0",
        breaks="Very old drivers (TLS 1.0/1.1 only) can no longer connect."),
}

# Defender plans: finding id -> Defender plan name.
DEFENDER = {"AZ-DF-01": "StorageAccounts", "AZ-DF-02": "KeyVaults", "AZ-DF-03": "AI",
            "AZ-DF-04": "VirtualMachines", "AZ-DF-05": "SqlServers", "AZ-DF-06": "AppServices",
            "AZ-DF-07": "Containers"}

# Which snapshot section holds the rows each finding's items name.
SECTION = {"AZ-ST": "storage", "AZ-KV": "key_vaults", "AZ-AI": "ai_services", "AZ-APP": "web_apps",
           "AZ-ACR": "registries", "AZ-BK": "backup_vaults", "AZ-LOG": "workspaces", "AZ-SQL": "sql_servers"}


def _rows(az, fid):
    rows = az.get(SECTION.get(fid.rsplit("-", 1)[0]), [])
    return rows if isinstance(rows, list) else []


def _secret_fixes(f, az, now):
    """AZ-KV-05/06 items look like 'rg/vault/name (secret)'."""
    vaults = {f"{v['resource_group']}/{v['name']}": v for v in _rows(az, "AZ-KV-00")}
    out = []
    for item in f.items:
        path, _, kind = item.rpartition(" (")
        kind = kind.rstrip(")")
        rg_vault, _, name = path.rpartition("/")
        v = vaults.get(rg_vault)
        if not v or kind not in ("secret", "key"):
            continue
        base = f"az keyvault {kind} set-attributes --vault-name {v['name']} --name {name} {_sub(v)}"
        show = f"az keyvault {kind} show --vault-name {v['name']} --name {name} {_sub(v)} --query attributes"
        if f.id == "AZ-KV-05":
            out.append(Fix(f"{item} in {_label(v)}", [base + " --enabled false"], check=show,
                           undo=base + " --enabled true",
                           breaks="Rotate it first: create a new value and update every app that uses it. "
                                  "Anything still using the expired value then fails, which shows where it "
                                  "was missed."))
        else:
            date = (now + timedelta(days=365)).strftime("%Y-%m-%dT00:00:00Z")
            out.append(Fix(f"{item} in {_label(v)}", [base + f" --expires {date}"], check=show,
                           undo=base + " --expires <a later date>",
                           breaks=f"Nothing now. It stops working on {date[:10]} unless it's rotated "
                                  "before then; plan that rotation."))
    return out


def _nsg_fixes(f, az):
    """AZ-NW-01/02 items look like "rg/nsg: rule 'name' (ports)"."""
    nsgs = {f"{n['resource_group']}/{n['name']}": n for n in (az.get("network") or {}).get("nsgs") or []}
    out = []
    for item in f.items:
        where, _, rest = item.partition(": rule '")
        rule = rest.split("'")[0]
        n = nsgs.get(where)
        if not n or not rule:
            continue
        args = f"-g {n['resource_group']} --nsg-name {n['name']} -n {rule} {_sub(n)}"
        out.append(Fix(f"rule '{rule}' in {_label(n)}",
                       [f"az network nsg rule update {args} --source-address-prefixes <your office IP>/32"],
                       check=f"az network nsg rule show {args} --query sourceAddressPrefix",
                       undo=f"az network nsg rule update {args} --source-address-prefixes <the value the check "
                            "printed>",
                       breaks="Only the address you give can reach that port. Or delete the rule instead: "
                              f"az network nsg rule delete {args}"))
    return out


def _defender_fixes(f, az):
    plan = DEFENDER[f.id]
    by_name = {d["subscription"]: d for d in az.get("defender") or []}
    out = []
    for name in f.items:
        d = by_name.get(name)
        if not d:
            continue
        sub = f"--subscription {d['subscription_id']}"
        before = ([f"az provider register --namespace Microsoft.Security {sub}"]
                  if d.get("plans") == {} else [])
        out.append(Fix(f"subscription {name}", [f"az security pricing create -n {plan} --tier standard {sub}"],
                       check=f"az security pricing show -n {plan} {sub} --query pricingTier",
                       undo=f"az security pricing create -n {plan} --tier free {sub}", before=before,
                       breaks="Nothing. It adds alerts and recommendations.",
                       cost="Billed per protected resource for as long as it's on, including resources "
                            "added later. Check the Defender for Cloud pricing page first; some plans "
                            "have a 30-day free trial."))
    return out


def fixes_for(f, az, now):
    """The Fix list for one finding, or [] when it needs manual steps."""
    if not az or not f.id.startswith("AZ-"):
        return []
    if f.id in ("AZ-KV-05", "AZ-KV-06"):
        return _secret_fixes(f, az, now)
    if f.id in ("AZ-NW-01", "AZ-NW-02"):
        return _nsg_fixes(f, az)
    if f.id in DEFENDER:
        return _defender_fixes(f, az)
    recipe = RECIPES.get(f.id)
    if not recipe:
        return []
    wanted = set(f.items)
    return [recipe(r) for r in _rows(az, f.id) if f"{r['resource_group']}/{r['name']}" in wanted]


# ---------- Markdown ----------

HEADER = """# Fix pack: {tenant}

Scan of {date}. **Review before you run anything.** The scanner only read your
settings; this file is text. Nothing has been changed.

How to use it:

1. Sign in with an account that may change these resources (the scan's read-only
   account can't): `az login`, then work in PowerShell or Bash.
2. Do **one fix at a time**: run *Check*, read *Can break*, run *First* if there is
   one, then *Fix*. Keep the *Undo* line at hand.
3. Replace anything in `<angle brackets>` before running it.
4. Scan again afterwards: the finding should be gone, and nothing else should break.

Fixes marked **Costs money** or **Can't be undone** need a decision first, not just a command.
"""


def _block(lines):
    return ["```powershell", *lines, "```"]


def render_fixpack(snapshot, findings, now=None):
    if now is None:
        stamp = snapshot.get("collected_at")
        now = datetime.fromisoformat(stamp) if stamp else datetime.now(timezone.utc)
        now = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    az = snapshot.get("azure") if isinstance(snapshot.get("azure"), dict) else {}
    tenant = (snapshot.get("tenant") or {}).get("name") or "your organisation"
    real = sorted((f for f in findings if f.severity in SEVERITY_ORDER),
                  key=lambda f: (SEVERITY_ORDER[f.severity], f.id))
    out = [HEADER.format(tenant=tenant, date=str(snapshot.get("collected_at", ""))[:10])]
    if not real:
        return "\n".join(out + ["No findings to fix."]) + "\n"
    scripted = manual = 0
    for f in real:
        out += [f"## {f.severity.capitalize()}: {f.title} ({f.id})", "", f.why, ""]
        fixes = fixes_for(f, az, now)
        if not fixes:
            manual += 1
            out += ["No safe one-line command for this one. Steps:", ""]
            out += [f"{i}. {step}" for i, step in enumerate(f.fix, 1)]
            if f.items:
                out += ["", "Applies to: " + ", ".join(f"`{i}`" for i in f.items[:20])
                        + (f" and {len(f.items) - 20} more" if len(f.items) > 20 else "")]
            out.append("")
            continue
        scripted += 1
        for x in fixes:
            out += [f"### {x.target}", ""]
            if x.irreversible:
                out += [f"**Can't be undone:** {x.irreversible}", ""]
            if x.cost:
                out += [f"**Costs money:** {x.cost}", ""]
            out += [f"**Can break:** {x.breaks}", ""]
            if x.check:
                out += ["Check (current value):", *_block([x.check]), ""]
            if x.before:
                out += ["First:", *_block(x.before), ""]
            out += ["Fix:", *_block(x.fix), ""]
            if x.undo:
                out += ["Undo:", *_block([x.undo]), ""]
    out += ["---", f"{scripted} findings with commands, {manual} with manual steps. "
            "Generated by ai-readiness; check each command against the current Azure CLI docs if it fails."]
    return "\n".join(out) + "\n"


def write_fixpack(snapshot, findings, path, now=None):
    from pathlib import Path
    Path(path).write_text(render_fixpack(snapshot, findings, now), encoding="utf-8")
    return path
