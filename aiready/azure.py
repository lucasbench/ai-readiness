"""
Read-only Azure scan. Phase 1: storage accounts, Key Vault, Azure AI services
and Defender for Cloud plans. Phase 2: network security groups, virtual
machines and Azure SQL. Phase 3: governance (owners, PIM, Azure Policy, locks,
backup), the app platform (App Service, container registries, AKS) and logging
(Microsoft Sentinel, log retention, where sign-in and activity logs go).

Signs in as a user who holds the Reader role on each subscription. It reads
settings only: never data, keys, connection strings or secret values. Key Vault
items are listed through Azure Resource Manager, which returns names and dates
but no values, and only the name, enabled flag and expiry date are kept.

Like the Microsoft 365 scan, every section is collected on its own: a missing
permission records {"error": ...} and the report says it could not be checked.
"""

import time
from datetime import datetime, timezone

import requests

from .graph import GraphError

ARM = "https://management.azure.com"
ARM_SCOPE = "https://management.azure.com/user_impersonation"
# The one POST this client sends: a Resource Graph query, which only reads.
RESOURCE_GRAPH = ARM + "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"
MAX_ITEMS = 500                     # per Key Vault, per list
CLOSED_NETWORK = ("Disabled", "SecuredByPerimeter")
OPENAI_KINDS = ("OpenAI", "AIServices")


class AzureError(GraphError):
    pass


class Arm:
    """Azure Resource Manager client: GET requests plus Resource Graph queries. Nothing writes."""

    def __init__(self, token, session=None, retries=4):
        self.session = session or requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {token}"})
        self.retries = retries

    def _send(self, method, url, body=None):
        if not url.startswith(ARM + "/"):
            raise AzureError(400, "refusing to send the token outside management.azure.com", url)
        if method == "POST" and url != RESOURCE_GRAPH:
            raise AzureError(400, "only Resource Graph queries may use POST", url)
        for attempt in range(self.retries):
            r = self.session.request(method, url, json=body, timeout=60)
            if r.status_code in (429, 503, 504) and attempt < self.retries - 1:
                time.sleep(float(r.headers.get("Retry-After", 5 * (attempt + 1))))
                continue
            if r.status_code >= 400:
                try:
                    message = r.json().get("error", {}).get("message", r.text[:200])
                except ValueError:
                    message = r.text[:200]
                raise AzureError(r.status_code, message, url.split("?")[0])
            return r.json()
        raise AzureError(429, "throttled", url.split("?")[0])

    def get(self, path, api_version):
        url = path if path.startswith("https://") else ARM + path
        if "api-version=" not in url:
            url += ("&" if "?" in url else "?") + f"api-version={api_version}"
        return self._send("GET", url)

    def pages(self, path, api_version, limit=None):
        """Yield items across nextLink pages, up to `limit` items."""
        data = self.get(path, api_version)
        count = 0
        while True:
            for item in data.get("value", []):
                yield item
                count += 1
                if limit is not None and count >= limit:
                    return
            nxt = data.get("nextLink")
            if not nxt:
                return
            data = self.get(nxt, api_version)

    def query(self, kql, subscriptions):
        """Run a Resource Graph query across the subscriptions; yields rows."""
        token = None
        while True:
            options = {"resultFormat": "objectArray", "$top": 1000}
            if token:
                options["$skipToken"] = token
            data = self._send("POST", RESOURCE_GRAPH,
                              {"subscriptions": subscriptions, "query": kql, "options": options})
            yield from data.get("data") or []
            token = data.get("$skipToken")
            if not token:
                return


def _section(fn):
    try:
        return fn()
    except GraphError as error:
        return {"error": str(error)}


def _never_set_up(error, *phrases):
    """A 404 that means the feature was never turned on (an answer), not a missing permission."""
    text = str(error).lower()
    return isinstance(error, GraphError) and error.status == 404 and any(p in text for p in phrases)


def _query(kind):
    return (f"resources | where type =~ '{kind}' "
            "| project id, name, type, kind, sku, identity, resourceGroup, subscriptionId, properties")


def _open_network(p):
    """True when the resource accepts traffic from any network."""
    acl = p.get("networkAcls") or {}
    return p.get("publicNetworkAccess") not in CLOSED_NETWORK and (acl.get("defaultAction") or "Allow") == "Allow"


def _base(r, subs):
    return {"name": r.get("name"), "resource_group": r.get("resourceGroup"),
            "subscription_id": r.get("subscriptionId"),
            "subscription": subs.get(r.get("subscriptionId"), r.get("subscriptionId"))}


# ---------- storage ----------

def summarize_storage(r, subs):
    p = r.get("properties") or {}
    return {**_base(r, subs),
            # Not set means allowed, on both: only an explicit false turns them off.
            "shared_key": p.get("allowSharedKeyAccess") is not False,
            "anonymous_blob": p.get("allowBlobPublicAccess") is not False,
            "open_network": _open_network(p),
            "min_tls": p.get("minimumTlsVersion") or "TLS1_0",
            "https_only": p.get("supportsHttpsTrafficOnly") is not False}


# ---------- Key Vault ----------

def _expiry(item):
    attrs = (item.get("properties") or {}).get("attributes") or {}
    exp = attrs.get("exp")
    return {"name": item.get("name"), "enabled": attrs.get("enabled") is not False,
            "expires": datetime.fromtimestamp(exp, timezone.utc).isoformat() if exp else None}


def vault_items(arm, vault_id):
    """Names, enabled flags and expiry dates of a vault's secrets and keys. Never values."""
    out = []
    for kind in ("secrets", "keys"):
        for item in arm.pages(f"{vault_id}/{kind}", "2023-07-01", limit=MAX_ITEMS):
            out.append({**_expiry(item), "kind": kind[:-1]})
    return out


def summarize_vault(r, subs, arm):
    p = r.get("properties") or {}
    vault = {**_base(r, subs),
             "soft_delete": p.get("enableSoftDelete") is not False,     # on by default since 2020
             "purge_protection": p.get("enablePurgeProtection") is True,
             "rbac": p.get("enableRbacAuthorization") is True,
             "open_network": _open_network(p)}
    items = _section(lambda: vault_items(arm, r["id"]))
    vault["items"] = items
    return vault


# ---------- Azure AI services ----------

def rai_policies(arm, account_id):
    """Content filter policy name -> whether Prompt Shields (jailbreak) blocks attacks."""
    out = {}
    for pol in arm.pages(f"{account_id}/raiPolicies", "2024-10-01"):
        filters = (pol.get("properties") or {}).get("contentFilters") or []
        jb = [f for f in filters if str(f.get("name", "")).lower() == "jailbreak"]
        out[pol.get("name")] = bool(jb) and all(f.get("enabled") and f.get("blocking") for f in jb)
    return out


def ai_deployments(arm, account_id):
    policies = rai_policies(arm, account_id)
    out = []
    for d in arm.pages(f"{account_id}/deployments", "2024-10-01"):
        p = d.get("properties") or {}
        policy = p.get("raiPolicyName")
        out.append({"name": d.get("name"), "model": (p.get("model") or {}).get("name"),
                    "content_filter": policy,
                    # None: the policy wasn't listed, so the scan can't tell.
                    "prompt_shields": policies.get(policy) if policy else None})
    return out


def summarize_ai(r, subs, arm):
    p = r.get("properties") or {}
    account = {**_base(r, subs), "kind": r.get("kind"),
               "key_auth": p.get("disableLocalAuth") is not True,
               "open_network": _open_network(p)}
    if r.get("kind") in OPENAI_KINDS:
        account["deployments"] = _section(lambda: ai_deployments(arm, r["id"]))
    return account


# ---------- network and virtual machines ----------

INTERNET = {"*", "0.0.0.0/0", "internet", "any", "::/0"}
MGMT_PORTS = (22, 3389, 5985, 5986)                  # SSH, RDP, WinRM
DATA_PORTS = (445, 1433, 3306, 5432, 6379, 9200, 27017)   # SMB, SQL Server, MySQL, Postgres, Redis, Elastic, Mongo
NO_NSG_SUBNETS = {"gatewaysubnet", "azurefirewallsubnet", "azurefirewallmanagementsubnet",
                  "azurebastionsubnet", "routeserversubnet"}   # Azure manages or forbids NSGs on these


def _lid(value):
    """ARM ids are case-insensitive: compare them in lower case."""
    return (value or "").lower()


def _ref(obj):
    return _lid((obj or {}).get("id"))


def _list(props, one, many):
    return [v for v in [props.get(one), *(props.get(many) or [])] if v not in (None, "")]


def _covers(port_range, port):
    if port_range == "*":
        return True
    lo, _, hi = str(port_range).partition("-")
    try:
        return int(lo) <= port <= int(hi or lo)
    except ValueError:
        return False


def first_internet_rule(rules, port):
    """The rule that decides internet traffic to this TCP port: lowest priority number wins."""
    matching = []
    for r in rules:
        p = r.get("properties") or {}
        if (p.get("direction") == "Inbound" and str(p.get("protocol", "*")).lower() in ("*", "tcp")
                and any(str(s).lower() in INTERNET for s in _list(p, "sourceAddressPrefix", "sourceAddressPrefixes"))
                and any(_covers(pr, port) for pr in _list(p, "destinationPortRange", "destinationPortRanges"))):
            matching.append((p.get("priority", 65000), p.get("access"), r.get("name")))
    if not matching:
        return None                  # the default rules deny inbound internet traffic
    _, access, name = min(matching)
    return name if access == "Allow" else None


def summarize_nsg(r, subs):
    rules = (r.get("properties") or {}).get("securityRules") or []
    open_ports = {}
    for port in MGMT_PORTS + DATA_PORTS:
        name = first_internet_rule(rules, port)
        if name:
            open_ports[str(port)] = name
    return {**_base(r, subs), "id": _lid(r.get("id")), "open_ports": open_ports}


def subnets_without_nsg(vnets, subs):
    out, nsg_of = [], {}
    for v in vnets:
        for sn in (v.get("properties") or {}).get("subnets") or []:
            nsg = _ref((sn.get("properties") or {}).get("networkSecurityGroup"))
            nsg_of[_lid(sn.get("id"))] = nsg
            if not nsg and _lid(sn.get("name")) not in NO_NSG_SUBNETS:
                out.append(f"{v.get('resourceGroup')}/{v.get('name')}/{sn.get('name')}")
    return out, nsg_of


def vm_exposure(vm_id, nics, nsg_open, subnet_nsg, public_ips):
    """Ports reachable from the internet, and whether the VM has a public IP at all."""
    exposed, has_public = set(), False
    for nic in nics.get(vm_id, []):
        p = nic.get("properties") or {}
        nic_nsg = _ref(p.get("networkSecurityGroup"))
        for ipc in p.get("ipConfigurations") or []:
            ip = (ipc.get("properties") or {})
            pip = _ref(ip.get("publicIPAddress"))
            if not pip:
                continue
            has_public = True
            nsgs = [n for n in (nic_nsg, subnet_nsg.get(_ref(ip.get("subnet")))) if n]
            for port in MGMT_PORTS:
                if nsgs:
                    # Traffic must pass every NSG on its path; an unknown NSG counts as closed.
                    if all(str(port) in nsg_open.get(n, {}) for n in nsgs):
                        exposed.add(port)
                elif public_ips.get(pip, "basic") == "basic":
                    exposed.add(port)          # Basic public IPs are open with no NSG; Standard ones are closed
    return sorted(exposed), has_public


def collect_network(arm, ids, names):
    nsgs = [summarize_nsg(r, names) for r in arm.query(_query("microsoft.network/networksecuritygroups"), ids)]
    bare, subnet_nsg = subnets_without_nsg(list(arm.query(_query("microsoft.network/virtualnetworks"), ids)), names)
    return {"nsgs": nsgs, "subnets_without_nsg": bare}, subnet_nsg


def collect_vms(arm, ids, names, nsgs, subnet_nsg):
    nics = {}
    for n in arm.query(_query("microsoft.network/networkinterfaces"), ids):
        vm = _ref((n.get("properties") or {}).get("virtualMachine"))
        if vm:
            nics.setdefault(vm, []).append(n)
    public_ips = {_lid(r.get("id")): _lid((r.get("sku") or {}).get("name") or "basic")
                  for r in arm.query(_query("microsoft.network/publicipaddresses"), ids)}
    nsg_open = {n["id"]: n["open_ports"] for n in nsgs}
    out = []
    for r in arm.query(_query("microsoft.compute/virtualmachines"), ids):
        p = r.get("properties") or {}
        sec = p.get("securityProfile") or {}
        exposed, public = vm_exposure(_lid(r.get("id")), nics, nsg_open, subnet_nsg, public_ips)
        out.append({**_base(r, subs=names),
                    "os": ((p.get("storageProfile") or {}).get("osDisk") or {}).get("osType"),
                    "public_ip": public, "exposed_ports": exposed,
                    "trusted_launch": sec.get("securityType") in ("TrustedLaunch", "ConfidentialVM"),
                    "encryption_at_host": sec.get("encryptionAtHost") is True})
    return out


# ---------- Azure SQL ----------

SQL_API = "2021-11-01"
MAX_DATABASES = 100


def sql_details(arm, server_id):
    rules = list(arm.pages(f"{server_id}/firewallRules", SQL_API))
    whole = [r.get("name") for r in rules if (r.get("properties") or {}).get("startIpAddress") == "0.0.0.0"
             and (r.get("properties") or {}).get("endIpAddress") == "255.255.255.255"]
    azure = any((r.get("properties") or {}).get("startIpAddress") == "0.0.0.0"
                and (r.get("properties") or {}).get("endIpAddress") == "0.0.0.0" for r in rules)
    entra = [(a.get("properties") or {}).get("azureADOnlyAuthentication")
             for a in arm.pages(f"{server_id}/azureADOnlyAuthentications", SQL_API)]
    audit = (arm.get(f"{server_id}/auditingSettings/default", SQL_API).get("properties") or {}).get("state")
    no_tde = []
    for db in arm.pages(f"{server_id}/databases", SQL_API, limit=MAX_DATABASES):
        if _lid(db.get("name")) == "master":
            continue
        tde = list(arm.pages(f"{server_id}/databases/{db.get('name')}/transparentDataEncryption", SQL_API))
        if any((t.get("properties") or {}).get("state") == "Disabled" for t in tde):
            no_tde.append(db.get("name"))
    return {"internet_rules": whole, "azure_services": azure,
            "other_rules": len(rules) - len(whole) - int(azure),
            "entra_only": any(entra), "auditing": audit == "Enabled", "databases_without_tde": no_tde}


def summarize_sql(r, subs, arm):
    p = r.get("properties") or {}
    server = {**_base(r, subs), "public_access": p.get("publicNetworkAccess") != "Disabled",
              "min_tls": p.get("minimalTlsVersion") or "None"}
    server["details"] = _section(lambda: sql_details(arm, r["id"]))
    return server


# ---------- governance ----------

OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
USER_ACCESS_ADMIN = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
CRITICAL_TYPES = ("microsoft.keyvault/vaults", "microsoft.recoveryservices/vaults", "microsoft.sql/servers",
                  "microsoft.network/virtualnetworks", "microsoft.dataprotection/backupvaults")
LOCKS = "/providers/microsoft.authorization/locks/"


def _role(a):
    return _lid((a.get("properties") or {}).get("roleDefinitionId")).rsplit("/", 1)[-1]


def lock_scopes(locks):
    """Each lock covers its scope and everything under it."""
    return [_lid(l.get("id")).split(LOCKS)[0] for l in locks if LOCKS in _lid(l.get("id"))]


def unlocked(resources, scopes):
    return [r for r in resources
            if not any(_lid(r.get("id")) == sc or _lid(r.get("id")).startswith(sc + "/") for sc in scopes)]


def governance(arm, sub, critical, names):
    base = f"/subscriptions/{sub['id']}/providers/Microsoft.Authorization"
    out = {"subscription": sub["name"], "subscription_id": sub["id"]}

    def owners():
        rows = arm.pages(f"{base}/roleAssignments?$filter=atScope()", "2022-04-01")
        return [{"principal": (a.get("properties") or {}).get("principalId"),
                 "type": (a.get("properties") or {}).get("principalType"),
                 "role": "Owner" if _role(a) == OWNER else "User Access Administrator"}
                for a in rows if _role(a) in (OWNER, USER_ACCESS_ADMIN)]
    out["owners"] = _section(owners)
    out["eligible_owners"] = _section(lambda: sum(
        1 for a in arm.pages(f"{base}/roleEligibilitySchedules?$filter=atScope()", "2020-10-01")
        if _role(a) in (OWNER, USER_ACCESS_ADMIN)))
    out["policy_assignments"] = _section(lambda: sum(1 for _ in arm.pages(f"{base}/policyAssignments", "2023-04-01")))

    def locks():
        scopes = lock_scopes(arm.pages(f"{base}/locks", "2020-05-01"))
        mine = [r for r in critical if _lid(r.get("subscriptionId")) == _lid(sub["id"])]
        return [{**_base(r, names), "type": _lid(r.get("type"))} for r in unlocked(mine, scopes)]
    out["unlocked"] = _section(locks)
    out["activity_log_to_workspace"] = _section(lambda: any(
        (d.get("properties") or {}).get("workspaceId")
        for d in arm.pages(f"/subscriptions/{sub['id']}/providers/Microsoft.Insights/diagnosticSettings",
                           "2021-05-01-preview")))
    return out


NONCOMPLIANT = ("policyresources | where type =~ 'microsoft.policyinsights/policystates' "
                "| where properties.complianceState =~ 'NonCompliant' "
                "| summarize resources=dcount(tostring(properties.resourceId)) by subscriptionId, "
                "policy=tostring(properties.policyDefinitionName)")


def summarize_backup(r, subs):
    sec = (r.get("properties") or {}).get("securitySettings") or {}
    soft = sec.get("softDeleteSettings") or {}
    soft_state = soft.get("softDeleteState") or soft.get("state")
    mua = sec.get("multiUserAuthorization")
    return {**_base(r, subs),
            "type": "Recovery Services" if _lid(r.get("type")).startswith("microsoft.recoveryservices") else "Backup",
            "soft_delete": None if soft_state is None else _lid(soft_state) != "disabled",
            "immutable": _lid((sec.get("immutabilitySettings") or {}).get("state")) in ("unlocked", "locked"),
            # None: the API didn't say, so the scan can't tell.
            "mua": None if mua is None else _lid(mua) == "enabled"}


# ---------- app platform ----------

WEB_API = "2023-12-01"
MAX_SITES = 200


def summarize_site(r, subs, arm):
    p = r.get("properties") or {}
    site = {**_base(r, subs), "kind": r.get("kind"), "https_only": p.get("httpsOnly") is True,
            "identity": bool(r.get("identity")) and _lid((r.get("identity") or {}).get("type")) not in ("", "none")}

    def config():
        c = arm.get(f"{r['id']}/config/web", WEB_API).get("properties") or {}
        scm = arm.get(f"{r['id']}/basicPublishingCredentialsPolicies/scm", WEB_API).get("properties") or {}
        return {"min_tls": c.get("minTlsVersion") or "1.2", "ftp": c.get("ftpsState") or "AllAllowed",
                "remote_debugging": c.get("remoteDebuggingEnabled") is True,
                "basic_auth": scm.get("allow") is not False}
    site["config"] = _section(config)
    return site


def summarize_registry(r, subs):
    p = r.get("properties") or {}
    return {**_base(r, subs), "admin_user": p.get("adminUserEnabled") is True,
            "anonymous_pull": p.get("anonymousPullEnabled") is True, "open_network": _open_network(p)}


def summarize_aks(r, subs):
    p = r.get("properties") or {}
    api = p.get("apiServerAccessProfile") or {}
    addons = p.get("addonProfiles") or {}
    policy = next((v for k, v in addons.items() if k.lower() == "azurepolicy"), {}) or {}
    return {**_base(r, subs), "local_accounts": p.get("disableLocalAccounts") is not True,
            "entra": bool(p.get("aadProfile")),
            "public_api": not api.get("enablePrivateCluster") and not api.get("authorizedIPRanges"),
            "network_policy": bool((p.get("networkProfile") or {}).get("networkPolicy")
                                   not in (None, "", "none")),
            "azure_policy": policy.get("enabled") is True}


# ---------- logging and Microsoft Sentinel ----------

SENTINEL_API = "2024-03-01"
MAX_WORKSPACES = 20
SIGNIN_LOGS = {"signinlogs", "auditlogs"}


def summarize_workspace(r, subs, arm):
    p = r.get("properties") or {}
    ws = {**_base(r, subs), "retention_days": p.get("retentionInDays")}

    def sentinel():
        try:
            states = list(arm.pages(f"{r['id']}/providers/Microsoft.SecurityInsights/onboardingStates",
                                    SENTINEL_API))
        except GraphError as error:
            if _never_set_up(error, "sentinel was not found"):
                return {"on": False}
            raise
        if not states:
            return {"on": False}
        kinds = sorted({c.get("kind") for c in arm.pages(
            f"{r['id']}/providers/Microsoft.SecurityInsights/dataConnectors", SENTINEL_API) if c.get("kind")})
        return {"on": True, "connectors": kinds}
    ws["sentinel"] = _section(sentinel)
    return ws


def entra_log_export(arm):
    """Whether Entra sign-in and audit logs are sent to a Log Analytics workspace (tenant-level setting)."""
    for d in arm.pages("/providers/microsoft.aadiam/diagnosticSettings", "2017-04-01"):
        p = d.get("properties") or {}
        sent = {_lid(l.get("category")) for l in p.get("logs") or [] if l.get("enabled")}
        if p.get("workspaceId") and SIGNIN_LOGS <= sent:
            return True
    return False


# ---------- Defender for Cloud ----------

def defender(arm, sub):
    def pricings():
        try:
            return {v["name"]: (v.get("properties") or {}).get("pricingTier")
                    for v in arm.pages(f"/subscriptions/{sub['id']}/providers/Microsoft.Security/pricings",
                                       "2024-01-01")}
        except GraphError as error:
            if _never_set_up(error, "register to microsoft.security", "not registered"):
                return {}          # Defender for Cloud never set up here: every paid plan is off
            raise
    plans = _section(pricings)
    score = _section(lambda: (arm.get(f"/subscriptions/{sub['id']}/providers/Microsoft.Security/secureScores/ascScore",
                                      "2020-01-01").get("properties") or {}).get("score") or {})
    return {"subscription": sub["name"], "subscription_id": sub["id"], "plans": plans, "score": score}


def collect_azure(arm, now=None):
    now = now or datetime.now(timezone.utc)
    subs = _section(lambda: [{"id": s["subscriptionId"], "name": s.get("displayName") or s["subscriptionId"]}
                             for s in arm.pages("/subscriptions", "2022-12-01")
                             if s.get("state") not in ("Disabled", "Deleted")])
    out = {"collected_at": now.isoformat(), "subscriptions": subs}
    if "error" in subs or not subs:
        return out
    ids = [s["id"] for s in subs]
    names = {s["id"]: s["name"] for s in subs}
    out["storage"] = _section(lambda: [summarize_storage(r, names)
                                       for r in arm.query(_query("microsoft.storage/storageaccounts"), ids)])
    out["key_vaults"] = _section(lambda: [summarize_vault(r, names, arm)
                                          for r in arm.query(_query("microsoft.keyvault/vaults"), ids)])
    out["ai_services"] = _section(lambda: [summarize_ai(r, names, arm)
                                           for r in arm.query(_query("microsoft.cognitiveservices/accounts"), ids)])
    subnet_nsg = {}

    def network():
        nonlocal subnet_nsg
        result, subnet_nsg = collect_network(arm, ids, names)
        return result
    out["network"] = _section(network)
    nsgs = out["network"]["nsgs"] if "error" not in out["network"] else []
    out["vms"] = _section(lambda: collect_vms(arm, ids, names, nsgs, subnet_nsg))
    out["sql_servers"] = _section(lambda: [summarize_sql(r, names, arm)
                                           for r in arm.query(_query("microsoft.sql/servers"), ids)])
    out["defender"] = [defender(arm, s) for s in subs]

    # Phase 3
    critical = _section(lambda: list(arm.query(
        "resources | where type in~ (" + ", ".join(f"'{t}'" for t in CRITICAL_TYPES) + ") "
        "| project id, name, type, resourceGroup, subscriptionId", ids)))
    out["governance"] = [governance(arm, s, critical if isinstance(critical, list) else [], names) for s in subs]
    if not isinstance(critical, list):
        for g in out["governance"]:
            g["unlocked"] = critical
    out["policy_noncompliance"] = _section(lambda: [
        {"subscription": names.get(r.get("subscriptionId"), r.get("subscriptionId")),
         "policy": r.get("policy"), "resources": r.get("resources")} for r in arm.query(NONCOMPLIANT, ids)])
    out["backup_vaults"] = _section(lambda: [
        summarize_backup(r, names) for kind in ("microsoft.recoveryservices/vaults", "microsoft.dataprotection/backupvaults")
        for r in arm.query(_query(kind), ids)])
    out["web_apps"] = _section(lambda: [summarize_site(r, names, arm) for r in
                                        list(arm.query(_query("microsoft.web/sites"), ids))[:MAX_SITES]])
    out["registries"] = _section(lambda: [summarize_registry(r, names)
                                          for r in arm.query(_query("microsoft.containerregistry/registries"), ids)])
    out["aks"] = _section(lambda: [summarize_aks(r, names)
                                   for r in arm.query(_query("microsoft.containerservice/managedclusters"), ids)])
    out["workspaces"] = _section(lambda: [summarize_workspace(r, names, arm) for r in
                                          list(arm.query(_query("microsoft.operationalinsights/workspaces"), ids))[:MAX_WORKSPACES]])
    out["entra_logs_to_workspace"] = _section(lambda: entra_log_export(arm))
    return out
