"""
Read-only Azure scan, phase 1: storage accounts, Key Vault, Azure AI services
and Defender for Cloud plans.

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


def _query(kind):
    return (f"resources | where type =~ '{kind}' "
            "| project id, name, kind, resourceGroup, subscriptionId, properties")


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


# ---------- Defender for Cloud ----------

def defender(arm, sub):
    plans = _section(lambda: {v["name"]: (v.get("properties") or {}).get("pricingTier")
                              for v in arm.pages(f"/subscriptions/{sub['id']}/providers/Microsoft.Security/pricings",
                                                 "2024-01-01")})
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
    out["defender"] = [defender(arm, s) for s in subs]
    return out
