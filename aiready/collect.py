"""
Collect a read-only snapshot of a Microsoft 365 tenant's AI-readiness posture.

Every section is collected independently: if a permission or licence is
missing, that section records {"error": ...} and the report says it could not
be checked, instead of the whole scan failing.

The snapshot holds names, paths and counts, never file contents.
"""

import re
from datetime import datetime, timedelta, timezone

from .graph import BETA, GraphError

GLOBAL_ADMIN_TEMPLATE = "62e90394-69f5-4237-9190-012177145e10"
MICROSOFT_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"   # first-party Microsoft apps
STALE_DAYS = 90

AI_KEYWORDS = ("openai", "chatgpt", "gpt", "gemini", "claude", "anthropic", "perplexity",
               "otter", "fireflies", "jasper", "copy.ai", "grammarly", "notion ai", "read.ai",
               "tl;dv", "fathom", "mistral", "deepseek", "poe", "writer")
BROAD_SCOPES = {"Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All",
                "Sites.FullControl.All", "Mail.Read", "Mail.ReadWrite", "Notes.Read.All",
                "Notes.ReadWrite.All", "Chat.Read", "Chat.ReadWrite", "ChannelMessage.Read.All"}
EVERYONE_NAMES = ("everyone except external users", "everyone")
MS_GRAPH_APP = "00000003-0000-0000-c000-000000000000"
PHISH_RESISTANT = "00000000-0000-0000-0000-000000000004"   # built-in authentication strength
# Application permissions (no signed-in user) that let an app make itself or anyone an admin.
ESCALATION_ROLES = {"RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
                    "Application.ReadWrite.All", "Directory.ReadWrite.All"}
# Application permissions that read or change everyone's data.
DATA_ROLES = {"Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.Read.All", "Files.ReadWrite.All",
              "Sites.Read.All", "Sites.ReadWrite.All", "Sites.FullControl.All", "Chat.Read.All",
              "ChannelMessage.Read.All", "Notes.Read.All", "User.ReadWrite.All", "Group.ReadWrite.All"}
LONG_SECRET_DAYS = 366

SCOPES = ["Policy.Read.All", "RoleManagement.Read.Directory", "User.Read.All",
          "AuditLog.Read.All", "Directory.Read.All", "Reports.Read.All",
          "Sites.Read.All", "Files.Read.All", "SharePointTenantSettings.Read.All",
          "InformationProtectionPolicy.Read"]


def _section(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except GraphError as error:
        return {"error": str(error)}


_FRACTION = re.compile(r"\.(\d+)")


def _parse_time(value):
    """Graph timestamps; Python 3.10 reads at most 6 fraction digits, Graph sends up to 7.
    An unreadable value counts as unknown rather than stopping the scan."""
    if not value:
        return None
    text = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), value.replace("Z", "+00:00"), count=1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# ---------- identity ----------

def summarize_ca_policy(p):
    cond = p.get("conditions") or {}
    users = (cond.get("users") or {}).get("includeUsers") or []
    grant = p.get("grantControls") or {}
    controls = grant.get("builtInControls") or []
    client_types = cond.get("clientAppTypes") or []
    strength = (grant.get("authenticationStrength") or {}).get("id")
    return {
        "name": p.get("displayName"),
        "state": p.get("state"),
        "all_users": "All" in users,
        "admin_roles": bool((cond.get("users") or {}).get("includeRoles")),
        "requires_mfa": "mfa" in controls or bool(grant.get("authenticationStrength")),
        "phish_resistant": strength == PHISH_RESISTANT,
        "blocks_legacy": "block" in controls and bool({"exchangeActiveSync", "other"} & set(client_types)),
        "sign_in_risk": bool(cond.get("signInRiskLevels")),
        "user_risk": bool(cond.get("userRiskLevels")),
    }


def consent_mode(policy):
    """'allowed' (any app), 'limited' (verified/low-risk only) or 'blocked'."""
    if "value" in policy:            # some tenants return a collection
        policy = (policy["value"] or [{}])[0]
    assigned = (policy.get("defaultUserRolePermissions") or {}).get("permissionGrantPoliciesAssigned") or []
    if any(a.endswith("microsoft-user-default-legacy") for a in assigned):
        return "allowed"
    if any("ManagePermissionGrantsForSelf" in a for a in assigned):
        return "limited"
    return "blocked"


def collect_identity(g, now):
    out = {}
    sd = _section(g.get, "/policies/identitySecurityDefaultsEnforcementPolicy")
    out["security_defaults"] = None if "error" in sd else bool(sd.get("isEnabled"))

    ca = _section(lambda: [summarize_ca_policy(p) for p in g.pages("/identity/conditionalAccess/policies")])
    out["ca_policies"] = ca

    def admins():
        roles = [r for r in g.pages("/directoryRoles") if r.get("roleTemplateId") == GLOBAL_ADMIN_TEMPLATE]
        if not roles:
            return []
        return sorted(m.get("userPrincipalName") or m.get("displayName") or m.get("id")
                      for m in g.pages(f"/directoryRoles/{roles[0]['id']}/members"))
    out["global_admins"] = _section(admins)

    def mfa():
        rows = [r for r in g.pages("/reports/authenticationMethods/userRegistrationDetails")
                if r.get("userType", "member") == "member"]
        missing = sorted(r.get("userPrincipalName") for r in rows if not r.get("isMfaRegistered"))
        return {"users": len(rows), "registered": len(rows) - len(missing), "not_registered": missing}
    out["mfa"] = _section(mfa)

    def guests():
        select = "userPrincipalName,displayName,createdDateTime,signInActivity"
        params = {"$filter": "userType eq 'Guest'", "$select": select}
        try:
            rows = list(g.pages("/users", params=params))
        except GraphError:      # signInActivity needs Entra ID P1 + AuditLog.Read.All
            params["$select"] = "userPrincipalName,displayName,createdDateTime"
            rows = list(g.pages("/users", params=params))
        cutoff = now - timedelta(days=STALE_DAYS)
        stale, unknown = [], 0
        for r in rows:
            if "signInActivity" not in r:
                unknown += 1
                continue
            last = _parse_time((r.get("signInActivity") or {}).get("lastSignInDateTime"))
            created = _parse_time(r.get("createdDateTime"))
            if (last and last < cutoff) or (not last and created and created < cutoff):
                stale.append(r.get("userPrincipalName"))
        return {"total": len(rows), "stale": sorted(stale), "activity_unknown": unknown}
    out["guests"] = _section(guests)

    pol = _section(g.get, "/policies/authorizationPolicy")
    out["user_consent"] = pol if "error" in pol else consent_mode(pol)

    # Phase 4 (SC-500 chapter 1): sign-in methods, PIM and risk policies.
    def methods():
        p = g.get("/policies/authenticationMethodsPolicy")
        return {"enabled": sorted(c.get("id") for c in p.get("authenticationMethodConfigurations") or []
                                  if c.get("state") == "enabled"),
                "migration": p.get("policyMigrationState")}
    out["auth_methods"] = _section(methods)
    out["eligible_global_admins"] = _section(lambda: sum(1 for _ in g.pages(
        "/roleManagement/directory/roleEligibilitySchedules",
        params={"$filter": f"roleDefinitionId eq '{GLOBAL_ADMIN_TEMPLATE}'"})))   # needs Entra ID P2

    def p2():
        return any(sp.get("servicePlanName") == "AAD_PREMIUM_P2" and sku.get("capabilityStatus") == "Enabled"
                   for sku in g.pages("/subscribedSkus") for sp in sku.get("servicePlans") or [])
    out["has_p2"] = _section(p2)
    return out


# ---------- sharing ----------

def classify_permissions(perms):
    """Return the exposure kinds in a list of driveItem permissions."""
    kinds = set()
    for p in perms:
        scope = (p.get("link") or {}).get("scope")
        if scope == "anonymous":
            kinds.add("anonymous")
        elif scope == "organization":
            kinds.add("organization")
        grantees = [p.get("grantedToV2") or {}] + list(p.get("grantedToIdentitiesV2") or [])
        for gr in grantees:
            for key in ("siteGroup", "group", "user"):
                name = ((gr.get(key) or {}).get("displayName") or "").lower()
                if name in EVERYONE_NAMES:
                    kinds.add("everyone")
    return kinds


def collect_sharing(g, max_sites=200, max_items=5000, fallback_items=200):
    out = {}
    settings = _section(g.get, "/admin/sharepoint/settings")
    out["tenant"] = settings if "error" in settings else {
        "sharing_capability": settings.get("sharingCapability"),
        "resharing_by_external_users": settings.get("isResharingByExternalUsersEnabled"),
        "domain_restriction": settings.get("sharingDomainRestrictionMode"),
    }

    def links():
        found = {"anonymous": [], "organization": [], "everyone": []}
        stats = {"sites_scanned": 0, "drives_scanned": 0, "items_checked": 0, "truncated": False,
                 "errors": 0}
        sites = list(g.pages("/sites", params={"search": "*"}, limit=max_sites + 1))
        if len(sites) > max_sites:
            stats["truncated"], sites = True, sites[:max_sites]
        for site in sites:
            stats["sites_scanned"] += 1
            site_name = site.get("displayName") or site.get("name") or site.get("webUrl")
            try:
                drives = list(g.pages(f"/sites/{site['id']}/drives"))
            except GraphError:
                stats["errors"] += 1
                continue
            for drive in drives:
                stats["drives_scanned"] += 1
                try:
                    items = list(g.pages(f"/drives/{drive['id']}/root/delta", limit=max_items + 1))
                except GraphError:
                    stats["errors"] += 1
                    continue
                if len(items) > max_items:
                    stats["truncated"], items = True, items[:max_items]
                # Graph marks these with facets that can be empty objects ({}), so test presence.
                items = [i for i in items if "deleted" not in i and "root" not in i]
                candidates = [i for i in items if i.get("shared")]
                if not candidates and not any("shared" in i for i in items):
                    candidates = items[:fallback_items]   # tenant didn't return the shared facet
                for item in candidates:
                    stats["items_checked"] += 1
                    try:
                        perms = list(g.pages(f"/drives/{drive['id']}/items/{item['id']}/permissions"))
                    except GraphError:
                        stats["errors"] += 1
                        continue
                    for kind in classify_permissions(perms):
                        found[kind].append({"site": site_name, "drive": drive.get("name"),
                                            "item": item.get("name"), "url": item.get("webUrl")})
        return {**found, **stats}
    out["links"] = _section(links)
    return out


# ---------- labels ----------

def collect_labels(g):
    for base in ("", BETA):
        try:
            rows = list(g.pages(f"{base}/security/informationProtection/sensitivityLabels"))
            return {"count": len(rows), "names": sorted(r.get("name") or r.get("displayName") or "?"
                                                         for r in rows)}
        except GraphError as error:
            last = error
    return {"error": str(last)}


# ---------- apps ----------

def is_ai_app(name, publisher=""):
    text = f"{name} {publisher}".lower()
    return any(k in text for k in AI_KEYWORDS)


def collect_apps(g, now=None, self_app=None):
    """Apps users or admins consented to. self_app is the scanner's own app id: its read
    permissions were granted for this scan, so it isn't reported as a third-party app."""
    grants = list(g.pages("/oauth2PermissionGrants"))
    by_client = {}
    for gr in grants:
        entry = by_client.setdefault(gr["clientId"], {"scopes": set(), "tenant_wide": False, "users": 0})
        entry["scopes"].update((gr.get("scope") or "").split())
        if gr.get("consentType") == "AllPrincipals":
            entry["tenant_wide"] = True
        else:
            entry["users"] += 1
    ai, broad = [], []
    for client_id, entry in by_client.items():
        try:
            sp = g.get(f"/servicePrincipals/{client_id}",
                       params={"$select": "appId,displayName,appOwnerOrganizationId,publisherName"})
        except GraphError:
            continue
        if sp.get("appOwnerOrganizationId") == MICROSOFT_TENANT:
            continue
        if self_app and sp.get("appId") == self_app:
            continue
        row = {"name": sp.get("displayName"), "publisher": sp.get("publisherName"),
               "scopes": sorted(entry["scopes"]), "tenant_wide": entry["tenant_wide"],
               "users": entry["users"],
               "broad_scopes": sorted(entry["scopes"] & BROAD_SCOPES)}
        if is_ai_app(row["name"] or "", row["publisher"] or ""):
            ai.append(row)
        elif row["broad_scopes"]:
            broad.append(row)
    key = lambda r: (r["name"] or "").lower()
    return {"ai_apps": sorted(ai, key=key), "broad_data_apps": sorted(broad, key=key),
            "app_permissions": _section(collect_app_permissions, g),
            "app_secrets": _section(collect_app_secrets, g, now)}


def collect_app_permissions(g):
    """Apps holding Microsoft Graph application permissions: they act with no signed-in user."""
    graph_sp = next(iter(g.pages("/servicePrincipals", params={"$filter": f"appId eq '{MS_GRAPH_APP}'",
                                                               "$select": "id,appRoles"})), None)
    if not graph_sp:
        return []
    names = {r.get("id"): r.get("value") for r in graph_sp.get("appRoles") or []}
    by_app = {}
    for a in g.pages(f"/servicePrincipals/{graph_sp['id']}/appRoleAssignedTo"):
        role = names.get(a.get("appRoleId"))
        if role in ESCALATION_ROLES | DATA_ROLES:
            by_app.setdefault(a.get("principalId"), set()).add(role)
    out = []
    for principal, roles in by_app.items():
        try:
            sp = g.get(f"/servicePrincipals/{principal}",
                       params={"$select": "displayName,appOwnerOrganizationId,publisherName,servicePrincipalType"})
        except GraphError:
            continue
        if sp.get("appOwnerOrganizationId") == MICROSOFT_TENANT:
            continue
        out.append({"name": sp.get("displayName"), "publisher": sp.get("publisherName"),
                    "type": sp.get("servicePrincipalType"), "roles": sorted(roles),
                    "escalation": sorted(roles & ESCALATION_ROLES),
                    "ai": is_ai_app(sp.get("displayName") or "", sp.get("publisherName") or "")})
    return sorted(out, key=lambda r: (r["name"] or "").lower())


def collect_app_secrets(g, now=None):
    """App registrations whose client secrets live longer than a year. Dates only, never values."""
    now = now or datetime.now(timezone.utc)
    out = []
    for app in g.pages("/applications", params={"$select": "displayName,passwordCredentials"}):
        long_lived = 0
        for c in app.get("passwordCredentials") or []:
            start, end = _parse_time(c.get("startDateTime")), _parse_time(c.get("endDateTime"))
            if start and end and end > now and (end - start).days > LONG_SECRET_DAYS:
                long_lived += 1
        if long_lived:
            out.append({"name": app.get("displayName"), "long_lived": long_lived})
    return sorted(out, key=lambda r: (r["name"] or "").lower())


# ---------- whole snapshot ----------

def collect(g, max_sites=200, max_items=5000, now=None, log=print, self_app=None):
    now = now or datetime.now(timezone.utc)
    org = _section(lambda: next(iter(g.pages("/organization")), {}))
    log("identity ...")
    identity = collect_identity(g, now)
    log("sharing (this is the slow part) ...")
    sharing = collect_sharing(g, max_sites=max_sites, max_items=max_items)
    log("labels and apps ...")
    return {
        "schema": 1,
        "collected_at": now.isoformat(timespec="seconds"),
        "tenant": {"id": org.get("id"), "name": org.get("displayName")} if "error" not in org else org,
        "identity": identity,
        "sharing": sharing,
        "labels": collect_labels(g),
        "apps": _section(collect_apps, g, now, self_app),
    }
