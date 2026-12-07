"""
Turn a snapshot into findings: what is wrong, why it matters before turning on
AI assistants, and how to fix it. Pure functions; no network.
"""

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
PENALTY = {"high": 15, "medium": 7, "low": 2, "info": 0}


@dataclass
class Finding:
    id: str
    severity: str          # high | medium | low | info
    area: str              # Identity | Sharing | Data protection | AI apps | Devices | Azure ...
    title: str
    why: str
    fix: list
    evidence: list = field(default_factory=list)
    items: list = field(default_factory=list)   # stable names (user, app, file) for month-to-month diffs
    item_label: str = ""                         # what one item is, e.g. "User without MFA"

    def to_dict(self):
        return asdict(self)


# Findings that list individual things; the monthly diff tracks each thing by name.
ITEM_LABELS = {"ID-02": "User without MFA", "ID-04": "Global admin", "ID-06": "Stale guest",
               "SH-02": "Shared with Anyone", "SH-03": "Company-wide link",
               "SH-04": "Shared with Everyone", "APP-02": "AI app with data access",
               "APP-03": "App with broad data access", "APP-05": "App that can make itself admin",
               "APP-06": "App reading everyone's data without a user", "APP-07": "App with a long-lived secret"}


def _err(section):
    return isinstance(section, dict) and "error" in section


def not_checked(fid, area, what, section):
    return Finding(fid, "info", area, f"Couldn't check: {what}",
                   "The scan account lacked a permission or licence for this check.",
                   ["Grant the read permission listed in the README, then re-run the scan."],
                   [section["error"]])


def identity_findings(idn):
    out = []
    ca = idn.get("ca_policies")
    sd = idn.get("security_defaults")
    if _err(ca):
        out.append(not_checked("ID-00", "Identity", "Conditional Access policies", ca))
        ca = []
    enabled = [p for p in ca if p.get("state") == "enabled"]
    mfa_all = any(p["all_users"] and p["requires_mfa"] for p in enabled)
    if not sd and not mfa_all:
        out.append(Finding(
            "ID-01", "high", "Identity", "MFA is not required for all users",
            "An AI assistant can summarise everything a user can open. One stolen password "
            "then exposes all of it in minutes.",
            ["Create a Conditional Access policy: all users, all cloud apps, require MFA.",
             "Exclude one break-glass admin account, stored offline.",
             "Start in report-only mode for a week, then switch it on."],
            [f"Policy '{p['name']}' is {p['state']}" for p in ca if p["requires_mfa"]]))

    if not sd and not any(p["blocks_legacy"] for p in enabled):
        out.append(Finding(
            "ID-03", "medium", "Identity", "Legacy sign-in is not blocked",
            "Old protocols (IMAP, POP, basic SMTP) skip MFA entirely.",
            ["Create a Conditional Access policy that blocks 'Exchange ActiveSync' and "
             "'Other clients' for all users."]))

    mfa = idn.get("mfa")
    if _err(mfa):
        out.append(not_checked("ID-02x", "Identity", "MFA registration", mfa))
    elif mfa and mfa["not_registered"]:
        share = len(mfa["not_registered"]) / max(mfa["users"], 1)
        out.append(Finding(
            "ID-02", "high" if share > 0.10 else "medium", "Identity",
            f"{len(mfa['not_registered'])} of {mfa['users']} users have no MFA method registered",
            "Users without MFA can't satisfy an MFA policy and are often excluded to 'keep "
            "them working', which leaves a hole.",
            ["Ask each listed user to register the Microsoft Authenticator app.",
             "Use a registration campaign in Entra ID to prompt them at sign-in."],
            mfa["not_registered"]))

    admins = idn.get("global_admins")
    if _err(admins):
        out.append(not_checked("ID-04x", "Identity", "global administrators", admins))
    elif admins is not None:
        if len(admins) > 4:
            out.append(Finding(
                "ID-04", "medium", "Identity", f"{len(admins)} global administrators",
                "Each global admin can read and change everything, including what Copilot "
                "can see. Microsoft recommends fewer than five.",
                ["Keep 2-4 global admins, using separate admin-only accounts.",
                 "Give everyone else a narrower role (User, Exchange or SharePoint admin)."],
                admins))
        elif len(admins) < 2:
            out.append(Finding(
                "ID-05", "low", "Identity", "Only one global administrator",
                "If that account is locked out, nobody can fix the tenant.",
                ["Add a second, break-glass admin account with a long password stored offline."],
                admins))

    guests = idn.get("guests")
    if _err(guests):
        out.append(not_checked("ID-06x", "Identity", "guest accounts", guests))
    elif guests and guests["stale"]:
        out.append(Finding(
            "ID-06", "medium", "Identity",
            f"{len(guests['stale'])} guest accounts unused for 90+ days",
            "Old guests often keep access to shared sites and files after the project ends.",
            ["Remove guests who no longer need access.",
             "Set up an access review for guests every quarter."],
            guests["stale"]))

    consent = idn.get("user_consent")
    if _err(consent):
        out.append(not_checked("APP-01x", "AI apps", "user app-consent setting", consent))
    elif consent == "allowed":
        out.append(Finding(
            "APP-01", "high", "AI apps", "Any user can give any app access to company data",
            "This is how AI note-takers and assistants get into a tenant unnoticed: one "
            "click of 'Accept' can grant access to a user's mail and files.",
            ["In Entra ID > Enterprise apps > Consent and permissions, allow user consent "
             "only for verified publishers and low-risk permissions, or turn it off.",
             "Turn on the admin consent workflow so users can request apps."]))
    elif consent == "limited":
        out.append(Finding(
            "APP-01", "low", "AI apps", "Users can consent to low-risk apps",
            "Reasonable, but some AI tools still get in this way.",
            ["Consider requiring admin approval for all apps, using the admin consent workflow."]))
    if "auth_methods" in idn:                 # phase 4; older snapshots don't have these
        out += entra_findings(idn, [] if _err(idn.get("ca_policies")) else idn["ca_policies"],
                              None if _err(admins) else admins)
    return out


def entra_findings(idn, ca, admins):
    out = []
    enabled = [p for p in ca if p.get("state") == "enabled"]
    methods = idn["auth_methods"]
    if _err(methods):
        out.append(not_checked("ID-07x", "Identity", "sign-in methods policy", methods))
    else:
        weak = [m for m in methods["enabled"] if m in ("Sms", "Voice")]
        if weak:
            out.append(Finding(
                "ID-07", "low", "Identity", f"{' and '.join(weak)} sign-in codes are allowed",
                "Codes sent by text or phone call can be stolen by SIM swapping or phished in real time, "
                "so they are the weakest kind of MFA.",
                ["Move users to the Microsoft Authenticator app or passkeys, then disable SMS and Voice in "
                 "Entra ID > Authentication methods > Policies.",
                 "Run a registration campaign first so nobody is left without a method."]
                + (["The tenant hasn't finished moving off the legacy MFA settings; check those too."]
                   if methods.get("migration") not in (None, "migrationComplete") else [])))
    if not _err(idn.get("ca_policies")) and not any(
            p.get("phish_resistant") and (p.get("admin_roles") or p.get("all_users")) for p in enabled):
        out.append(Finding(
            "ID-08", "medium", "Identity", "Admins aren't required to use phishing-resistant MFA",
            "Attackers now steal sign-ins through fake login pages that pass ordinary MFA through. "
            "Passkeys and security keys can't be phished that way, and admin accounts are the target.",
            ["Give each admin a passkey (Microsoft Authenticator) or a FIDO2 security key.",
             "Create a Conditional Access policy for the admin roles with the 'Phishing-resistant MFA' "
             "authentication strength. Start in report-only mode and exclude a break-glass account."]))
    eligible = idn.get("eligible_global_admins")
    # Without Entra ID P2 the eligibility list fails; that is common for small offices, so stay quiet.
    if isinstance(eligible, int) and eligible == 0 and admins and len(admins) >= 2:
        out.append(Finding(
            "ID-09", "low", "Identity", "Every global admin is permanent (PIM isn't used)",
            "A permanent admin is an admin even while asleep or phished. With PIM, admin rights switch "
            "on for an hour when needed, with MFA and a reason.",
            ["Make the global admins 'eligible' in Privileged Identity Management instead of active.",
             "Keep one permanent break-glass account, stored offline."], admins))
    if idn.get("has_p2") is True:
        missing = [k for k, label in (("sign_in_risk", "risky sign-ins"), ("user_risk", "risky users"))
                   if not any(p.get(k) for p in enabled)]
        if missing:
            out.append(Finding(
                "ID-10", "medium", "Identity", "Entra ID P2 is licensed but risk-based sign-in rules aren't used",
                "P2 detects leaked passwords and impossible-travel sign-ins. Without a Conditional Access "
                "policy that acts on them, those detections only produce a report nobody reads.",
                ["Add Conditional Access policies: require MFA for medium or high sign-in risk, and a "
                 "secure password change for high user risk. Start in report-only mode."],
                [f"No policy for {('risky sign-ins' if m == 'sign_in_risk' else 'risky users')}" for m in missing]))
    return out


def sharing_findings(sh):
    out = []
    tenant = sh.get("tenant")
    if _err(tenant):
        out.append(not_checked("SH-01x", "Sharing", "SharePoint tenant sharing settings", tenant))
    elif tenant.get("sharing_capability") == "externalUserAndGuestSharing":
        out.append(Finding(
            "SH-01", "medium", "Sharing", "'Anyone with the link' sharing is allowed tenant-wide",
            "Anyone links work without signing in and are easily forwarded.",
            ["In the SharePoint admin center > Policies > Sharing, limit external sharing to "
             "'New and existing guests', or set expiry on Anyone links.",
             "Set the default link type to 'Specific people'."]))

    links = sh.get("links")
    if _err(links):
        out.append(not_checked("SH-02x", "Sharing", "files and sharing links", links))
        return out
    if links["anonymous"]:
        out.append(Finding(
            "SH-02", "high", "Sharing", f"{len(links['anonymous'])} files or folders shared with 'Anyone'",
            "Anyone holding the link can open these, with no sign-in and no record of who.",
            ["Review each item with its owner; replace with 'Specific people' links.",
             "Delete links that are no longer needed."],
            [_where(i) for i in links["anonymous"]]))
    if links["everyone"]:
        out.append(Finding(
            "SH-04", "high", "Sharing",
            f"{len(links['everyone'])} items shared with 'Everyone' groups",
            "Every employee can open these, so Copilot will use them to answer anyone's "
            "question. This is the classic 'Copilot showed me the salary file' problem.",
            ["Remove 'Everyone' / 'Everyone except external users' from these items.",
             "Grant access to the specific team that needs it instead.",
             "For a site that can't be cleaned quickly, turn on Restricted Content Discovery."],
            [_where(i) for i in links["everyone"]]))
    if links["organization"]:
        out.append(Finding(
            "SH-03", "medium", "Sharing",
            f"{len(links['organization'])} items shared with 'People in your organization' links",
            "Anyone in the company who has the link can open these, and they surface in "
            "Copilot answers for people who have used the link.",
            ["Check whether each item is meant to be company-wide; tighten the rest.",
             "Set the default link type to 'Specific people'."],
            [_where(i) for i in links["organization"]]))
    if links.get("truncated") or links.get("errors"):
        out.append(Finding(
            "SH-05", "info", "Sharing", "Sharing scan was partial",
            "The scan hit its size limit or could not read some sites, so the counts above "
            "are a minimum.",
            ["Re-run with a higher --max-sites / --max-items, or check the SharePoint "
             "data access governance reports."],
            [f"{links['sites_scanned']} sites, {links['drives_scanned']} libraries, "
             f"{links['items_checked']} items checked, {links.get('errors', 0)} read errors"]))
    return out


def _where(i):
    return f"{i.get('site')} / {i.get('drive')} / {i.get('item')}"


def label_findings(lb):
    if _err(lb):
        return [not_checked("LB-01x", "Data protection", "sensitivity labels", lb)]
    if lb["count"] == 0:
        return [Finding(
            "LB-01", "medium", "Data protection", "No sensitivity labels are published",
            "Labels let you mark files as Confidential and stop Copilot and DLP rules from "
            "using or sharing them carelessly.",
            ["In Microsoft Purview, create 3-4 labels: Public, Internal, Confidential, "
             "Highly confidential.",
             "Publish them to all users; label HR, finance, legal and client folders first."])]
    return []


def app_findings(apps):
    if _err(apps):
        return [not_checked("APP-02x", "AI apps", "third-party app permissions", apps)]
    out = []
    risky = [a for a in apps["ai_apps"] if a["broad_scopes"] or a["tenant_wide"]]
    if apps["ai_apps"]:
        out.append(Finding(
            "APP-02", "high" if risky else "medium", "AI apps",
            f"{len(apps['ai_apps'])} AI apps have been granted access to company data",
            "These tools can read the data they were granted and send it outside the company, "
            "often without the business ever approving them.",
            ["Decide which AI tools are approved, and write it in an AI use policy.",
             "Revoke access for unapproved apps in Entra ID > Enterprise apps."],
            [_app(a) for a in apps["ai_apps"]], [a["name"] for a in apps["ai_apps"]]))
    if apps["broad_data_apps"]:
        out.append(Finding(
            "APP-03", "medium", "AI apps",
            f"{len(apps['broad_data_apps'])} other third-party apps can read all files or mail",
            "Broad permissions like Files.Read.All let an app read far more than one user's data.",
            ["Check each app is still used and needs that permission; remove the rest."],
            [_app(a) for a in apps["broad_data_apps"]], [a["name"] for a in apps["broad_data_apps"]]))
    perms = apps.get("app_permissions")
    if _err(perms):
        out.append(not_checked("APP-05x", "AI apps", "apps' application permissions", perms))
    elif perms:
        esc = [a for a in perms if a["escalation"]]
        data = [a for a in perms if not a["escalation"]]
        if esc:
            out.append(Finding(
                "APP-05", "high", "AI apps", f"{len(esc)} apps can make themselves or anyone an admin",
                "These apps hold permissions that let them change roles or grant themselves more access, "
                "with no signed-in user. Whoever holds the app's secret effectively owns the tenant.",
                ["Check each app is yours and still needed; remove the permission in Entra ID > "
                 "Enterprise apps > Permissions, or delete the app.",
                 "If it truly needs it, give it a certificate or federated credential instead of a secret, "
                 "and an owner who reviews it."],
                [_perm(a) for a in esc], [a["name"] for a in esc]))
        if data:
            out.append(Finding(
                "APP-06", "high" if any(a["ai"] for a in data) else "medium", "AI apps",
                f"{len(data)} apps can read everyone's mail, files or chats without a user",
                "Application permissions aren't limited to one person: the app reads the whole company's "
                "data, and no user ever sees a consent prompt for it.",
                ["Check each app still needs company-wide access. For mail, limit it to the mailboxes it "
                 "needs with an Exchange application access policy or RBAC for Applications.",
                 "Remove permissions it doesn't use."],
                [_perm(a) for a in data], [a["name"] for a in data]))
    secrets = apps.get("app_secrets")
    if _err(secrets):
        out.append(not_checked("APP-07x", "AI apps", "app registration secrets", secrets))
    elif secrets:
        out.append(Finding(
            "APP-07", "low", "AI apps", f"{len(secrets)} app registrations have secrets valid for over a year",
            "A client secret is a password for an app. Long-lived ones end up in code and config files "
            "and keep working long after anyone remembers them.",
            ["Use a certificate, a managed identity or a federated credential instead.",
             "If a secret is unavoidable, set it to expire in 6 months or less and store it in Key Vault."],
            [f"{a['name']} ({a['long_lived']} secret{'s' if a['long_lived'] != 1 else ''})" for a in secrets],
            [a["name"] for a in secrets]))
    return out


def _perm(a):
    kind = "managed identity" if a.get("type") == "ManagedIdentity" else ("AI app" if a.get("ai") else "app")
    return f"{a['name']} ({kind}): {', '.join(a['roles'])}"


def _app(a):
    n = a["users"]
    who = "whole tenant" if a["tenant_wide"] else f"{n} user" + ("" if n == 1 else "s")
    scopes = ", ".join(a["broad_scopes"] or a["scopes"][:5]) or "basic sign-in"
    return f"{a['name']} ({who}): {scopes}"


def evaluate(snapshot):
    from .azure_rules import azure_findings
    from .devices import device_findings
    # A devices-only report (no tenant scanned) skips the Microsoft 365 sections.
    m365 = [(k, fn) for k, fn in (("identity", identity_findings), ("sharing", sharing_findings),
                                  ("labels", label_findings), ("apps", app_findings))]
    if not any(k in snapshot for k, _ in m365):
        m365 = []
    findings = [f for k, fn in m365 for f in fn(snapshot.get(k, {}))]
    findings += azure_findings(snapshot.get("azure"))
    findings += device_findings(snapshot.get("devices") or [])
    for f in findings:
        if f.id in ITEM_LABELS:
            f.item_label = ITEM_LABELS[f.id]
            f.items = f.items or [str(e) for e in f.evidence]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.area, f.id))


def score(findings):
    """Halves every 50 penalty points, so very bad tenants still differ (never a flat 0)."""
    penalty = sum(PENALTY[f.severity] for f in findings)
    points = round(100 * 0.5 ** (penalty / 50))
    grade = next(g for limit, g in ((90, "A"), (75, "B"), (55, "C"), (35, "D"), (0, "F"))
                 if points >= limit)
    return points, grade
