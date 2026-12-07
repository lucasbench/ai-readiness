"""
Findings for the Azure scan (phase 1): storage, Key Vault, Azure AI services and
Defender for Cloud. Pure functions; no network.
"""

from datetime import datetime, timezone

from .rules import Finding, _err, not_checked

ITEM_LABELS = {
    "AZ-ST-01": "Storage account accepting account keys", "AZ-ST-02": "Storage account allowing anonymous access",
    "AZ-ST-03": "Storage account open to all networks", "AZ-ST-04": "Storage account allowing old TLS",
    "AZ-ST-05": "Storage account allowing HTTP",
    "AZ-KV-01": "Key Vault without soft delete", "AZ-KV-02": "Key Vault without purge protection",
    "AZ-KV-03": "Key Vault using access policies", "AZ-KV-04": "Key Vault open to all networks",
    "AZ-KV-05": "Expired secret or key", "AZ-KV-06": "Secret or key with no expiry date",
    "AZ-AI-01": "AI service accepting API keys", "AZ-AI-02": "AI service open to all networks",
    "AZ-AI-03": "Model deployment without Prompt Shields",
    "AZ-DF-01": "Defender for Storage off", "AZ-DF-02": "Defender for Key Vault off",
    "AZ-DF-03": "Defender for AI services off",
}


def _name(r):
    return f"{r['resource_group']}/{r['name']}"


def _many(n, one, many):
    return f"{n} {one if n == 1 else many}"


def _check(out, rows, fid, severity, area, test, title, why, fix):
    hits = [_name(r) for r in rows if test(r)]
    if hits:
        out.append(Finding(fid, severity, area, title(len(hits)), why, fix, hits, hits))


def storage_findings(rows):
    if _err(rows):
        return [not_checked("AZ-ST-00x", "Azure storage", "storage accounts", rows)]
    out = []
    _check(out, rows, "AZ-ST-01", "high", "Azure storage", lambda r: r["shared_key"],
           lambda n: f"{_many(n, 'storage account accepts', 'storage accounts accept')} account keys (Shared Key)",
           "An account key works like a master password for all the data in the account. It skips "
           "Entra ID, MFA and Conditional Access, and leaves no record of who used it.",
           ["Find what still uses the keys: check the account's sign-in logs, or turn on "
            "'Shared Key authorization' logging for a week.",
            "Move those apps to Entra ID sign-in (a managed identity) or to short-lived SAS tokens "
            "signed by Entra ID (user delegation SAS).",
            "Then set 'Allow storage account key access' to Disabled. Turning it off before the apps "
            "move breaks them; turning it back on undoes it.",
            "Assign the Azure Policy 'Storage accounts should prevent shared key access' so new "
            "accounts stay this way."])
    _check(out, rows, "AZ-ST-02", "high", "Azure storage", lambda r: r["anonymous_blob"],
           lambda n: f"{_many(n, 'storage account allows', 'storage accounts allow')} anonymous blob access",
           "If any container is set to public, anyone on the internet can read its files without "
           "signing in. Older accounts allow this unless it was turned off.",
           ["Check whether any container is meant to be public (a public website, for example).",
            "Set 'Allow Blob anonymous access' to Disabled on every other account."])
    _check(out, rows, "AZ-ST-03", "medium", "Azure storage", lambda r: r["open_network"],
           lambda n: f"{_many(n, 'storage account is', 'storage accounts are')} reachable from any network",
           "Anyone on the internet can try to reach the account; a leaked key or token works from anywhere.",
           ["Under Networking, allow only selected virtual networks and IP addresses, or use a "
            "private endpoint and disable public network access."])
    _check(out, rows, "AZ-ST-04", "medium", "Azure storage", lambda r: r["min_tls"] in ("TLS1_0", "TLS1_1"),
           lambda n: f"{_many(n, 'storage account allows', 'storage accounts allow')} TLS older than 1.2",
           "TLS 1.0 and 1.1 have known weaknesses and are being retired across Azure.",
           ["Set 'Minimum TLS version' to 1.2 under Configuration, after checking no old client still needs 1.0."])
    _check(out, rows, "AZ-ST-05", "medium", "Azure storage", lambda r: not r["https_only"],
           lambda n: f"{_many(n, 'storage account allows', 'storage accounts allow')} unencrypted HTTP",
           "Data and SAS tokens sent over HTTP can be read on the way.",
           ["Turn on 'Secure transfer required' under Configuration."])
    return out


def _expired(item, now):
    return item["enabled"] and item["expires"] and datetime.fromisoformat(item["expires"]) < now


def vault_findings(vaults, now):
    if _err(vaults):
        return [not_checked("AZ-KV-00x", "Key Vault", "Key Vaults", vaults)]
    out = []
    _check(out, vaults, "AZ-KV-01", "high", "Key Vault", lambda v: not v["soft_delete"],
           lambda n: f"{_many(n, 'Key Vault has', 'Key Vaults have')} soft delete turned off",
           "A deleted secret or key is gone at once, with no way to recover it.",
           ["Turn on soft delete (it can't be turned off again), or move the items to a new vault."])
    _check(out, vaults, "AZ-KV-02", "medium", "Key Vault", lambda v: not v["purge_protection"],
           lambda n: f"{_many(n, 'Key Vault has', 'Key Vaults have')} no purge protection",
           "Without it, an attacker or a mistake can delete a vault and purge it for good, including "
           "keys that encrypt other data.",
           ["Turn on purge protection under Properties. It can't be turned off afterwards, so check "
            "the vault isn't one you plan to delete and re-create."])
    _check(out, vaults, "AZ-KV-03", "low", "Key Vault", lambda v: not v["rbac"],
           lambda n: f"{_many(n, 'Key Vault uses', 'Key Vaults use')} access policies instead of Azure RBAC",
           "Access policies are the legacy model: they can't be scoped to one secret, used with PIM, "
           "or governed by Azure Policy like the rest of Azure.",
           ["List who has which access policy, give each the matching Key Vault RBAC role "
            "(for example Key Vault Secrets User), then switch the permission model to Azure RBAC.",
            "Switching back to access policies undoes it."])
    _check(out, vaults, "AZ-KV-04", "medium", "Key Vault", lambda v: v["open_network"],
           lambda n: f"{_many(n, 'Key Vault is', 'Key Vaults are')} reachable from any network",
           "Anyone on the internet can try to reach the vault; a stolen token works from anywhere.",
           ["Under Networking, allow only selected networks, or use a private endpoint and disable "
            "public access. Allow trusted Microsoft services if other Azure services read the vault."])
    expired, no_expiry, errors = [], [], []
    for v in vaults:
        items = v.get("items")
        if _err(items):
            errors.append(f"{_name(v)}: {items['error']}")
            continue
        for i in items or []:
            label = f"{_name(v)}/{i['name']} ({i['kind']})"
            if _expired(i, now):
                expired.append(label)
            elif i["enabled"] and not i["expires"]:
                no_expiry.append(label)
    if expired:
        out.append(Finding("AZ-KV-05", "medium", "Key Vault",
                           f"{_many(len(expired), 'secret or key is', 'secrets or keys are')} past the expiry date but still enabled",
                           "An expired secret that still works was probably never rotated, so whoever "
                           "had it once still has it.",
                           ["Rotate each one (new value, update the app), then disable the old version.",
                            "Set a rotation policy on keys, and an Event Grid alert for secrets near expiry."],
                           expired, expired))
    if no_expiry:
        out.append(Finding("AZ-KV-06", "low", "Key Vault",
                           f"{_many(len(no_expiry), 'secret or key has', 'secrets or keys have')} no expiry date",
                           "Secrets with no end date tend to live forever, and a leak stays useful.",
                           ["Set an expiry date and a rotation plan on each one; start with passwords "
                            "and connection strings."],
                           no_expiry, no_expiry))
    if errors:
        out.append(not_checked("AZ-KV-05x", "Key Vault", "secret and key expiry dates",
                               {"error": "; ".join(errors[:5])}))
    return out


def ai_findings(accounts):
    if _err(accounts):
        return [not_checked("AZ-AI-00x", "Azure AI", "Azure AI services", accounts)]
    out = []
    _check(out, accounts, "AZ-AI-01", "high", "Azure AI", lambda a: a["key_auth"],
           lambda n: f"{_many(n, 'AI service accepts', 'AI services accept')} API keys",
           "An API key lets anyone who has it use the model and any data connected to it, with no "
           "sign-in, MFA or record of who it was. Keys end up in code, chats and config files.",
           ["Give each app a managed identity with the 'Cognitive Services OpenAI User' role.",
            "Then set disableLocalAuth to true on the resource. Apps still using keys break, so move "
            "them first; setting it back to false undoes it."])
    _check(out, accounts, "AZ-AI-02", "medium", "Azure AI", lambda a: a["open_network"],
           lambda n: f"{_many(n, 'AI service is', 'AI services are')} reachable from any network",
           "A leaked key or token can be used from anywhere on the internet.",
           ["Under Networking, allow only selected networks, or use a private endpoint and disable "
            "public access. Consider putting apps behind API Management as an AI gateway."])
    off, errors = [], []
    for a in accounts:
        deps = a.get("deployments")
        if _err(deps):
            errors.append(f"{_name(a)}: {deps['error']}")
            continue
        off += [f"{_name(a)}/{d['name']} ({d.get('model') or 'model'})" for d in deps or []
                if d["prompt_shields"] is False]
    if off:
        out.append(Finding("AZ-AI-03", "medium", "Azure AI",
                           f"{_many(len(off), 'model deployment has', 'model deployments have')} Prompt Shields off",
                           "Prompt Shields blocks jailbreak attempts. Without it, a crafted prompt is more "
                           "likely to make the model ignore its instructions, which matters most for "
                           "agents that can act or reach company data.",
                           ["In Microsoft Foundry, edit the deployment's content filter and set "
                            "'Prompt Shields for jailbreak attacks' to annotate and block.",
                            "Also turn on 'Prompt Shields for indirect attacks' if the model reads "
                            "documents, mail or web pages."],
                           off, off))
    if errors:
        out.append(not_checked("AZ-AI-03x", "Azure AI", "model deployments and content filters",
                               {"error": "; ".join(errors[:5])}))
    return out


PLANS = (("AZ-DF-01", "StorageAccounts", "storage", "Defender for Storage",
          "It alerts on malware uploads, unusual access and data being copied out of storage accounts."),
         ("AZ-DF-02", "KeyVaults", "key_vaults", "Defender for Key Vault",
          "It alerts when secrets are read from unusual places or in unusual amounts."),
         ("AZ-DF-03", "AI", "ai_services", "Defender for AI services",
          "It alerts on jailbreak attempts, leaked credentials and data exfiltration through AI apps."))


def defender_findings(az):
    out = []
    subs = az.get("defender") or []
    for s in subs:
        if _err(s["plans"]):
            out.append(not_checked(f"AZ-DF-00x-{s['subscription_id']}", "Defender for Cloud",
                                   f"Defender plans in {s['subscription']}", s["plans"]))
    for fid, plan, key, name, what in PLANS:
        rows = az.get(key)
        if not isinstance(rows, list) or not rows:
            continue
        used = {r["subscription_id"] for r in rows}
        hits = [s["subscription"] for s in subs if s["subscription_id"] in used
                and not _err(s["plans"]) and s["plans"].get(plan) != "Standard"]
        if hits:
            out.append(Finding(fid, "medium", "Defender for Cloud",
                               f"{name} is off in {_many(len(hits), 'subscription', 'subscriptions')} that use it",
                               f"{what} Without it, nobody is told.",
                               [f"In Defender for Cloud > Environment settings, turn on {name} for each "
                                "listed subscription. It is billed per resource; check the price first."],
                               hits, hits))
    scores = [s for s in subs if isinstance(s.get("score"), dict) and "error" not in s["score"]
              and s["score"].get("max")]
    if scores:
        out.append(Finding("AZ-DF-00", "info", "Defender for Cloud", "Defender for Cloud secure score",
                           "Microsoft's own score for these subscriptions, from all its recommendations. "
                           "It counts more checks than this report.",
                           ["Work through the recommendations in Defender for Cloud, highest impact first."],
                           [f"{s['subscription']}: {round(100 * s['score'].get('percentage', 0))}% "
                            f"({s['score'].get('current')} of {s['score'].get('max')})" for s in scores]))
    return out


def azure_findings(az, now=None):
    if az is None:
        return []
    # Judge expiry dates against the scan time, so re-rendering an old snapshot gives the same report.
    now = now or (datetime.fromisoformat(az["collected_at"]) if az.get("collected_at")
                  else datetime.now(timezone.utc))
    subs = az.get("subscriptions")
    if _err(subs):
        return [not_checked("AZ-00x", "Azure", "Azure subscriptions", subs)]
    if not subs:
        return [Finding("AZ-00", "info", "Azure", "No Azure subscriptions found",
                        "The account that ran the scan can't see any Azure subscription, so Azure wasn't "
                        "checked. That's normal for an office that only uses Microsoft 365.",
                        ["If the business uses Azure, give the scan account the Reader role on each "
                         "subscription and run the scan again."])]
    out = storage_findings(az.get("storage", []))
    out += vault_findings(az.get("key_vaults", []), now)
    out += ai_findings(az.get("ai_services", []))
    out += defender_findings(az)
    for f in out:
        if f.id in ITEM_LABELS:
            f.item_label = ITEM_LABELS[f.id]
    return out
