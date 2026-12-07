"""
Findings for the Azure scan. Phase 1: storage, Key Vault, Azure AI services and
Defender for Cloud. Phase 2: network, virtual machines and Azure SQL.
Pure functions; no network.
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
    "AZ-DF-03": "Defender for AI services off", "AZ-DF-04": "Defender for Servers off",
    "AZ-DF-05": "Defender for Azure SQL off",
    "AZ-NW-01": "NSG rule open to the internet (remote access)",
    "AZ-NW-02": "NSG rule open to the internet (data port)", "AZ-NW-03": "Subnet without an NSG",
    "AZ-VM-01": "VM with remote access open to the internet", "AZ-VM-02": "VM with a public IP",
    "AZ-VM-03": "VM without Trusted launch", "AZ-VM-04": "VM without encryption at host",
    "AZ-SQL-01": "SQL server open to the whole internet", "AZ-SQL-02": "SQL server allowing all Azure services",
    "AZ-SQL-03": "SQL server allowing SQL passwords", "AZ-SQL-04": "SQL server without auditing",
    "AZ-SQL-05": "SQL server allowing old TLS", "AZ-SQL-06": "Database without TDE",
}
PORT_NAMES = {"22": "SSH", "3389": "RDP", "5985": "WinRM", "5986": "WinRM", "445": "SMB file sharing",
              "1433": "SQL Server", "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis",
              "9200": "Elasticsearch", "27017": "MongoDB"}
MGMT = {"22", "3389", "5985", "5986"}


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


def _ports(ports):
    return ", ".join(f"{PORT_NAMES.get(str(p), p)} {p}" for p in ports)


def network_findings(net):
    if _err(net):
        return [not_checked("AZ-NW-00x", "Azure network", "network security groups", net)]
    out = []
    for fid, ports, what, severity in (("AZ-NW-01", MGMT, "remote access (RDP, SSH or WinRM)", "medium"),
                                        ("AZ-NW-02", None, "database or file-sharing ports", "medium")):
        hits = []
        for n in net.get("nsgs") or []:
            open_ = {p: r for p, r in n["open_ports"].items() if (p in MGMT) == (ports is not None)}
            for rule in sorted(set(open_.values())):
                hits.append(f"{_name(n)}: rule '{rule}' ({_ports(p for p, r in open_.items() if r == rule)})")
        if hits:
            out.append(Finding(fid, severity, "Azure network",
                               f"{_many(len(hits), 'NSG rule allows', 'NSG rules allow')} {what} from the internet",
                               "Bots scan the whole internet for these ports within minutes of them opening, "
                               "then try passwords and known exploits.",
                               ["Delete the rule, or limit its source to your office's fixed IP address.",
                                "For admin access use Azure Bastion or just-in-time VM access instead of "
                                "an open port." if fid == "AZ-NW-01" else
                                "Reach databases and file shares over a private endpoint or VPN, never "
                                "straight from the internet."],
                               hits, hits))
    bare = net.get("subnets_without_nsg") or []
    if bare:
        out.append(Finding("AZ-NW-03", "low", "Azure network",
                           f"{_many(len(bare), 'subnet has', 'subnets have')} no network security group",
                           "Without an NSG on the subnet, every VM in it relies on its own network card's "
                           "rules, and a new VM may have none.",
                           ["Attach an NSG to each subnet, with inbound internet traffic denied by default.",
                            "Assign the Azure Policy 'Subnets should be associated with a Network Security "
                            "Group' to catch new ones."],
                           bare, bare))
    return out


def vm_findings(vms):
    if _err(vms):
        return [not_checked("AZ-VM-00x", "Azure VMs", "virtual machines", vms)]
    out = []
    exposed = [f"{_name(v)} ({_ports(v['exposed_ports'])})" for v in vms if v["exposed_ports"]]
    if exposed:
        out.append(Finding("AZ-VM-01", "high", "Azure VMs",
                           f"{_many(len(exposed), 'VM has', 'VMs have')} remote access open to the internet",
                           "Anyone on the internet can reach the sign-in screen and try passwords. Open RDP "
                           "is one of the most common ways ransomware gets in.",
                           ["Close the port in the NSG (or remove the public IP).",
                            "Connect through Azure Bastion, or turn on just-in-time VM access "
                            "(Defender for Servers Plan 2) so the port opens only on request, for one IP, "
                            "for a few hours."],
                           exposed, [_name(v) for v in vms if v["exposed_ports"]]))
    _check(out, [v for v in vms if not v["exposed_ports"]], "AZ-VM-02", "low", "Azure VMs",
           lambda v: v["public_ip"],
           lambda n: f"{_many(n, 'other VM has', 'other VMs have')} a public IP address",
           "A public IP is one NSG mistake away from being exposed.",
           ["Remove public IPs from VMs that don't serve the internet; use Bastion for admin access "
            "and a load balancer or application gateway for web traffic."])
    _check(out, vms, "AZ-VM-03", "low", "Azure VMs", lambda v: not v["trusted_launch"],
           lambda n: f"{_many(n, 'VM is', 'VMs are')} not using Trusted launch",
           "Trusted launch (Secure Boot and a virtual TPM) stops boot-level malware and rootkits, and "
           "lets Windows use features like BitLocker with a TPM.",
           ["Use Trusted launch for new VMs (the default for Gen2 images).",
            "Existing Gen2 VMs can be upgraded: stop the VM, then change the security type. Test on a copy "
            "first; Gen1 VMs need to be rebuilt."])
    _check(out, vms, "AZ-VM-04", "low", "Azure VMs", lambda v: not v["encryption_at_host"],
           lambda n: f"{_many(n, 'VM does', 'VMs do')} not use encryption at host",
           "Managed disks are always encrypted at rest, but the temporary disk and disk caches are not "
           "unless encryption at host is on.",
           ["Register the EncryptionAtHost feature on the subscription, stop the VM, and turn on "
            "'Encryption at host' under Disks. Turning it off again undoes it."])
    return out


def sql_findings(servers):
    if _err(servers):
        return [not_checked("AZ-SQL-00x", "Azure SQL", "Azure SQL servers", servers)]
    out, errors, ok = [], [], []
    for s in servers:
        if _err(s["details"]):
            errors.append(f"{_name(s)}: {s['details']['error']}")
        else:
            ok.append({**s, **s["details"]})
    _check(out, ok, "AZ-SQL-01", "high", "Azure SQL", lambda s: s["public_access"] and s["internet_rules"],
           lambda n: f"{_many(n, 'SQL server accepts', 'SQL servers accept')} connections from the whole internet",
           "A firewall rule from 0.0.0.0 to 255.255.255.255 lets anyone try to sign in, so only the "
           "password protects the data.",
           ["Delete the rule; add only your office's fixed IP address, or use a private endpoint and "
            "disable public network access."])
    _check(out, ok, "AZ-SQL-02", "medium", "Azure SQL", lambda s: s["public_access"] and s["azure_services"],
           lambda n: f"{_many(n, 'SQL server allows', 'SQL servers allow')} all Azure services",
           "'Allow Azure services and resources to access this server' lets in any Azure resource, "
           "including ones in other people's subscriptions, not just yours.",
           ["Turn it off under Networking. Give your own apps access with a private endpoint or a "
            "virtual network rule instead."])
    _check(out, ok, "AZ-SQL-03", "medium", "Azure SQL", lambda s: not s["entra_only"],
           lambda n: f"{_many(n, 'SQL server still allows', 'SQL servers still allow')} SQL passwords",
           "SQL logins skip Entra ID, MFA and Conditional Access, and their passwords end up in "
           "connection strings.",
           ["Move apps to a managed identity and people to Entra ID accounts.",
            "Then turn on 'Microsoft Entra-only authentication'. Turning it off undoes it."])
    _check(out, ok, "AZ-SQL-04", "medium", "Azure SQL", lambda s: not s["auditing"],
           lambda n: f"{_many(n, 'SQL server has', 'SQL servers have')} no auditing",
           "Without auditing there is no record of who read or changed data, so a breach can't be "
           "investigated.",
           ["Turn on auditing at the server level (it covers every database), sending to a Log Analytics "
            "workspace or a storage account."])
    _check(out, ok, "AZ-SQL-05", "medium", "Azure SQL", lambda s: s["min_tls"] in ("None", "1.0", "1.1"),
           lambda n: f"{_many(n, 'SQL server allows', 'SQL servers allow')} TLS older than 1.2",
           "TLS 1.0 and 1.1 have known weaknesses and are being retired across Azure.",
           ["Set the minimum TLS version to 1.2 under Networking > Connectivity."])
    no_tde = [f"{_name(s)}/{d}" for s in ok for d in s["databases_without_tde"]]
    if no_tde:
        out.append(Finding("AZ-SQL-06", "high", "Azure SQL",
                           f"{_many(len(no_tde), 'database has', 'databases have')} encryption at rest (TDE) turned off",
                           "Without TDE, the database files and backups aren't encrypted at rest.",
                           ["Turn on Transparent data encryption for each database. It is on by default, "
                            "so find out why it was turned off first."],
                           no_tde, no_tde))
    if errors:
        out.append(not_checked("AZ-SQL-01x", "Azure SQL", "SQL firewall, sign-in, auditing and TDE settings",
                               {"error": "; ".join(errors[:5])}))
    return out


PLANS = (("AZ-DF-01", "StorageAccounts", "storage", "Defender for Storage",
          "It alerts on malware uploads, unusual access and data being copied out of storage accounts."),
         ("AZ-DF-02", "KeyVaults", "key_vaults", "Defender for Key Vault",
          "It alerts when secrets are read from unusual places or in unusual amounts."),
         ("AZ-DF-03", "AI", "ai_services", "Defender for AI services",
          "It alerts on jailbreak attempts, leaked credentials and data exfiltration through AI apps."),
         ("AZ-DF-04", "VirtualMachines", "vms", "Defender for Servers",
          "It adds endpoint protection, vulnerability scanning and alerts for attacks on VMs."),
         ("AZ-DF-05", "SqlServers", "sql_servers", "Defender for Azure SQL",
          "It alerts on SQL injection, password guessing and unusual access, and scans for weak settings."))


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
    if "network" in az:                   # phase 2; snapshots from phase 1 don't have these
        out += network_findings(az["network"])
        out += vm_findings(az.get("vms", []))
        out += sql_findings(az.get("sql_servers", []))
    out += defender_findings(az)
    for f in out:
        if f.id in ITEM_LABELS:
            f.item_label = ITEM_LABELS[f.id]
    return out
