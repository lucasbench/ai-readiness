"""
Findings for the Azure scan. Phase 1: storage, Key Vault, Azure AI services and
Defender for Cloud. Phase 2: network, virtual machines and Azure SQL.
Phase 3: governance, backup, the app platform and security logging.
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
    "AZ-DF-06": "Defender for App Service off", "AZ-DF-07": "Defender for Containers off",
    "AZ-GV-01": "Subscription with too many owners", "AZ-GV-02": "Subscription without PIM for owners",
    "AZ-GV-03": "Subscription without Azure Policy", "AZ-GV-05": "Critical resource without a delete lock",
    "AZ-BK-01": "Backup vault with soft delete off", "AZ-BK-02": "Backup vault without immutability",
    "AZ-BK-03": "Backup vault without multi-user authorization",
    "AZ-APP-01": "Web app allowing HTTP", "AZ-APP-02": "Web app allowing old TLS",
    "AZ-APP-03": "Web app allowing plain FTP", "AZ-APP-04": "Web app with remote debugging on",
    "AZ-APP-05": "Web app allowing publishing passwords", "AZ-APP-06": "Web app without a managed identity",
    "AZ-ACR-01": "Registry with the admin user on", "AZ-ACR-02": "Registry allowing anonymous pull",
    "AZ-AKS-01": "Cluster with local accounts", "AZ-AKS-02": "Cluster with a public API server",
    "AZ-AKS-03": "Cluster without network policy", "AZ-AKS-04": "Cluster without Azure Policy",
    "AZ-LOG-01": "Subscription without Microsoft Sentinel", "AZ-LOG-02": "Workspace keeping logs under 90 days",
    "AZ-LOG-03": "Sentinel workspace without data connectors", "AZ-LOG-05": "Activity log not kept",
}
PORT_NAMES = {"22": "SSH", "3389": "RDP", "5985": "WinRM", "5986": "WinRM", "445": "SMB file sharing",
              "1433": "SQL Server", "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis",
              "9200": "Elasticsearch", "27017": "MongoDB"}
MGMT = {"22", "3389", "5985", "5986"}
TYPE_NAMES = {"microsoft.keyvault/vaults": "Key Vault", "microsoft.recoveryservices/vaults": "Recovery Services vault",
              "microsoft.sql/servers": "SQL server", "microsoft.network/virtualnetworks": "virtual network",
              "microsoft.dataprotection/backupvaults": "Backup vault"}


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


def _sub_check(out, subs, fid, severity, area, key, test, title, why, fix, errors):
    hits = []
    for g in subs:
        v = g.get(key)
        if _err(v):
            errors.append(f"{g['subscription']}: {key.replace('_', ' ')}: {v['error']}")
        elif test(v):
            hits.append(g["subscription"])
    if hits:
        out.append(Finding(fid, severity, area, title(len(hits)), why, fix, hits, hits))


def governance_findings(az):
    subs = az.get("governance") or []
    out, errors = [], []
    _sub_check(out, subs, "AZ-GV-01", "medium", "Azure governance", "owners",
               lambda o: len(o) > 3,
               lambda n: f"{_many(n, 'subscription has', 'subscriptions have')} more than 3 owners",
               "Owners and User Access Administrators can change anything, including who has access. "
               "Every extra one is another account an attacker can phish.",
               ["Keep 2-3 owners. Give everyone else Contributor or a narrower role, scoped to the "
                "resource group they work in, in Access control (IAM)."], errors)
    # PIM needs Entra ID P2; without it the eligibility list fails and this check is skipped quietly.
    pim = [g["subscription"] for g in subs
           if not _err(g.get("eligible_owners")) and not _err(g.get("owners"))
           and g.get("eligible_owners") == 0 and any(o["type"] == "User" for o in g.get("owners") or [])]
    if pim:
        out.append(Finding("AZ-GV-02", "low", "Azure governance",
                           f"Owner access is permanent in {_many(len(pim), 'subscription', 'subscriptions')}",
                           "Permanent owners are owners every minute of every day, including when their "
                           "account is stolen. Just-in-time access shrinks that to the hours it's used.",
                           ["With Entra ID P2, make owners 'eligible' in Privileged Identity Management, "
                            "with MFA and a reason to activate, for a few hours at a time.",
                            "Keep one permanent break-glass owner, stored offline."],
                           pim, pim))
    _sub_check(out, subs, "AZ-GV-03", "low", "Azure governance", "policy_assignments", lambda n: n == 0,
               lambda n: f"No Azure Policy is assigned in {_many(n, 'subscription', 'subscriptions')}",
               "Without Azure Policy nothing stops a new storage account or VM from being created with the "
               "same weak settings this report found.",
               ["Assign the Microsoft cloud security benchmark initiative in audit mode, then add Deny "
                "policies for the settings you never want (public storage, Shared Key, open RDP)."], errors)
    nc = az.get("policy_noncompliance")
    if _err(nc):
        errors.append(f"Azure Policy compliance: {nc['error']}")
    elif nc:
        top = sorted(nc, key=lambda r: -(r.get("resources") or 0))
        out.append(Finding("AZ-GV-04", "info", "Azure governance",
                           f"{sum(r.get('resources') or 0 for r in nc)} resource results are non-compliant with Azure Policy",
                           "Azure Policy's own compliance view. Each line is a policy and how many resources "
                           "break it.",
                           ["Open Azure Policy > Compliance, fix or exempt (with an expiry date) each result."],
                           [f"{r['subscription']}: {r['policy']} ({r['resources']} resources)" for r in top]))
    unlocked = []
    for g in subs:
        v = g.get("unlocked")
        if _err(v):
            errors.append(f"{g['subscription']}: locks: {v['error']}")
        else:
            unlocked += [f"{_name(r)} ({TYPE_NAMES.get(r['type'], r['type'])})" for r in v or []]
    if unlocked:
        out.append(Finding("AZ-GV-05", "low", "Azure governance",
                           f"{_many(len(unlocked), 'critical resource has', 'critical resources have')} no delete lock",
                           "Key Vaults, backup vaults, SQL servers and virtual networks are hard or impossible "
                           "to rebuild. A delete lock stops a mistake or a script from removing them.",
                           ["Add a 'Delete' lock (CanNotDelete) to each, or to its resource group. Don't put a "
                            "lock on the resource group Azure Backup uses for restore points.",
                            "Removing the lock undoes it."],
                           unlocked, unlocked))
    _sub_check(out, subs, "AZ-LOG-05", "low", "Security logging", "activity_log_to_workspace", lambda v: not v,
               lambda n: f"The Azure activity log isn't kept beyond 90 days in {_many(n, 'subscription', 'subscriptions')}",
               "The activity log records who created, changed or deleted resources and who changed access. "
               "Azure keeps it for 90 days; investigations often start later.",
               ["In Monitor > Activity log > Export activity logs, send it to a Log Analytics workspace."],
               errors)
    if errors:
        out.append(not_checked("AZ-GV-00x", "Azure governance", "owners, PIM, Azure Policy, locks or activity log",
                               {"error": "; ".join(errors[:5])}))
    return out


def backup_findings(vaults):
    if _err(vaults):
        return [not_checked("AZ-BK-00x", "Azure backup", "backup vaults", vaults)]
    out = []
    _check(out, vaults, "AZ-BK-01", "high", "Azure backup", lambda v: v["soft_delete"] is False,
           lambda n: f"{_many(n, 'backup vault has', 'backup vaults have')} soft delete turned off",
           "Ransomware gangs delete backups first. With soft delete off, a deleted backup is gone at once.",
           ["Turn on soft delete under Properties > Security settings, ideally 'always-on' so it can't be "
            "turned off again."])
    _check(out, vaults, "AZ-BK-02", "low", "Azure backup", lambda v: not v["immutable"],
           lambda n: f"{_many(n, 'backup vault is', 'backup vaults are')} not immutable",
           "An immutable vault blocks anyone, admins included, from deleting recovery points early or "
           "shortening retention.",
           ["Turn on immutability under Properties. Lock it only once you're sure: a locked vault can't "
            "be made mutable again."])
    _check(out, vaults, "AZ-BK-03", "low", "Azure backup", lambda v: v["mua"] is False,
           lambda n: f"{_many(n, 'backup vault has', 'backup vaults have')} no multi-user authorization",
           "Multi-user authorization makes a second person approve risky changes, like turning off soft "
           "delete, so one stolen admin account can't do it alone.",
           ["Create a Resource Guard in a subscription the backup admins don't control, and link it to the vault."])
    return out


def app_findings(az):
    out, errors = [], []
    sites = az.get("web_apps")
    if _err(sites):
        out.append(not_checked("AZ-APP-00x", "Azure apps", "App Service and Functions", sites))
        sites = []
    ok = []
    for s_ in sites or []:
        if _err(s_["config"]):
            errors.append(f"{_name(s_)}: {s_['config']['error']}")
        else:
            ok.append({**s_, **s_["config"]})
    _check(out, sites or [], "AZ-APP-01", "medium", "Azure apps", lambda a: not a["https_only"],
           lambda n: f"{_many(n, 'web app accepts', 'web apps accept')} plain HTTP",
           "Sign-ins and data sent over HTTP can be read or changed on the way.",
           ["Turn on 'HTTPS Only' under Configuration > General settings."])
    _check(out, ok, "AZ-APP-02", "medium", "Azure apps", lambda a: a["min_tls"] in ("1.0", "1.1"),
           lambda n: f"{_many(n, 'web app allows', 'web apps allow')} TLS older than 1.2",
           "TLS 1.0 and 1.1 have known weaknesses and are being retired across Azure.",
           ["Set 'Minimum inbound TLS version' to 1.2 under Configuration > General settings."])
    _check(out, ok, "AZ-APP-03", "medium", "Azure apps", lambda a: a["ftp"] == "AllAllowed",
           lambda n: f"{_many(n, 'web app allows', 'web apps allow')} unencrypted FTP",
           "Plain FTP sends the publishing password and the app's code in clear text.",
           ["Set 'FTP state' to Disabled (or FTPS only) under Configuration > General settings."])
    _check(out, ok, "AZ-APP-04", "medium", "Azure apps", lambda a: a["remote_debugging"],
           lambda n: f"{_many(n, 'web app has', 'web apps have')} remote debugging on",
           "Remote debugging opens extra ports and is meant for minutes, not to be left on.",
           ["Turn off 'Remote debugging' under Configuration > General settings."])
    _check(out, ok, "AZ-APP-05", "low", "Azure apps", lambda a: a["basic_auth"],
           lambda n: f"{_many(n, 'web app allows', 'web apps allow')} publishing with a username and password",
           "Publishing credentials skip Entra ID and MFA; anyone with the publish profile can deploy code.",
           ["Turn off 'SCM Basic Auth Publishing Credentials' and deploy with Entra ID (for example "
            "GitHub Actions with workload identity federation)."])
    _check(out, sites or [], "AZ-APP-06", "low", "Azure apps", lambda a: not a["identity"],
           lambda n: f"{_many(n, 'web app has', 'web apps have')} no managed identity",
           "Without one, the app usually keeps passwords and keys in its settings.",
           ["Turn on a system-assigned managed identity, give it roles on what it uses, and move secrets "
            "to Key Vault references."])
    if errors:
        out.append(not_checked("AZ-APP-02x", "Azure apps", "App Service configuration",
                               {"error": "; ".join(errors[:5])}))
    regs = az.get("registries")
    if _err(regs):
        out.append(not_checked("AZ-ACR-00x", "Azure apps", "container registries", regs))
    else:
        _check(out, regs or [], "AZ-ACR-01", "medium", "Azure apps", lambda r: r["admin_user"],
               lambda n: f"{_many(n, 'container registry has', 'container registries have')} the admin user turned on",
               "The admin user is one shared username and password that can push and pull every image.",
               ["Give pipelines and apps a managed identity with AcrPush or AcrPull, then turn off the admin user."])
        _check(out, regs or [], "AZ-ACR-02", "medium", "Azure apps", lambda r: r["anonymous_pull"],
               lambda n: f"{_many(n, 'container registry allows', 'container registries allow')} anonymous pull",
               "Anyone on the internet can download your images, and any secrets baked into them.",
               ["Turn off anonymous pull access (az acr update --anonymous-pull-enabled false)."])
    aks = az.get("aks")
    if _err(aks):
        out.append(not_checked("AZ-AKS-00x", "Azure apps", "AKS clusters", aks))
    else:
        _check(out, aks or [], "AZ-AKS-01", "medium", "Azure apps", lambda c: c["local_accounts"] or not c["entra"],
               lambda n: f"{_many(n, 'AKS cluster allows', 'AKS clusters allow')} local admin accounts",
               "The local cluster-admin certificate never expires with the person and skips Entra ID, "
               "MFA and Conditional Access.",
               ["Turn on Microsoft Entra ID integration with Azure RBAC, then disable local accounts "
                "(--disable-local-accounts)."])
        _check(out, aks or [], "AZ-AKS-02", "medium", "Azure apps", lambda c: c["public_api"],
               lambda n: f"{_many(n, 'AKS cluster has', 'AKS clusters have')} an API server open to the internet",
               "Anyone on the internet can reach the cluster's control plane and try credentials.",
               ["Make it a private cluster, or set 'authorized IP ranges' to your office and pipeline addresses."])
        _check(out, aks or [], "AZ-AKS-03", "low", "Azure apps", lambda c: not c["network_policy"],
               lambda n: f"{_many(n, 'AKS cluster has', 'AKS clusters have')} no network policy",
               "Without one, every pod can talk to every other pod, so one compromised app reaches all of them.",
               ["Enable a network policy engine (Azure, Calico or Cilium) and deny traffic between "
                "namespaces by default."])
        _check(out, aks or [], "AZ-AKS-04", "low", "Azure apps", lambda c: not c["azure_policy"],
               lambda n: f"{_many(n, 'AKS cluster has', 'AKS clusters have')} no Azure Policy add-on",
               "The add-on enforces pod security rules, like blocking privileged containers.",
               ["Enable the Azure Policy add-on and assign the 'Kubernetes cluster pod security baseline' initiative."])
    return out


def logging_findings(az):
    out = []
    ws = az.get("workspaces")
    if _err(ws):
        return [not_checked("AZ-LOG-00x", "Security logging", "Log Analytics workspaces", ws)]
    ws = ws or []
    errors = [f"{_name(w)}: {w['sentinel']['error']}" for w in ws if _err(w["sentinel"])]
    with_sentinel = [w for w in ws if not _err(w["sentinel"]) and w["sentinel"]["on"]]
    covered = {w["subscription_id"] for w in with_sentinel}
    missing = [s["name"] for s in az.get("subscriptions") or [] if s["id"] not in covered]
    if not with_sentinel and not errors:
        out.append(Finding("AZ-LOG-01", "low", "Security logging",
                           "No Microsoft Sentinel workspace found",
                           "Without a SIEM, sign-in, Azure and Defender alerts sit in separate portals and "
                           "nobody sees an attack that crosses them. Sentinel can live in one subscription "
                           "and cover the rest.",
                           ["Create a Log Analytics workspace, add Microsoft Sentinel, and connect Microsoft "
                            "Entra ID, Azure Activity and Microsoft Defender XDR from the content hub. Check "
                            "the cost first; a small office often fits in the free data allowances."],
                           missing, missing))
    short = [f"{_name(w)} ({w['retention_days']} days)" for w in ws
             if isinstance(w.get("retention_days"), int) and w["retention_days"] < 90]
    if short:
        out.append(Finding("AZ-LOG-02", "low", "Security logging",
                           f"{_many(len(short), 'workspace keeps', 'workspaces keep')} logs for less than 90 days",
                           "Attacks are often found weeks or months later; by then the logs are gone. Sentinel "
                           "workspaces include 90 days at no extra retention cost.",
                           ["Set retention to at least 90 days under Usage and estimated costs > Data retention."],
                           short, [_name(w) for w in ws if isinstance(w.get("retention_days"), int)
                                   and w["retention_days"] < 90]))
    empty = [_name(w) for w in with_sentinel if not w["sentinel"].get("connectors")]
    if empty:
        out.append(Finding("AZ-LOG-03", "low", "Security logging",
                           f"{_many(len(empty), 'Sentinel workspace has', 'Sentinel workspaces have')} no data connectors",
                           "Sentinel only sees what is connected to it.",
                           ["Connect at least Microsoft Entra ID, Azure Activity and Microsoft Defender XDR."],
                           empty, empty))
    if with_sentinel:
        out.append(Finding("AZ-LOG-06", "info", "Security logging", "Microsoft Sentinel data connectors",
                           "Connectors configured through the Sentinel connector API. Newer content-hub "
                           "connectors and diagnostic settings may not appear here.",
                           ["Check in Sentinel > Data connectors that each one shows data received recently."],
                           [f"{_name(w)}: {', '.join(w['sentinel'].get('connectors') or []) or 'none'}"
                            for w in with_sentinel]))
    entra = az.get("entra_logs_to_workspace")
    if _err(entra):
        errors.append(f"Entra ID diagnostic settings: {entra['error']}")
    elif entra is False:
        out.append(Finding("AZ-LOG-04", "medium", "Security logging",
                           "Entra ID sign-in and audit logs aren't sent to a workspace",
                           "Entra ID keeps sign-in logs for 30 days at most (7 without a P1 licence). After a "
                           "breach you need to know who signed in, from where, months back.",
                           ["In Entra ID > Monitoring > Diagnostic settings, send SignInLogs and AuditLogs to "
                            "your Log Analytics (Sentinel) workspace."]))
    if errors:
        out.append(not_checked("AZ-LOG-00x", "Security logging", "Microsoft Sentinel or Entra ID log settings",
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
          "It alerts on SQL injection, password guessing and unusual access, and scans for weak settings."),
         ("AZ-DF-06", "AppServices", "web_apps", "Defender for App Service",
          "It alerts on attacks against web apps, such as code injection and suspicious uploads."),
         ("AZ-DF-07", "Containers", "aks", "Defender for Containers",
          "It scans images for vulnerabilities and alerts on attacks inside Kubernetes clusters."))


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
    if "governance" in az:                # phase 3
        out += governance_findings(az)
        out += backup_findings(az.get("backup_vaults", []))
        out += app_findings(az)
        out += logging_findings(az)
    out += defender_findings(az)
    for f in out:
        if f.id in ITEM_LABELS:
            f.item_label = ITEM_LABELS[f.id]
    return out
