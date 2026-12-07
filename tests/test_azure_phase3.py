"""Azure scan, phase 3: governance, backup, app platform and security logging, on a made-up subscription."""
from aiready.azure import Arm, collect_azure, lock_scopes, unlocked
from aiready.azure_rules import azure_findings

from test_azure import NOW, RG, SUB, FakeArmSession, res
from test_azure_phase2 import ROWS as PHASE2_ROWS, phase2_gets

AUTH = f"/subscriptions/{SUB}/providers/Microsoft.Authorization"
OWNER = f"{AUTH}/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
UAA = f"{AUTH}/roleDefinitions/18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
READER = f"{AUTH}/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"


def assignment(i, role, kind="User"):
    return {"properties": {"roleDefinitionId": role, "principalId": f"00000000-0000-0000-0000-00000000000{i}",
                           "principalType": kind}}


def typed(r, type_):
    return {**r, "type": type_}


KV = typed(res("kv-app", "app-rg"), "microsoft.keyvault/vaults")
SQL = typed(res("sql-open", "data-rg"), "microsoft.sql/servers")
RSV = typed(res("rsv-main", "backup-rg", securitySettings={
    "softDeleteSettings": {"softDeleteState": "Disabled"}, "immutabilitySettings": {"state": "Disabled"},
    "multiUserAuthorization": "Disabled"}), "Microsoft.RecoveryServices/vaults")
BV = typed(res("bv-good", "backup-rg", securitySettings={
    "softDeleteSettings": {"state": "AlwaysOn"}, "immutabilitySettings": {"state": "Locked"}}),
    "Microsoft.DataProtection/backupVaults")
SITE_BAD = res("site-old", "web-rg", kind="app", httpsOnly=False)
SITE_OK = {**res("site-new", "web-rg", kind="functionapp", httpsOnly=True), "identity": {"type": "SystemAssigned"}}
REG = res("acrmadeup", "web-rg", adminUserEnabled=True, anonymousPullEnabled=False, publicNetworkAccess="Disabled")
AKS_BAD = res("aks-dev", "k8s-rg", disableLocalAccounts=False, networkProfile={"networkPolicy": "none"})
AKS_OK = res("aks-prod", "k8s-rg", disableLocalAccounts=True, aadProfile={"managed": True},
             apiServerAccessProfile={"enablePrivateCluster": True}, networkProfile={"networkPolicy": "azure"},
             addonProfiles={"azurepolicy": {"enabled": True}})
WS = res("law-sec", "sec-rg", retentionInDays=30)

ROWS = {**PHASE2_ROWS, "in~": [KV, SQL, RSV],
        "policystates": [{"subscriptionId": SUB, "policy": "deny-public-storage", "resources": 3}],
        "recoveryservices/vaults": [RSV], "dataprotection/backupvaults": [BV],
        "microsoft.web/sites": [SITE_BAD, SITE_OK], "containerregistry": [REG],
        "managedclusters": [AKS_BAD, AKS_OK], "operationalinsights": [WS]}


def phase3_gets(**over):
    g = phase2_gets()
    g["/subscriptions/" + SUB + "/providers/Microsoft.Security/pricings"]["value"] += [
        {"name": "AppServices", "properties": {"pricingTier": "Free"}},
        {"name": "Containers", "properties": {"pricingTier": "Standard"}}]
    g.update({
        f"{AUTH}/roleAssignments": {"value": [assignment(i, OWNER) for i in range(4)]
                                    + [assignment(5, UAA, "ServicePrincipal"), assignment(6, READER)]},
        f"{AUTH}/roleEligibilitySchedules": {"value": []},
        f"{AUTH}/policyAssignments": {"value": []},
        f"{AUTH}/locks": {"value": [{"id": f"{RG}/data-rg/providers/Microsoft.Authorization/locks/keep"}]},
        f"/subscriptions/{SUB}/providers/Microsoft.Insights/diagnosticSettings": {"value": []},
        f"{SITE_BAD['id']}/config/web": {"properties": {"minTlsVersion": "1.0", "ftpsState": "AllAllowed",
                                                         "remoteDebuggingEnabled": True}},
        f"{SITE_BAD['id']}/basicPublishingCredentialsPolicies/scm": {"properties": {"allow": True}},
        f"{SITE_OK['id']}/config/web": {"properties": {"minTlsVersion": "1.2", "ftpsState": "Disabled"}},
        f"{SITE_OK['id']}/basicPublishingCredentialsPolicies/scm": {"properties": {"allow": False}},
        f"{WS['id']}/providers/Microsoft.SecurityInsights/onboardingStates": {"value": [{"name": "default"}]},
        f"{WS['id']}/providers/Microsoft.SecurityInsights/dataConnectors": {"value": []},
        "/providers/microsoft.aadiam/diagnosticSettings": {"value": [{"properties": {
            "workspaceId": WS["id"], "logs": [{"category": "AuditLogs", "enabled": True}]}}]},
    })
    for k, v in over.items():
        if v is None:
            g.pop(k)
        else:
            g[k] = v
    return g


def scan(**over):
    return collect_azure(Arm("fake-token", session=FakeArmSession(phase3_gets(**over), ROWS)), now=NOW)


def by_id(az):
    return {f.id: f for f in azure_findings(az)}


def test_lock_scopes_cover_children_only():
    scopes = lock_scopes([{"id": f"{RG}/data-rg/providers/Microsoft.Authorization/locks/keep"}])
    left = unlocked([SQL, KV, res("x", "data-rg-2")], scopes)
    assert [r["name"] for r in left] == ["kv-app", "x"]          # 'data-rg-2' is not under 'data-rg'


def test_governance_findings():
    f = by_id(scan())
    assert f["AZ-GV-01"].items == ["Made-up Production"]          # 4 owners + 1 UAA > 3
    assert f["AZ-GV-02"].items == ["Made-up Production"]
    assert f["AZ-GV-03"].items == ["Made-up Production"]
    assert f["AZ-GV-04"].severity == "info" and "deny-public-storage (3 resources)" in f["AZ-GV-04"].evidence[0]
    assert f["AZ-GV-05"].items == ["app-rg/kv-app (Key Vault)", "backup-rg/rsv-main (Recovery Services vault)"]
    assert f["AZ-LOG-05"].items == ["Made-up Production"]


def test_backup_findings():
    f = by_id(scan())
    assert f["AZ-BK-01"].severity == "high" and f["AZ-BK-01"].items == ["backup-rg/rsv-main"]
    assert f["AZ-BK-02"].items == ["backup-rg/rsv-main"]
    assert f["AZ-BK-03"].items == ["backup-rg/rsv-main"]                # bv-good: MUA unknown, not flagged


def test_app_platform_findings():
    f = by_id(scan())
    for fid in ("AZ-APP-01", "AZ-APP-02", "AZ-APP-03", "AZ-APP-04", "AZ-APP-05", "AZ-APP-06"):
        assert f[fid].items == ["web-rg/site-old"], fid
    assert f["AZ-ACR-01"].items == ["web-rg/acrmadeup"] and "AZ-ACR-02" not in f
    for fid in ("AZ-AKS-01", "AZ-AKS-02", "AZ-AKS-03", "AZ-AKS-04"):
        assert f[fid].items == ["k8s-rg/aks-dev"], fid
    assert f["AZ-DF-06"].items == ["Made-up Production"] and "AZ-DF-07" not in f


def test_logging_findings():
    f = by_id(scan())
    assert "AZ-LOG-01" not in f                                        # Sentinel is on in law-sec
    assert f["AZ-LOG-02"].items == ["sec-rg/law-sec"] and "30 days" in f["AZ-LOG-02"].evidence[0]
    assert f["AZ-LOG-03"].items == ["sec-rg/law-sec"]
    assert f["AZ-LOG-04"].severity == "medium"                          # SignInLogs not exported


def test_no_sentinel_and_logs_exported():
    f = by_id(scan(**{
        f"{WS['id']}/providers/Microsoft.SecurityInsights/onboardingStates": {"value": []},
        "/providers/microsoft.aadiam/diagnosticSettings": {"value": [{"properties": {
            "workspaceId": "w", "logs": [{"category": c, "enabled": True} for c in ("SignInLogs", "AuditLogs")]}}]}}))
    assert f["AZ-LOG-01"].items == ["Made-up Production"]
    assert "AZ-LOG-04" not in f and "AZ-LOG-03" not in f


def test_without_p2_pim_is_skipped_quietly():
    f = by_id(scan(**{f"{AUTH}/roleEligibilitySchedules": None}))
    assert "AZ-GV-02" not in f
    assert "AZ-GV-00x" not in f                                        # not a 'couldn't check' either


def test_missing_permissions_are_notes():
    f = by_id(scan(**{f"{AUTH}/roleAssignments": None, "/providers/microsoft.aadiam/diagnosticSettings": None,
                      f"{SITE_BAD['id']}/config/web": None}))
    assert "Made-up Production: owners:" in f["AZ-GV-00x"].evidence[0]
    assert "Entra ID diagnostic settings" in f["AZ-LOG-00x"].evidence[0]
    assert "site-old" in f["AZ-APP-02x"].evidence[0] and "AZ-APP-01" in f     # HTTPS still checked


def test_phase2_snapshots_have_no_phase3_findings():
    az = scan()
    for key in ("governance", "policy_noncompliance", "backup_vaults", "web_apps", "registries", "aks",
                "workspaces", "entra_logs_to_workspace"):
        del az[key]
    assert not any(k.startswith(("AZ-GV", "AZ-BK", "AZ-APP", "AZ-ACR", "AZ-AKS", "AZ-LOG")) for k in by_id(az))
