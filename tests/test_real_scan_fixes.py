"""Fixes from the first scan of a real tenant (2026-12-08). Made-up data shaped like the real answers."""
from aiready import collect as c
from aiready import azure
from aiready.azure import AzureError
from aiready.azure_rules import defender_findings, logging_findings

from test_aiready import FakeGraph

SCANNER = "11111111-2222-3333-4444-555555555555"
SUB = {"id": "00000000-0000-0000-0000-0000000000a1", "name": "lab"}


def test_scanner_does_not_report_itself_as_a_third_party_app():
    g = FakeGraph({
        "/oauth2PermissionGrants": {"value": [
            {"clientId": "sp-self", "consentType": "AllPrincipals", "scope": "Files.Read.All Sites.Read.All"},
            {"clientId": "sp-other", "consentType": "AllPrincipals", "scope": "Files.Read.All"}]},
        "/servicePrincipals/sp-self": {"appId": SCANNER, "displayName": "ai-readiness-scan",
                                       "appOwnerOrganizationId": "this-tenant"},
        "/servicePrincipals/sp-other": {"appId": "other-app", "displayName": "Made-up File Sync",
                                        "appOwnerOrganizationId": "other"}})
    apps = c.collect_apps(g, self_app=SCANNER)
    assert [a["name"] for a in apps["broad_data_apps"]] == ["Made-up File Sync"]
    # without the scanner's id (older callers), it's still reported
    assert len(c.collect_apps(g)["broad_data_apps"]) == 2


class FakeArm:
    """pages() raises the given error for paths containing a key; otherwise returns the rows."""

    def __init__(self, errors=None, rows=None):
        self.errors, self.rows = errors or {}, rows or {}

    def pages(self, path, api_version, limit=None):
        for key, err in self.errors.items():
            if key in path:
                raise err
        return iter(next((v for k, v in self.rows.items() if k in path), []))

    def get(self, path, api_version):
        for key, err in self.errors.items():
            if key in path:
                raise err
        return {}


WS = {"id": "/subscriptions/x/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law",
      "name": "law", "resourceGroup": "rg", "subscriptionId": SUB["id"], "properties": {"retentionInDays": 30}}


def test_sentinel_not_found_means_off():
    err = AzureError(404, "Microsoft Sentinel was not found on the workspace 'law'", "/onboardingStates")
    ws = azure.summarize_workspace(WS, {SUB["id"]: SUB["name"]}, FakeArm({"onboardingStates": err}))
    assert ws["sentinel"] == {"on": False}
    ids = {f.id for f in logging_findings({"subscriptions": [SUB], "workspaces": [ws]})}
    assert "AZ-LOG-01" in ids and "AZ-LOG-00x" not in ids


def test_other_sentinel_errors_are_still_notes():
    err = AzureError(403, "AuthorizationFailed", "/onboardingStates")
    ws = azure.summarize_workspace(WS, {SUB["id"]: SUB["name"]}, FakeArm({"onboardingStates": err}))
    assert "error" in ws["sentinel"]


def test_defender_never_registered_means_plans_off():
    err = AzureError(404, "Please register to Microsoft.Security in order to view your security status",
                     "/pricings")
    d = azure.defender(FakeArm({"Microsoft.Security": err}), SUB)
    assert d["plans"] == {}
    storage = [{"name": "st1", "resource_group": "rg", "subscription_id": SUB["id"], "subscription": "lab"}]
    found = {f.id: f for f in defender_findings({"subscriptions": [SUB], "defender": [d], "storage": storage})}
    assert found["AZ-DF-01"].items == ["lab"]
    assert not any(k.startswith("AZ-DF-00x") for k in found)


def test_defender_permission_error_is_still_a_note():
    d = azure.defender(FakeArm({"Microsoft.Security": AzureError(403, "AuthorizationFailed", "/pricings")}), SUB)
    assert "error" in d["plans"]
