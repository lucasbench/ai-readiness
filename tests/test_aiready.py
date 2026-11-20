import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aiready import collect as c
from aiready import rules
from aiready.cli import main
from aiready.diff import compare
from aiready.graph import Graph, GraphError
from aiready.report import render

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
NOW = datetime(2026, 11, 18, tzinfo=timezone.utc)


class FakeGraph:
    """Routes paths to canned responses; a missing route raises 403 like a missing permission."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def get(self, path, params=None, headers=None):
        self.calls.append(path)
        for prefix, value in self.routes.items():
            if path == prefix or path.endswith(prefix):
                return value
        raise GraphError(403, "Insufficient privileges", path)

    def pages(self, path, params=None, headers=None, limit=None):
        items = self.get(path, params, headers).get("value", [])
        return iter(items[:limit] if limit else items)


def demo():
    return json.loads((EXAMPLES / "demo_snapshot.json").read_text())


def test_graph_client_is_read_only():
    assert not any(hasattr(Graph, m) for m in ("post", "patch", "put", "delete"))


def test_ca_policy_summary_and_consent_mode():
    p = {"displayName": "MFA", "state": "enabled",
         "conditions": {"users": {"includeUsers": ["All"]}, "clientAppTypes": ["all"]},
         "grantControls": {"builtInControls": ["mfa"]}}
    s = c.summarize_ca_policy(p)
    assert s["all_users"] and s["requires_mfa"] and not s["blocks_legacy"]
    legacy = {"state": "enabled", "conditions": {"clientAppTypes": ["exchangeActiveSync", "other"]},
              "grantControls": {"builtInControls": ["block"]}}
    assert c.summarize_ca_policy(legacy)["blocks_legacy"]
    legacy_pol = {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned":
                  ["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]}}
    assert c.consent_mode(legacy_pol) == "allowed"
    assert c.consent_mode({"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned":
                           ["ManagePermissionGrantsForSelf.microsoft-user-default-low"]}}) == "limited"
    assert c.consent_mode({"value": [{"defaultUserRolePermissions": {}}]}) == "blocked"


def test_classify_permissions():
    perms = [{"link": {"scope": "anonymous"}},
             {"link": {"scope": "organization"}},
             {"grantedToV2": {"siteGroup": {"displayName": "Everyone except external users"}}},
             {"grantedToV2": {"user": {"displayName": "Pat"}}}]
    assert c.classify_permissions(perms) == {"anonymous", "organization", "everyone"}


def test_collect_sharing_finds_links_and_falls_back_without_shared_facet():
    g = FakeGraph({
        "/admin/sharepoint/settings": {"sharingCapability": "externalUserAndGuestSharing"},
        "/sites": {"value": [{"id": "s1", "displayName": "HR"}]},
        "/sites/s1/drives": {"value": [{"id": "d1", "name": "Documents"}]},
        "/drives/d1/root/delta": {"value": [{"id": "root", "root": {}},
                                            {"id": "i1", "name": "salaries.xlsx"},
                                            {"id": "i2", "name": "menu.docx"}]},
        "/drives/d1/items/i1/permissions": {"value": [{"link": {"scope": "anonymous"}}]},
        "/drives/d1/items/i2/permissions": {"value": []},
    })
    out = c.collect_sharing(g)
    assert out["tenant"]["sharing_capability"] == "externalUserAndGuestSharing"
    assert [i["item"] for i in out["links"]["anonymous"]] == ["salaries.xlsx"]
    assert out["links"]["items_checked"] == 2 and not out["links"]["truncated"]


def test_missing_permission_becomes_not_checked_instead_of_crash():
    snap = c.collect(FakeGraph({}), now=NOW, log=lambda m: None)
    assert "error" in snap["sharing"]["links"] and "error" in snap["apps"]
    findings = rules.evaluate(snap)
    assert any(f.title.startswith("Couldn't check") for f in findings)


def test_apps_skip_microsoft_and_flag_ai():
    g = FakeGraph({
        "/oauth2PermissionGrants": {"value": [
            {"clientId": "a", "consentType": "Principal", "scope": "User.Read Files.Read.All"},
            {"clientId": "m", "consentType": "AllPrincipals", "scope": "Files.Read.All"},
            {"clientId": "b", "consentType": "AllPrincipals", "scope": "Mail.Read"}]},
        "/servicePrincipals/a": {"displayName": "ChatGPT Connector", "appOwnerOrganizationId": "x"},
        "/servicePrincipals/m": {"displayName": "Office", "appOwnerOrganizationId": c.MICROSOFT_TENANT},
        "/servicePrincipals/b": {"displayName": "Mail Merge Tool", "appOwnerOrganizationId": "y"},
    })
    apps = c.collect_apps(g)
    assert [a["name"] for a in apps["ai_apps"]] == ["ChatGPT Connector"]
    assert apps["ai_apps"][0]["broad_scopes"] == ["Files.Read.All"]
    assert [a["name"] for a in apps["broad_data_apps"]] == ["Mail Merge Tool"]


def test_demo_findings_and_score():
    findings = rules.evaluate(demo())
    ids = {f.id for f in findings}
    assert {"ID-01", "ID-02", "ID-04", "ID-06", "APP-01", "APP-02", "SH-01",
            "SH-02", "SH-03", "SH-04", "LB-01"} <= ids
    assert findings[0].severity == "high"
    points, grade = rules.score(findings)
    assert 0 <= points < 40 and grade == "F"


def test_clean_tenant_scores_well():
    snap = {"identity": {"security_defaults": True, "ca_policies": [], "global_admins": ["a", "b"],
                         "mfa": {"users": 3, "registered": 3, "not_registered": []},
                         "guests": {"total": 0, "stale": []}, "user_consent": "blocked"},
            "sharing": {"tenant": {"sharing_capability": "existingExternalUserSharingOnly"},
                        "links": {"anonymous": [], "organization": [], "everyone": [],
                                  "sites_scanned": 3, "drives_scanned": 3, "items_checked": 10,
                                  "truncated": False, "errors": 0}},
            "labels": {"count": 4, "names": ["Public", "Internal", "Confidential", "Highly confidential"]},
            "apps": {"ai_apps": [], "broad_data_apps": []}}
    findings = rules.evaluate(snap)
    assert findings == [] and rules.score(findings) == (100, "A")


def test_diff_shows_new_and_fixed():
    old = rules.evaluate(json.loads((EXAMPLES / "demo_snapshot_previous.json").read_text()))
    new = rules.evaluate(demo())
    ch = compare(old, new, "2026-10-18")
    assert any("Smith v Jones" in t for t in ch["new"])
    assert any("Bank statements" in t for t in ch["resolved"])
    assert any("temp.admin" in t for t in ch["resolved"])
    # Otter.ai went from 2 to 3 users: same app, not a new or fixed problem
    assert not any("Otter" in t for t in ch["new"] + ch["resolved"])
    assert "AI app with data access: AI Meeting Notes Pro" in ch["new"]
    assert "User without MFA: summer.intern@example.com" in ch["new"]


def test_pdf_command_writes_a_pdf(tmp_path):
    from aiready.cli import BROWSERS
    if not any(Path(b).exists() for b in BROWSERS):
        pytest.skip("no Edge/Chrome on this machine")
    main(["pdf", "--out", str(tmp_path / "r.pdf")])
    data = (tmp_path / "r.pdf").read_bytes()
    assert data.startswith(b"%PDF") and len(data) > 10_000


def test_report_escapes_tenant_data():
    snap = demo()
    snap["sharing"]["links"]["anonymous"][0]["item"] = "<script>alert(1)</script>"
    html = render(snap, rules.evaluate(snap))
    assert "<script>alert" not in html and "&lt;script&gt;" in html


def test_demo_command_writes_report(tmp_path):
    main(["demo", "--out", str(tmp_path)])
    html = (tmp_path / "demo-report.html").read_text(encoding="utf-8")
    assert "AI Readiness Report" in html and "Since the last scan" in html
