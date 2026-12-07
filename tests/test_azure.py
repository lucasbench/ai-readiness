"""Azure scan, phase 1: the real ARM client + collector + rules against a fake, made-up subscription."""
import json
from datetime import datetime, timezone

import pytest

from aiready import rules
from aiready.azure import ARM, RESOURCE_GRAPH, Arm, AzureError, collect_azure
from aiready.azure_rules import azure_findings
from aiready.diff import compare
from aiready.report import render
from aiready.run import previous_snapshot

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)
SUB = "00000000-0000-0000-0000-0000000000a1"
RG = f"/subscriptions/{SUB}/resourceGroups"
PAST = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())
FUTURE = int(datetime(2027, 6, 1, tzinfo=timezone.utc).timestamp())
SECRET_VALUE = "made-up-secret-value-should-never-be-kept"


def res(name, rg, kind=None, **props):
    return {"id": f"{RG}/{rg}/providers/x/{name}", "name": name, "kind": kind, "resourceGroup": rg,
            "subscriptionId": SUB, "properties": props}


STORAGE = [
    res("legacystore", "files-rg"),                                       # nothing set: old defaults
    res("goodstore", "app-rg", allowSharedKeyAccess=False, allowBlobPublicAccess=False,
        publicNetworkAccess="Disabled", minimumTlsVersion="TLS1_2", supportsHttpsTrafficOnly=True),
]
VAULTS = [res("kv-app", "app-rg", enableRbacAuthorization=False, enablePurgeProtection=False),
          res("kv-good", "app-rg", enableRbacAuthorization=True, enablePurgeProtection=True,
              publicNetworkAccess="Disabled")]
AI = [res("oai-chat", "ai-rg", kind="OpenAI", disableLocalAuth=False),
      res("oai-locked", "ai-rg", kind="OpenAI", disableLocalAuth=True, publicNetworkAccess="Disabled")]


def item(name, exp=None, enabled=True):
    attrs = {"enabled": enabled, **({"exp": exp} if exp else {})}
    return {"name": name, "properties": {"attributes": attrs, "value": SECRET_VALUE}}


def filt(name, on):
    return {"name": name, "enabled": on, "blocking": on, "source": "Prompt"}


class FakeResponse:
    def __init__(self, status, body):
        self.status_code, self._body, self.headers, self.text = status, body, {}, json.dumps(body)

    def json(self):
        return self._body


class FakeArmSession:
    """Answers like Azure Resource Manager; a missing route is a 403, like a missing role."""

    def __init__(self, gets, graph_rows, page_size=1):
        self.gets, self.graph_rows, self.page_size = gets, graph_rows, page_size
        self.headers, self.calls = {}, []

    def request(self, method, url, json=None, timeout=None):
        self.calls.append((method, url))
        if method == "POST":
            assert url == RESOURCE_GRAPH
            q = json["query"]
            rows = (self.graph_rows.get("in~", []) if "in~" in q        # the multi-type query
                    else next((v for k, v in self.graph_rows.items() if k in q), []))
            if rows is None:                              # a query the account may not run
                return FakeResponse(403, {"error": {"message": "AuthorizationFailed"}})
            start = int(json["options"].get("$skipToken") or 0)
            body = {"data": rows[start:start + self.page_size]}
            if start + self.page_size < len(rows):
                body["$skipToken"] = str(start + self.page_size)
            return FakeResponse(200, body)
        path = url.replace(ARM, "").split("?")[0]
        if path in self.gets:
            return FakeResponse(200, self.gets[path])
        return FakeResponse(403, {"error": {"message": "AuthorizationFailed"}})


def gets(plans=None):
    vid, oid = VAULTS[0]["id"], AI[0]["id"]
    return {
        "/subscriptions": {"value": [{"subscriptionId": SUB, "displayName": "Made-up Production", "state": "Enabled"}]},
        f"{vid}/secrets": {"value": [item("db-password"), item("old-api-token", PAST)],
                           "nextLink": f"{ARM}{vid}/secrets2?api-version=2023-07-01"},
        f"{vid}/secrets2": {"value": [item("fresh-token", FUTURE)]},
        f"{vid}/keys": {"value": [item("disabled-old-key", PAST, enabled=False)]},
        f"{VAULTS[1]['id']}/secrets": {"value": []}, f"{VAULTS[1]['id']}/keys": {"value": []},
        f"{oid}/raiPolicies": {"value": [
            {"name": "Microsoft.DefaultV2", "properties": {"contentFilters": [filt("Jailbreak", True)]}},
            {"name": "loose", "properties": {"contentFilters": [filt("Hate", True), filt("Jailbreak", False)]}}]},
        f"{oid}/deployments": {"value": [
            {"name": "gpt-chat", "properties": {"model": {"name": "gpt-4o"}, "raiPolicyName": "loose"}},
            {"name": "gpt-safe", "properties": {"model": {"name": "gpt-4o"}, "raiPolicyName": "Microsoft.DefaultV2"}},
            {"name": "gpt-unknown", "properties": {"model": {"name": "gpt-4o"}}}]},
        f"{AI[1]['id']}/raiPolicies": {"value": []}, f"{AI[1]['id']}/deployments": {"value": []},
        f"/subscriptions/{SUB}/providers/Microsoft.Security/pricings": {"value": [
            {"name": n, "properties": {"pricingTier": t}}
            for n, t in (plans or {"StorageAccounts": "Free", "KeyVaults": "Standard", "AI": "Free"}).items()]},
        f"/subscriptions/{SUB}/providers/Microsoft.Security/secureScores/ascScore": {
            "properties": {"score": {"current": 27.5, "max": 50, "percentage": 0.55}}},
    }


def scan(**kw):
    session = FakeArmSession(kw.pop("gets", None) or gets(), kw.pop("rows", None) or
                             {"storageaccounts": STORAGE, "keyvault": VAULTS, "cognitiveservices": AI})
    return collect_azure(Arm("fake-token", session=session), now=NOW), session


def by_id(findings):
    return {f.id: f for f in findings}


def test_collector_reads_settings_and_pages():
    az, session = scan()
    assert [s["name"] for s in az["subscriptions"]] == ["Made-up Production"]
    legacy, good = az["storage"]
    assert legacy["shared_key"] and legacy["anonymous_blob"] and legacy["open_network"] and legacy["min_tls"] == "TLS1_0"
    assert not (good["shared_key"] or good["anonymous_blob"] or good["open_network"])
    names = [i["name"] for i in az["key_vaults"][0]["items"]]
    assert names == ["db-password", "old-api-token", "fresh-token", "disabled-old-key"]   # followed nextLink
    shields = {d["name"]: d["prompt_shields"] for d in az["ai_services"][0]["deployments"]}
    assert shields == {"gpt-chat": False, "gpt-safe": True, "gpt-unknown": None}
    assert az["defender"][0]["score"]["max"] == 50


def test_collector_never_keeps_secret_values_and_only_reads():
    az, session = scan()
    assert SECRET_VALUE not in json.dumps(az)
    assert {m for m, _ in session.calls} == {"GET", "POST"}
    assert all(u == RESOURCE_GRAPH for m, u in session.calls if m == "POST")
    assert all(u.startswith(ARM + "/") for _, u in session.calls)


def test_client_refuses_other_hosts_and_other_posts():
    arm = Arm("t", session=FakeArmSession({}, {}))
    with pytest.raises(AzureError):
        arm.get("https://evil.example.com/steal", "1")
    with pytest.raises(AzureError):
        arm._send("POST", ARM + "/subscriptions/x/resourceGroups/y?api-version=1", {})
    with pytest.raises(AzureError):                       # a nextLink to another host is not followed
        list(Arm("t", session=FakeArmSession({"/subscriptions": {
            "value": [], "nextLink": "https://evil.example.com/x"}}, {})).pages("/subscriptions", "1"))


def test_findings_for_the_made_up_subscription():
    az, _ = scan()
    f = by_id(azure_findings(az))
    assert f["AZ-ST-01"].severity == "high" and f["AZ-ST-01"].items == ["files-rg/legacystore"]
    assert {"AZ-ST-02", "AZ-ST-03", "AZ-ST-04"} <= f.keys() and "AZ-ST-05" not in f
    assert f["AZ-KV-02"].items == ["app-rg/kv-app"] and f["AZ-KV-03"].items == ["app-rg/kv-app"]
    assert "AZ-KV-01" not in f
    assert f["AZ-KV-05"].items == ["app-rg/kv-app/old-api-token (secret)"]        # disabled key is not counted
    assert f["AZ-KV-06"].items == ["app-rg/kv-app/db-password (secret)"]
    assert f["AZ-AI-01"].items == ["ai-rg/oai-chat"] and f["AZ-AI-02"].items == ["ai-rg/oai-chat"]
    assert f["AZ-AI-03"].items == ["ai-rg/oai-chat/gpt-chat (gpt-4o)"]
    assert f["AZ-DF-01"].items == ["Made-up Production"] and f["AZ-DF-03"].items == ["Made-up Production"]
    assert "AZ-DF-02" not in f                            # Key Vault plan is on
    assert f["AZ-DF-00"].severity == "info" and "55%" in f["AZ-DF-00"].evidence[0]
    assert all(x.item_label for x in f.values() if x.items and x.severity != "info")


def test_defender_plan_only_flagged_where_the_resource_is_used():
    az, _ = scan(rows={"storageaccounts": [], "keyvault": [], "cognitiveservices": []})
    assert not {k for k in by_id(azure_findings(az)) if k.startswith("AZ-DF-0") and k != "AZ-DF-00"}


def test_missing_role_is_reported_not_fatal():
    g = gets()
    del g[f"/subscriptions/{SUB}/providers/Microsoft.Security/pricings"]
    del g[f"{VAULTS[0]['id']}/secrets"]
    az, _ = scan(gets=g)
    f = by_id(azure_findings(az))
    assert f["AZ-KV-05x"].severity == "info" and "AuthorizationFailed" in f["AZ-KV-05x"].evidence[0]
    assert any(k.startswith("AZ-DF-00x") for k in f)
    assert "AZ-ST-01" in f                                # the rest still ran


def test_no_subscriptions_is_a_note_and_costs_nothing():
    session = FakeArmSession({"/subscriptions": {"value": []}}, {})
    az = collect_azure(Arm("t", session=session), now=NOW)
    findings = azure_findings(az)
    assert [f.id for f in findings] == ["AZ-00"] and rules.score(findings) == (100, "A")


def test_azure_section_in_snapshot_report_and_diff():
    az, _ = scan()
    snap = {"schema": 1, "collected_at": NOW.isoformat(), "tenant": {"name": "Made-up Co"}, "azure": az}
    findings = rules.evaluate(snap)
    assert any(f.id == "AZ-ST-01" for f in findings)
    html = render(snap, findings)
    assert "Azure (read-only)" in html and "files-rg/legacystore" in html
    fixed = json.loads(json.dumps(az))
    fixed["storage"][0]["shared_key"] = False
    changes = compare(findings, rules.evaluate({**snap, "azure": fixed}))
    assert changes["resolved"] == ["Storage account accepting account keys: files-rg/legacystore"]


def test_expiry_judged_at_scan_time_not_today():
    az, _ = scan()
    az["collected_at"] = datetime(2025, 12, 1, tzinfo=timezone.utc).isoformat()   # before the PAST date
    assert "AZ-KV-05" not in by_id(azure_findings(az))


def test_previous_snapshot_matches_azure_kind(tmp_path):
    (tmp_path / "2026-11-01.json").write_text(json.dumps({"identity": {}}))
    (tmp_path / "2026-11-02.json").write_text(json.dumps({"identity": {}, "azure": {}}))
    assert "azure" not in previous_snapshot(tmp_path, "9999.json", m365=True)
    assert "azure" in previous_snapshot(tmp_path, "9999.json", m365=True, azure=True)
