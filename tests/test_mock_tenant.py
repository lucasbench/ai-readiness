"""End to end: the real Graph client + scanner + rules + report against a fake company."""

from aiready import rules
from aiready.collect import collect
from aiready.graph import Graph
from aiready.mock import NOW, MockSession, MockTenant
from aiready.report import render


def scan(tenant):
    g = Graph("fake-token", session=MockSession(tenant))
    return collect(g, now=NOW, log=lambda m: None)


def names(rows):
    return {r["item"] for r in rows}


def test_full_scan_finds_exactly_what_was_planted():
    t = MockTenant()
    snap = scan(t)
    links = snap["sharing"]["links"]
    assert names(links["anonymous"]) == t.truth["anonymous"]
    assert names(links["organization"]) == t.truth["organization"]
    assert names(links["everyone"]) == t.truth["everyone"]
    assert t.truth["anonymous"] and t.truth["everyone"]          # the seed actually planted some
    assert links["errors"] == 1                                    # the forbidden site
    assert not any("deleted" in n or n == "root" for n in names(links["organization"]))

    idn = snap["identity"]
    assert len(idn["global_admins"]) == t.truth["admins"]
    assert len(idn["mfa"]["not_registered"]) == t.truth["mfa_missing"]
    assert len(idn["guests"]["stale"]) == t.truth["stale_guests"]
    assert idn["user_consent"] == "allowed"
    assert snap["labels"] == {"count": 0, "names": []}             # fell back to beta
    assert [a["name"] for a in snap["apps"]["ai_apps"]] == ["ChatGPT for Outlook", "Otter.ai"]
    assert [a["name"] for a in snap["apps"]["broad_data_apps"]] == ["PDF Tool Online"]
    assert snap["tenant"]["name"].startswith("Mock Dental")


def test_scan_survives_throttling_and_paging():
    t = MockTenant(users=30)
    scan(t)
    assert t.throttled_once
    # 30 users at 7 per page means the registration report needed several pages
    assert sum(1 for _, p in t.calls if p == "/reports/authenticationMethods/userRegistrationDetails") >= 5


def test_without_p1_licence_guest_activity_is_unknown_not_wrong():
    snap = scan(MockTenant(has_p1=False))
    guests = snap["identity"]["guests"]
    assert guests["stale"] == [] and guests["activity_unknown"] == 8


def test_mock_scan_produces_a_full_report():
    snap = scan(MockTenant())
    findings = rules.evaluate(snap)
    ids = {f.id for f in findings}
    assert {"ID-01", "ID-03", "ID-04", "ID-06", "APP-01", "APP-02", "APP-03",
            "SH-01", "SH-02", "SH-04", "SH-05", "LB-01"} <= ids
    html = render(snap, findings)
    assert "Mock Dental Group" in html and "Sharing scan was partial" in html


def test_scanner_only_ever_reads():
    t = MockTenant()
    scan(t)
    assert t.calls and all(v in ("v1.0", "beta") for v, _ in t.calls)
