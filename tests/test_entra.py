"""Phase 4 (SC-500 chapter 1): sign-in methods, phishing-resistant MFA for admins, PIM, risk policies,
apps' application permissions and long-lived app secrets. Made-up tenant data."""
from datetime import datetime, timedelta, timezone

from aiready import collect as c
from aiready import rules

from test_aiready import FakeGraph

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)
GRAPH_SP = "sp-graph"
ROLE_IDS = {"RoleManagement.ReadWrite.Directory": "r1", "Mail.Read": "r2", "Files.Read.All": "r3",
            "User.Read.All": "r4"}


def iso(dt):
    return dt.isoformat().replace("+00:00", "Z")


def ca(name, state="enabled", roles=None, users=None, strength=None, sign_in_risk=None, user_risk=None):
    cond = {"users": {"includeUsers": users or [], "includeRoles": roles or []}}
    if sign_in_risk:
        cond["signInRiskLevels"] = sign_in_risk
    if user_risk:
        cond["userRiskLevels"] = user_risk
    grant = {"builtInControls": [] if strength else ["mfa"]}
    if strength:
        grant["authenticationStrength"] = {"id": strength}
    return {"displayName": name, "state": state, "conditions": cond, "grantControls": grant}


def tenant(**over):
    routes = {
        "/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False},
        "/identity/conditionalAccess/policies": {"value": [ca("MFA all", users=["All"])]},
        "/directoryRoles": {"value": [{"id": "ga", "roleTemplateId": c.GLOBAL_ADMIN_TEMPLATE}]},
        "/directoryRoles/ga/members": {"value": [{"userPrincipalName": "admin1@example.com"},
                                                 {"userPrincipalName": "admin2@example.com"}]},
        "/policies/authenticationMethodsPolicy": {
            "policyMigrationState": "migrationInProgress",
            "authenticationMethodConfigurations": [{"id": "Sms", "state": "enabled"},
                                                   {"id": "MicrosoftAuthenticator", "state": "enabled"},
                                                   {"id": "Voice", "state": "disabled"}]},
        "/roleManagement/directory/roleEligibilitySchedules": {"value": []},
        "/subscribedSkus": {"value": [{"capabilityStatus": "Enabled",
                                       "servicePlans": [{"servicePlanName": "AAD_PREMIUM_P2"}]}]},
        "/oauth2PermissionGrants": {"value": []},
        "/servicePrincipals": {"value": [{"id": GRAPH_SP, "appRoles": [
            {"id": v, "value": k} for k, v in ROLE_IDS.items()]}]},
        f"/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo": {"value": [
            {"principalId": "sp-sync", "appRoleId": "r1"}, {"principalId": "sp-sync", "appRoleId": "r2"},
            {"principalId": "sp-notes", "appRoleId": "r3"},
            {"principalId": "sp-ms", "appRoleId": "r2"},
            {"principalId": "sp-harmless", "appRoleId": "r4"}]},
        "/servicePrincipals/sp-sync": {"displayName": "Made-up HR Sync", "appOwnerOrganizationId": "other"},
        "/servicePrincipals/sp-notes": {"displayName": "Made-up Otter Notetaker", "publisherName": "Notes AI",
                                        "appOwnerOrganizationId": "other"},
        "/servicePrincipals/sp-ms": {"displayName": "Microsoft thing", "appOwnerOrganizationId": c.MICROSOFT_TENANT},
        "/applications": {"value": [
            {"displayName": "Old integration", "passwordCredentials": [
                {"startDateTime": iso(NOW - timedelta(days=30)), "endDateTime": iso(NOW + timedelta(days=700)),
                 "hint": "abc"}]},
            {"displayName": "Tidy app", "passwordCredentials": [
                {"startDateTime": iso(NOW - timedelta(days=30)), "endDateTime": iso(NOW + timedelta(days=150))}]},
            {"displayName": "Expired one", "passwordCredentials": [
                {"startDateTime": iso(NOW - timedelta(days=900)), "endDateTime": iso(NOW - timedelta(days=10))}]}]},
    }
    for k, v in over.items():
        if v is None:
            routes.pop(k)
        else:
            routes[k] = v
    g = FakeGraph(routes)
    return {"identity": c.collect_identity(g, NOW), "apps": c.collect_apps(g, NOW)}


def by_id(snap):
    return {f.id: f for f in rules.identity_findings(snap["identity"]) + rules.app_findings(snap["apps"])}


def test_collects_methods_pim_p2_and_app_permissions():
    snap = tenant()
    idn, apps = snap["identity"], snap["apps"]
    assert idn["auth_methods"]["enabled"] == ["MicrosoftAuthenticator", "Sms"]
    assert idn["eligible_global_admins"] == 0 and idn["has_p2"] is True
    perms = {a["name"]: a for a in apps["app_permissions"]}
    assert set(perms) == {"Made-up HR Sync", "Made-up Otter Notetaker"}           # Microsoft's own and harmless left out
    assert perms["Made-up HR Sync"]["escalation"] == ["RoleManagement.ReadWrite.Directory"]
    assert perms["Made-up Otter Notetaker"]["ai"]
    assert apps["app_secrets"] == [{"name": "Old integration", "long_lived": 1}]
    assert "abc" not in str(apps)                                               # secret hints aren't kept


def test_entra_findings():
    f = by_id(tenant())
    assert f["ID-07"].title == "Sms sign-in codes are allowed" and "legacy MFA" in f["ID-07"].fix[-1]
    assert f["ID-08"].severity == "medium"
    assert f["ID-09"].evidence == ["admin1@example.com", "admin2@example.com"]
    assert f["ID-10"].evidence == ["No policy for risky sign-ins", "No policy for risky users"]
    assert f["APP-05"].severity == "high" and f["APP-05"].items == ["Made-up HR Sync"]
    assert f["APP-06"].severity == "high" and f["APP-06"].items == ["Made-up Otter Notetaker"]   # an AI app
    assert f["APP-07"].items == ["Old integration"]


def test_good_tenant_has_none_of_them():
    good_ca = {"value": [ca("MFA all", users=["All"]),
                         ca("Admins phish-resistant", roles=["ga"], strength=c.PHISH_RESISTANT),
                         ca("Risky sign-ins", users=["All"], sign_in_risk=["high", "medium"]),
                         ca("Risky users", users=["All"], user_risk=["high"])]}
    f = by_id(tenant(**{"/identity/conditionalAccess/policies": good_ca,
                        "/policies/authenticationMethodsPolicy": {"policyMigrationState": "migrationComplete",
                                                                  "authenticationMethodConfigurations": []},
                        "/roleManagement/directory/roleEligibilitySchedules": {"value": [{"id": "e1"}]},
                        "/applications": {"value": []},
                        f"/servicePrincipals/{GRAPH_SP}/appRoleAssignedTo": {"value": []}}))
    assert not {"ID-07", "ID-08", "ID-09", "ID-10", "APP-05", "APP-06", "APP-07"} & f.keys()


def test_report_only_policy_does_not_count():
    f = by_id(tenant(**{"/identity/conditionalAccess/policies": {"value": [
        ca("Admins phish-resistant", state="enabledForReportingButNotEnforced", roles=["ga"],
           strength=c.PHISH_RESISTANT)]}}))
    assert "ID-08" in f


def test_without_p2_pim_and_risk_are_quiet():
    f = by_id(tenant(**{"/roleManagement/directory/roleEligibilitySchedules": None,
                        "/subscribedSkus": {"value": [{"capabilityStatus": "Enabled",
                                                       "servicePlans": [{"servicePlanName": "AAD_PREMIUM"}]}]}}))
    assert "ID-09" not in f and "ID-10" not in f
    assert not any(k.startswith("ID-09") for k in f)


def test_missing_permissions_are_notes():
    f = by_id(tenant(**{"/policies/authenticationMethodsPolicy": None, "/applications": None,
                        "/servicePrincipals": None}))
    assert f["ID-07x"].severity == "info" and f["APP-05x"].severity == "info" and f["APP-07x"].severity == "info"


def test_older_snapshots_get_no_phase4_findings():
    snap = tenant()
    for k in ("auth_methods", "eligible_global_admins", "has_p2"):
        del snap["identity"][k]
    for k in ("app_permissions", "app_secrets"):
        del snap["apps"][k]
    assert not {"ID-07", "ID-08", "ID-09", "ID-10", "APP-05", "APP-06", "APP-07"} & by_id(snap).keys()


def test_graph_times_with_seven_fraction_digits():
    # Graph sends 7 fraction digits; Python 3.10's fromisoformat only reads 6 (this crashed a real scan).
    t = c._parse_time("2025-02-19T22:37:55.8646895+00:00")
    assert t == datetime(2025, 2, 19, 22, 37, 55, 864689, tzinfo=timezone.utc)
    assert c._parse_time("2025-02-19T22:37:55.5Z").microsecond == 500000
    assert c._parse_time("2025-02-19T22:37:55Z").tzinfo is not None
    assert c._parse_time("not a date") is None and c._parse_time(None) is None


def test_long_secret_with_graph_style_dates():
    snap = tenant(**{"/applications": {"value": [{"displayName": "Real-shaped", "passwordCredentials": [
        {"startDateTime": "2026-02-19T22:37:55.8646895+00:00", "endDateTime": "2028-02-19T22:37:55.8646895Z"},
        {"startDateTime": "garbage", "endDateTime": "2099-01-01T00:00:00Z"}]}]}})
    assert snap["apps"]["app_secrets"] == [{"name": "Real-shaped", "long_lived": 1}]
