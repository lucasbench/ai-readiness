"""
A fake Microsoft 365 company served through a fake HTTP session, so the REAL
Graph client and scanner run end to end with no tenant and no network.

It imitates the parts of Graph that break scanners: paging (@odata.nextLink),
throttling (429 + Retry-After), missing permissions (403), a missing licence
(signInActivity), empty facets ({}), and a library that hides the `shared`
facet. `MockTenant.truth` records exactly what was planted, so tests can check
the scanner found all of it.

    python -m aiready mock            # scan the fake company, write a report
"""

import json
import random
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlencode, urlparse

from .collect import GLOBAL_ADMIN_TEMPLATE, MICROSOFT_TENANT

PAGE = 7          # small page size so paging is always exercised
NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)


class Response:
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self._body = body if body is not None else {}
        self.headers = headers or {}
        self.text = json.dumps(self._body)

    def json(self):
        return self._body


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class MockTenant:
    def __init__(self, seed=7, users=40, sites=10, items_per_drive=25, has_p1=True):
        rng = random.Random(seed)
        self.has_p1 = has_p1
        self.calls = []
        self.throttled_once = False
        domain = "mockdental.example"
        self.org = {"id": "11111111-2222-3333-4444-555555555555",
                    "displayName": "Mock Dental Group (fake data)"}

        # --- people ---
        self.users = [{"id": f"u{i}", "userPrincipalName": f"user{i}@{domain}", "userType": "member",
                       "isMfaRegistered": rng.random() > 0.15} for i in range(users)]
        self.admins = [u["userPrincipalName"] for u in self.users[:5]]
        self.guests = []
        for i in range(8):
            age = [200, 150, None, 5, 10, 20, 30, 40][i]     # days since last sign-in
            created = NOW - timedelta(days=400)
            g = {"id": f"g{i}", "userPrincipalName": f"guest{i}_partner.example#EXT#@{domain}",
                 "displayName": f"Guest {i}", "createdDateTime": _iso(created),
                 "signInActivity": {"lastSignInDateTime": _iso(NOW - timedelta(days=age)) if age else None}}
            self.guests.append(g)

        # --- SharePoint ---
        self.sites, self.drives, self.items, self.perms = [], {}, {}, {}
        truth = {"anonymous": set(), "organization": set(), "everyone": set()}
        names = ["HR", "Billing", "Patients", "Front Desk", "Marketing", "Leadership",
                 "IT", "Training", "Vendors", "Archive", "Projects", "Social"]
        for s in range(sites):
            sid = f"s{s}"
            self.sites.append({"id": sid, "displayName": names[s % len(names)], "webUrl": f"https://x/{sid}"})
            did = f"d{s}"
            self.drives[sid] = [{"id": did, "name": "Documents"}]
            hide_shared_facet = s == 1             # this library never returns `shared`
            items = [{"id": "root", "name": "root", "root": {}}]     # empty facet, must be skipped
            for n in range(items_per_drive):
                iid = f"{did}-i{n}"
                kind = rng.choices(["none", "anonymous", "organization", "everyone", "user"],
                                   weights=[70, 6, 10, 4, 10])[0]
                item = {"id": iid, "name": f"{names[s % len(names)]} file {n}.docx",
                        "webUrl": f"https://x/{sid}/{iid}", "file": {}}
                perms = [{"roles": ["owner"], "grantedToV2": {"user": {"displayName": "Owner"}}}]
                if kind == "anonymous":
                    perms.append({"roles": ["read"], "link": {"scope": "anonymous", "type": "view"}})
                elif kind == "organization":
                    perms.append({"roles": ["read"], "link": {"scope": "organization", "type": "view"}})
                elif kind == "everyone":
                    perms.append({"roles": ["read"], "grantedToV2": {
                        "siteGroup": {"displayName": "Everyone except external users"}}})
                elif kind == "user":
                    perms.append({"roles": ["read"], "link": {"scope": "users", "type": "view"}})
                if kind != "none" and not hide_shared_facet:
                    item["shared"] = {"scope": "anonymous" if kind == "anonymous" else "users"}
                if kind in truth and not (hide_shared_facet and n >= 200):
                    truth[kind].add(item["name"])
                items.append(item)
                self.perms[iid] = perms
            items.append({"id": f"{did}-gone", "name": "deleted.docx", "deleted": {}})
            self.items[did] = items
        self.forbidden_site = f"s{sites - 1}"      # scan account can't read this one
        for kind in truth:
            truth[kind] = {n for n in truth[kind] if not n.startswith(
                names[(sites - 1) % len(names)] + " file")}
        self.truth = {"admins": len(self.admins),
                      "mfa_missing": sum(not u["isMfaRegistered"] for u in self.users),
                      "stale_guests": 3,             # 200d, 150d, never signed in (created 400d ago)
                      **{k: v for k, v in truth.items()}}

        # --- apps ---
        self.service_principals = {
            "sp-otter": {"displayName": "Otter.ai", "appOwnerOrganizationId": "o1", "publisherName": "Otter.ai"},
            "sp-gpt": {"displayName": "ChatGPT for Outlook", "appOwnerOrganizationId": "o2", "publisherName": ""},
            "sp-ms": {"displayName": "Microsoft Teams", "appOwnerOrganizationId": MICROSOFT_TENANT},
            "sp-pdf": {"displayName": "PDF Tool Online", "appOwnerOrganizationId": "o3", "publisherName": ""},
        }
        self.grants = [
            {"clientId": "sp-otter", "consentType": "Principal", "scope": "User.Read Calendars.Read"},
            {"clientId": "sp-otter", "consentType": "Principal", "scope": "User.Read"},
            {"clientId": "sp-gpt", "consentType": "Principal", "scope": "User.Read Mail.Read"},
            {"clientId": "sp-ms", "consentType": "AllPrincipals", "scope": "Files.Read.All"},
            {"clientId": "sp-pdf", "consentType": "AllPrincipals", "scope": "Files.ReadWrite.All"},
        ]

    # ---------- HTTP surface (what requests.Session.get would do) ----------

    def get(self, url, params=None, headers=None, timeout=None):
        u = urlparse(url)
        query = {k: v[0] for k, v in parse_qs(u.query).items()}
        query.update(params or {})
        version, _, rest = u.path.lstrip("/").partition("/")
        path = "/" + rest
        self.calls.append((version, path))
        try:
            return self.route(version, path, query)
        except KeyError:
            return Response(404, {"error": {"code": "itemNotFound", "message": "Not found"}})

    def _page(self, version, path, query, rows):
        skip = int(query.get("$skiptoken", 0))
        body = {"value": rows[skip:skip + PAGE]}
        if skip + PAGE < len(rows):
            q = {k: v for k, v in query.items() if k != "$skiptoken"}
            q["$skiptoken"] = skip + PAGE
            body["@odata.nextLink"] = f"https://graph.microsoft.com/{version}{path}?{urlencode(q)}"
        return Response(200, body)

    @staticmethod
    def _forbidden(msg="Insufficient privileges to complete the operation."):
        return Response(403, {"error": {"code": "Authorization_RequestDenied", "message": msg}})

    def route(self, version, path, q):
        parts = path.strip("/").split("/")
        page = lambda rows: self._page(version, path, q, rows)
        if version == "beta":
            if path == "/security/informationProtection/sensitivityLabels":
                return page([])                                     # no labels published
            return Response(404, {"error": {"message": "unknown beta path"}})
        if path == "/organization":
            return page([self.org])
        if path == "/policies/identitySecurityDefaultsEnforcementPolicy":
            return Response(200, {"isEnabled": False})
        if path == "/identity/conditionalAccess/policies":
            return page([
                {"displayName": "Require MFA - admins", "state": "enabled",
                 "conditions": {"users": {"includeRoles": [GLOBAL_ADMIN_TEMPLATE]}, "clientAppTypes": ["all"]},
                 "grantControls": {"builtInControls": ["mfa"]}},
                {"displayName": "Require MFA - everyone", "state": "enabledForReportingButNotEnforced",
                 "conditions": {"users": {"includeUsers": ["All"]}, "clientAppTypes": ["all"]},
                 "grantControls": {"builtInControls": ["mfa"]}}])
        if path == "/directoryRoles":
            return page([{"id": "r-ga", "roleTemplateId": GLOBAL_ADMIN_TEMPLATE},
                         {"id": "r-ua", "roleTemplateId": "fe930be7-5e62-47db-91af-98c3a49a38b1"}])
        if parts[:1] == ["directoryRoles"] and parts[2:] == ["members"]:
            return page([{"userPrincipalName": a} for a in self.admins] if parts[1] == "r-ga" else [])
        if path == "/reports/authenticationMethods/userRegistrationDetails":
            return page(self.users)
        if path == "/users":
            if "Guest" in q.get("$filter", ""):
                if "signInActivity" in q.get("$select", "") and not self.has_p1:
                    return self._forbidden("Neither tenant is B2C or tenant doesn't have premium license")
                rows = self.guests if self.has_p1 else [
                    {k: v for k, v in g.items() if k != "signInActivity"} for g in self.guests]
                return page(rows)
            return page(self.users)
        if path == "/policies/authorizationPolicy":
            return Response(200, {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": [
                "ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]}})
        if path == "/admin/sharepoint/settings":
            return Response(200, {"sharingCapability": "externalUserAndGuestSharing",
                                  "isResharingByExternalUsersEnabled": True,
                                  "sharingDomainRestrictionMode": "none"})
        if path == "/sites":
            if not self.throttled_once:                  # first call is throttled, like real life
                self.throttled_once = True
                return Response(429, {"error": {"message": "Too many requests"}}, {"Retry-After": "0"})
            return page(self.sites)
        if parts[0] == "sites" and parts[2:] == ["drives"]:
            if parts[1] == self.forbidden_site:
                return self._forbidden("Access denied")
            return page(self.drives[parts[1]])
        if parts[0] == "drives" and parts[2:] == ["root", "delta"]:
            return page(self.items[parts[1]])
        if parts[0] == "drives" and parts[2] == "items" and parts[4:] == ["permissions"]:
            return page(self.perms[parts[3]])
        if path == "/security/informationProtection/sensitivityLabels":
            return self._forbidden()                     # v1.0 refuses; scanner should try beta
        if path == "/oauth2PermissionGrants":
            return page(self.grants)
        if parts[0] == "servicePrincipals" and len(parts) == 2:
            return Response(200, self.service_principals[parts[1]])
        return Response(404, {"error": {"message": f"mock has no route for {path}"}})


class MockSession:
    """Drop-in for requests.Session: Graph(token, session=MockSession(tenant))."""

    def __init__(self, tenant):
        self.tenant = tenant
        self.headers = {}

    def get(self, url, params=None, headers=None, timeout=None):
        assert self.headers.get("Authorization", "").startswith("Bearer "), "no token sent"
        return self.tenant.get(url, params=params, headers=headers, timeout=timeout)
