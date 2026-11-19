"""Minimal read-only Microsoft Graph client. GET requests only, by design."""

import time

import requests

GRAPH = "https://graph.microsoft.com/v1.0"
BETA = "https://graph.microsoft.com/beta"


class GraphError(Exception):
    def __init__(self, status, message, path):
        super().__init__(f"{status} on {path}: {message}")
        self.status = status
        self.path = path


class Graph:
    """Wraps an access token. Only `get` and `pages` exist: the scanner never writes."""

    def __init__(self, token, session=None, retries=4):
        self.session = session or requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {token}"})
        self.retries = retries

    def _url(self, path):
        return path if path.startswith("https://") else GRAPH + path

    def get(self, path, params=None, headers=None):
        url = self._url(path)
        for attempt in range(self.retries):
            r = self.session.get(url, params=params, headers=headers or {}, timeout=60)
            if r.status_code in (429, 503, 504) and attempt < self.retries - 1:
                time.sleep(float(r.headers.get("Retry-After", 5 * (attempt + 1))))
                continue
            if r.status_code >= 400:
                try:
                    message = r.json().get("error", {}).get("message", r.text[:200])
                except ValueError:
                    message = r.text[:200]
                raise GraphError(r.status_code, message, path)
            return r.json()
        raise GraphError(429, "throttled", path)

    def pages(self, path, params=None, headers=None, limit=None):
        """Yield items across @odata.nextLink pages, up to `limit` items."""
        data = self.get(path, params=params, headers=headers)
        count = 0
        while True:
            for item in data.get("value", []):
                yield item
                count += 1
                if limit is not None and count >= limit:
                    return
            nxt = data.get("@odata.nextLink")
            if not nxt:
                return
            data = self.get(nxt, headers=headers)
