"""Minimal read-only client for the Tenable One Inventory API.

Only search endpoints are allowed. Searching changes nothing in Tenable.
Keys come from TENABLE_ACCESS_KEY / TENABLE_SECRET_KEY environment variables.
"""
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_PATHS = {
    "/api/v1/t1/inventory/findings/search",
    "/api/v1/t1/inventory/assets/search",
}
PAGE = 10000


class TenableError(RuntimeError):
    pass


class TenableClient:
    def __init__(self, access_key=None, secret_key=None, base_url=None):
        self.ak = access_key or os.environ.get("TENABLE_ACCESS_KEY", "").strip()
        self.sk = secret_key or os.environ.get("TENABLE_SECRET_KEY", "").strip()
        self.base = (base_url or os.environ.get("TENABLE_BASE_URL")
                     or "https://cloud.tenable.com").rstrip("/")
        if not self.ak or not self.sk:
            raise TenableError("Set TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY "
                               "in the environment (keys are never read from files).")
        if not self.base.startswith("https://"):
            raise TenableError("TENABLE_BASE_URL must use https://")

    def _post(self, path, params, body, retries=3):
        if path not in ALLOWED_PATHS:
            raise TenableError(f"refusing non-search path {path}")
        url = self.base + path + "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(
            url, data=json.dumps(body).encode(), method="POST",
            headers={
                "X-ApiKeys": f"accessKey={self.ak};secretKey={self.sk}",
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "pki-readiness-agent/1.0",
            })
        for attempt in range(retries):
            try:
                with urllib.request.urlopen(req, timeout=180) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < retries - 1:
                    time.sleep(5 * (attempt + 1))
                    continue
                msg = {401: "invalid API keys",
                       403: "key lacks EXPOSURE_MANAGEMENT.INVENTORY.INVENTORY.READ"}.get(e.code, "")
                raise TenableError(f"HTTP {e.code} {msg}: {e.read().decode(errors='replace')[:300]}")
            except urllib.error.URLError as e:
                raise TenableError(f"cannot reach {self.base}: {e.reason}")

    def findings_by_plugin(self, plugin_id, extra):
        """All findings for one Nessus plugin ID, paged."""
        out, offset = [], 0
        body = {"query": {"mode": "simple", "text": ""},
                "filters": [{"property": "finding_detection_id", "operator": "=",
                             "value": [f"NESSUS:{plugin_id}"]}]}
        while True:
            r = self._post("/api/v1/t1/inventory/findings/search",
                           {"limit": PAGE, "offset": offset, "sort": "finding_id:asc",
                            "extra_properties": extra}, body)
            data = r.get("data", [])
            out.extend(data)
            total = r.get("pagination", {}).get("total", 0)
            offset += len(data)
            if not data or offset >= total:
                return out
