"""Threat intelligence API integrations (VirusTotal v3 and URLScan.io).

Strictly enforces:
- Explicit analyst approval before sending external lookups or submissions
- Request timeouts and HTTP error / rate-limit handling
- Graceful offline/demo fallback when API keys are absent
- Zero fabrication of threat intelligence results
- Never exposes API keys in logs, responses, or reports
"""

from __future__ import annotations

import base64
from typing import Any

import requests

PLACEHOLDER_KEYS = frozenset(
    {"", "your_virustotal_api_key", "your_urlscan_api_key", "changeme", "none"}
)


def _is_valid_key(key: str | None) -> bool:
    """Return True if an API key is configured and not a placeholder."""
    if not key:
        return False
    return key.strip().lower() not in PLACEHOLDER_KEYS


def _vt_url_id(url: str) -> str:
    """Encode a URL into VirusTotal v3 base64url identifier without padding."""
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


class ThreatIntelClient:
    """Client for VirusTotal v3 and URLScan.io lookups with safe error handling."""

    VT_BASE = "https://www.virustotal.com/api/v3"
    URLSCAN_BASE = "https://urlscan.io/api/v1"

    def __init__(
        self,
        vt_api_key: str = "",
        urlscan_api_key: str = "",
        timeout: int = 10,
        session: requests.Session | None = None,
    ) -> None:
        self.vt_api_key = vt_api_key.strip() if _is_valid_key(vt_api_key) else ""
        self.urlscan_api_key = urlscan_api_key.strip() if _is_valid_key(urlscan_api_key) else ""
        self.timeout = timeout
        self.session = session or requests.Session()

    @property
    def vt_configured(self) -> bool:
        return bool(self.vt_api_key)

    @property
    def urlscan_configured(self) -> bool:
        return bool(self.urlscan_api_key)

    def _safe_get(
        self,
        url: str,
        headers: dict[str, str],
        params: dict[str, str] | None = None,
    ) -> tuple[str, dict[str, Any] | None, str]:
        """Execute a GET request with timeout, rate-limit, and HTTP error handling."""
        try:
            resp = self.session.get(url, headers=headers, params=params, timeout=self.timeout)
        except requests.Timeout:
            return "timeout", None, f"Request timed out after {self.timeout}s."
        except requests.RequestException as exc:
            return "error", None, f"Network request error: {exc.__class__.__name__}"

        if resp.status_code == 200:
            try:
                return "ok", resp.json(), "Lookup succeeded."
            except ValueError:
                return "error", None, "Invalid JSON payload returned by API."
        if resp.status_code == 404:
            return "not_found", None, "Indicator not found in intelligence database."
        if resp.status_code == 429:
            return "rate_limited", None, "API rate limit exceeded (HTTP 429)."
        if resp.status_code in {401, 403}:
            return "auth_error", None, f"API authentication failed (HTTP {resp.status_code})."
        return "error", None, f"Unexpected API status HTTP {resp.status_code}."

    def _vt_lookup(
        self,
        indicator_type: str,
        indicator: str,
        endpoint: str,
        include_reputation: bool = False,
    ) -> dict[str, Any]:
        """Shared helper for VirusTotal v3 passive GET lookups."""
        base_result: dict[str, Any] = {
            "provider": "virustotal",
            "indicator_type": indicator_type,
            "indicator": indicator,
            "status": "not_configured",
            "message": "VT_API_KEY not configured; offline mode.",
            "stats": None,
        }
        if include_reputation:
            base_result["reputation"] = None

        if not self.vt_configured:
            return base_result

        status, data, msg = self._safe_get(
            f"{self.VT_BASE}/{endpoint}",
            headers={"x-apikey": self.vt_api_key},
        )
        base_result["status"] = status
        base_result["message"] = msg
        if status == "ok" and data:
            attrs = data.get("data", {}).get("attributes", {})
            base_result["stats"] = attrs.get("last_analysis_stats", {})
            if include_reputation:
                base_result["reputation"] = attrs.get("reputation")
        return base_result

    def vt_lookup_file_hash(self, sha256: str) -> dict[str, Any]:
        """Query VirusTotal v3 for a SHA-256 file hash reputation."""
        return self._vt_lookup("sha256", sha256, f"files/{sha256}")

    def vt_lookup_url(self, target_url: str) -> dict[str, Any]:
        """Query VirusTotal v3 for an existing URL analysis report (does not auto-submit)."""
        url_id = _vt_url_id(target_url)
        return self._vt_lookup("url", target_url, f"urls/{url_id}")

    def vt_lookup_domain(self, domain: str) -> dict[str, Any]:
        """Query VirusTotal v3 for domain reputation and detection stats."""
        return self._vt_lookup("domain", domain, f"domains/{domain}", include_reputation=True)

    def urlscan_search_url(self, target_url: str) -> dict[str, Any]:
        """Search existing URLScan.io scan records without submitting private URLs."""
        if not self.urlscan_configured:
            return {
                "provider": "urlscan",
                "indicator_type": "url",
                "indicator": target_url,
                "status": "not_configured",
                "message": "URLSCAN_API_KEY not configured; offline mode.",
                "malicious": None,
                "scan_url": None,
            }

        escaped_url = target_url.replace("\\", "\\\\").replace('"', '\\"')
        status, data, msg = self._safe_get(
            f"{self.URLSCAN_BASE}/search/",
            headers={"API-Key": self.urlscan_api_key},
            params={"q": f'page.url:"{escaped_url}"', "size": "1"},
        )
        malicious = None
        scan_url = None
        if status == "ok" and data:
            results = data.get("results", [])
            if results:
                first = results[0]
                scan_url = first.get("result")
                verdicts = first.get("verdicts", {}).get("overall", {})
                malicious = verdicts.get("malicious")
            else:
                status = "not_found"
                msg = "No prior URLScan.io record found."

        return {
            "provider": "urlscan",
            "indicator_type": "url",
            "indicator": target_url,
            "status": status,
            "message": msg,
            "malicious": malicious,
            "scan_url": scan_url,
        }

    def urlscan_submit_url(self, target_url: str, allow_submission: bool = False) -> dict[str, Any]:
        """Submit a URL to URLScan.io ONLY when explicitly approved by the analyst."""
        if not allow_submission:
            return {
                "provider": "urlscan",
                "indicator_type": "url",
                "indicator": target_url,
                "status": "blocked_requires_approval",
                "message": "Active URL submission skipped (explicit analyst approval required).",
                "scan_url": None,
            }
        if not self.urlscan_configured:
            return {
                "provider": "urlscan",
                "indicator_type": "url",
                "indicator": target_url,
                "status": "not_configured",
                "message": "URLSCAN_API_KEY not configured; offline mode.",
                "scan_url": None,
            }

        try:
            resp = self.session.post(
                f"{self.URLSCAN_BASE}/scan/",
                headers={"API-Key": self.urlscan_api_key, "Content-Type": "application/json"},
                json={"url": target_url, "visibility": "private"},
                timeout=self.timeout,
            )
        except requests.Timeout:
            return {
                "provider": "urlscan",
                "indicator_type": "url",
                "indicator": target_url,
                "status": "timeout",
                "message": f"Submission timed out after {self.timeout}s.",
                "scan_url": None,
            }
        except requests.RequestException as exc:
            return {
                "provider": "urlscan",
                "indicator_type": "url",
                "indicator": target_url,
                "status": "error",
                "message": f"Submission error: {exc.__class__.__name__}",
                "scan_url": None,
            }

        if resp.status_code in {200, 201}:
            payload = resp.json()
            return {
                "provider": "urlscan",
                "indicator_type": "url",
                "indicator": target_url,
                "status": "submitted",
                "message": "Submitted private scan to URLScan.io.",
                "scan_url": payload.get("result"),
            }
        if resp.status_code == 429:
            return {
                "provider": "urlscan",
                "indicator_type": "url",
                "indicator": target_url,
                "status": "rate_limited",
                "message": "URLScan.io rate limit exceeded (HTTP 429).",
                "scan_url": None,
            }
        return {
            "provider": "urlscan",
            "indicator_type": "url",
            "indicator": target_url,
            "status": "error",
            "message": f"Unexpected URLScan status HTTP {resp.status_code}.",
            "scan_url": None,
        }

    def enrich_investigation(
        self,
        urls: list[str],
        domains: list[str],
        hashes: list[str],
        allow_external_lookup: bool = False,
        allow_urlscan_submission: bool = False,
    ) -> dict[str, Any]:
        """Run threat intelligence enrichment respecting offline mode and analyst approval."""
        if not allow_external_lookup:
            return {
                "mode": "offline",
                "analyst_approved": False,
                "vt_configured": self.vt_configured,
                "urlscan_configured": self.urlscan_configured,
                "vt_status": "skipped_requires_analyst_approval",
                "urlscan_status": "skipped_requires_analyst_approval",
                "url_results": [],
                "domain_results": [],
                "hash_results": [],
                "urlscan_results": [],
                "notes": [
                    "External threat intelligence lookups were not sent (offline mode / awaiting explicit analyst approval)."
                ],
            }

        hash_results = [self.vt_lookup_file_hash(h) for h in hashes[:10]]
        url_results = [self.vt_lookup_url(u) for u in urls[:10]]
        domain_results = [self.vt_lookup_domain(d) for d in domains[:10]]

        urlscan_results: list[dict[str, Any]] = []
        for u in urls[:5]:
            search_res = self.urlscan_search_url(u)
            if search_res["status"] == "not_found" and allow_urlscan_submission:
                search_res = self.urlscan_submit_url(u, allow_submission=True)
            urlscan_results.append(search_res)

        vt_status = "configured" if self.vt_configured else "not_configured"
        urlscan_status = "configured" if self.urlscan_configured else "not_configured"

        notes: list[str] = []
        if not self.vt_configured:
            notes.append("VirusTotal API key not configured; VT lookups skipped.")
        if not self.urlscan_configured:
            notes.append("URLScan.io API key not configured; URLScan lookups skipped.")

        return {
            "mode": "online" if (self.vt_configured or self.urlscan_configured) else "offline",
            "analyst_approved": True,
            "vt_configured": self.vt_configured,
            "urlscan_configured": self.urlscan_configured,
            "vt_status": vt_status,
            "urlscan_status": urlscan_status,
            "url_results": url_results,
            "domain_results": domain_results,
            "hash_results": hash_results,
            "urlscan_results": urlscan_results,
            "notes": notes,
        }
