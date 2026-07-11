from __future__ import annotations

from typing import Any

import httpx


class AlertmanagerProbe:
    """Query Alertmanager v2 API for firing alerts."""

    def __init__(self, base_url: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _client(self) -> httpx.Client:
        return httpx.Client(base_url=self.base_url, timeout=self.timeout)

    def list_alerts(self, *, active: bool = True, silenced: bool = False) -> list[dict[str, Any]]:
        params = {
            "active": str(active).lower(),
            "silenced": str(silenced).lower(),
            "inhibited": "false",
        }
        with self._client() as client:
            # Prefer v2; fall back to Prometheus-style if proxied oddly.
            for path in ("/api/v2/alerts", "/api/v1/alerts"):
                try:
                    resp = client.get(path, params=params)
                    if resp.status_code == 404:
                        continue
                    resp.raise_for_status()
                    data = resp.json()
                    if isinstance(data, list):
                        return data
                    if isinstance(data, dict) and "data" in data:
                        return data["data"] or []
                except httpx.HTTPError:
                    continue
        return []

    def find_alerts(
        self,
        *,
        alertname: str | None = None,
        labels: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        labels = labels or {}
        matches: list[dict[str, Any]] = []
        for alert in self.list_alerts():
            alabels = alert.get("labels") or {}
            if alertname and alabels.get("alertname") != alertname:
                continue
            if any(alabels.get(k) != v for k, v in labels.items()):
                continue
            matches.append(alert)
        return matches

    def health(self) -> bool:
        try:
            with self._client() as client:
                for path in ("/-/healthy", "/api/v2/status"):
                    try:
                        resp = client.get(path)
                        if resp.status_code == 200:
                            return True
                    except httpx.HTTPError:
                        continue
            return False
        except httpx.HTTPError:
            return False
