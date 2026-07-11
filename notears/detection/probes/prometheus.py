from __future__ import annotations

from typing import Any

import httpx


class PrometheusProbe:
    def __init__(self, base_url: str, timeout: float = 15.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _client(self) -> httpx.Client:
        return httpx.Client(base_url=self.base_url, timeout=self.timeout)

    def query(self, promql: str) -> list[dict[str, Any]]:
        with self._client() as client:
            resp = client.get("/api/v1/query", params={"query": promql})
            resp.raise_for_status()
            payload = resp.json()
        if payload.get("status") != "success":
            raise RuntimeError(f"Prometheus query failed: {payload}")
        return payload.get("data", {}).get("result", [])

    def query_value(self, promql: str) -> float | None:
        results = self.query(promql)
        if not results:
            return None
        # vector result: value = [timestamp, "string"]
        try:
            return float(results[0]["value"][1])
        except (KeyError, IndexError, TypeError, ValueError):
            return None

    def has_series(self, promql: str) -> bool:
        return len(self.query(promql)) > 0

    def health(self) -> bool:
        try:
            with self._client() as client:
                resp = client.get("/-/healthy")
                return resp.status_code == 200
        except httpx.HTTPError:
            return False
