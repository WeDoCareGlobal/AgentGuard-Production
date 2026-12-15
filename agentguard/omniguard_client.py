"""OmniGuard client for FoundationCentar-Next integration."""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Any

import httpx


class OmniGuardDecision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


@dataclass
class OmniGuardResult:
    decision: OmniGuardDecision
    confidence: float
    signature: str
    latency_ms: float
    tier_latencies: dict[str, float]
    blocked_reason: str | None = None


class OmniGuardClient:
    """Client for OmniGuard gateway (http://localhost:8000/v1)."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: float = 30.0,
    ):
        self.base_url = (base_url or os.environ.get("OMNIGUARD_BASE_URL") or "http://localhost:8000/v1").rstrip("/")
        # Read API key from env; never embed default secrets in code.
        self.api_key = api_key or os.environ.get("OMNIGUARD_API_KEY")
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                headers=httpx.Headers({"X-API-Key": self.api_key or ""}),
                timeout=self.timeout,
            )
        return self._client

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None

    async def inspect(
        self,
        messages: list[dict[str, Any]],
        model: str = "omniguard-2.0",
        metadata: dict[str, Any] | None = None,
    ) -> OmniGuardResult:
        """Send messages to OmniGuard for inspection."""
        if not self.api_key:
            raise RuntimeError("OMNIGUARD_API_KEY must be configured")
        client = await self._get_client()
        payload = {
            "model": model,
            "messages": messages,
            "metadata": metadata or {},
        }
        try:
            resp = await client.post("chat/completions", json=payload)
            if resp.status_code not in (200, 403):
                raise ValueError("OmniGuard returned unexpected HTTP status")
            decision_header = resp.headers.get("X-Governance-Decision", "BLOCK")
            if resp.status_code == 200 and decision_header not in ("ALLOW", "BLOCK"):
                raise ValueError("OmniGuard returned invalid governance decision")
            if resp.status_code == 403 and decision_header == "ALLOW":
                raise ValueError("OmniGuard returned contradictory status and decision")
            decision = OmniGuardDecision(decision_header)
            response_data = resp.json()
            blocked_reason = (
                response_data.get("block_reason")
                or response_data.get("error")
                or response_data.get("detail")
            ) if decision == OmniGuardDecision.BLOCK else None
            return OmniGuardResult(
                decision=decision,
                confidence=float(resp.headers.get("X-Governance-Confidence", "0.0")),
                signature=resp.headers.get("X-Governance-Signature", ""),
                latency_ms=float(resp.headers.get("X-Inspection-Latency-Ms", "0.0")),
                tier_latencies={
                    "tier0": float(resp.headers.get("X-Tier0-Latency-Ms", "0.0")),
                    "tier1": float(resp.headers.get("X-Tier1-Latency-Ms", "0.0")),
                    "tier2": float(resp.headers.get("X-Tier2-Latency-Ms", "0.0")),
                    "tier3": float(resp.headers.get("X-Tier3-Latency-Ms", "0.0")),
                },
                blocked_reason=blocked_reason,
            )
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 403:
                return OmniGuardResult(
                    decision=OmniGuardDecision.BLOCK,
                    confidence=1.0,
                    signature="",
                    latency_ms=0.0,
                    tier_latencies={},
                    blocked_reason=e.response.text,
                )
            raise

    async def health_check(self) -> bool:
        """Check if OmniGuard gateway is healthy."""
        health_client = None
        try:
            base = self.base_url.rstrip("/")
            health_base = base.removesuffix("/v1")
            health_client = httpx.AsyncClient(base_url=health_base, timeout=self.timeout)
            resp = await health_client.get("/healthz")
            return resp.status_code == 200 and resp.json().get("status") == "healthy"
        except (httpx.HTTPError, ValueError):
            return False
        finally:
            if health_client is not None:
                await health_client.aclose()


# Singleton instance
_omniguard_client: OmniGuardClient | None = None
_omniguard_lock = threading.Lock()


def get_omniguard_client() -> OmniGuardClient:
    """Thread-safe lazy singleton for the OmniGuard client."""
    global _omniguard_client
    if _omniguard_client is None:
        with _omniguard_lock:
            if _omniguard_client is None:
                _omniguard_client = OmniGuardClient()
    return _omniguard_client


async def close_omniguard_client() -> None:
    global _omniguard_client
    if _omniguard_client:
        await _omniguard_client.close()
        _omniguard_client = None
