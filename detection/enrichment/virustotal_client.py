"""
VirusTotal Client for the Gadiel SOC Bhakti layer.

Wraps the VirusTotal v3 API for IP, domain, file hash, and URL reputation
lookups.  Cache-first: checks ``ioc_reputation_cache`` before making an
external API call.  Writes results back to cache with a configurable TTL.

v1 only — OTX support is deferred.

Environment variables:
    GADIEL_VT_API_KEY               VirusTotal API key (required).
    GADIEL_VT_CACHE_TTL_HOURS       Cache TTL in hours (default: 24).
    GADIEL_VT_MALICIOUS_THRESHOLD   Fraction of engines for is_malicious
                                    verdict (default: 0.10).
    GADIEL_VT_REQUEST_TIMEOUT_SECS  HTTP timeout per request (default: 15).

Error contract:
    ``VirusTotalClientError`` — API call failed after retries.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import and_, select

from detection.models.db import get_db_session
from detection.models.orm import IocReputationCacheORM
from schemas.enums import IocType
from schemas.incident import IocReputationResult

logger = logging.getLogger(__name__)

_VT_BASE = "https://www.virustotal.com/api/v3"


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class VirusTotalClientError(Exception):
    """Raised when the VirusTotal API call fails.

    Attributes:
        ioc_value: The IOC that triggered the failure.
        ioc_type: Category of the IOC.
        status_code: HTTP status code if available; ``None`` for network errors.
    """

    def __init__(
        self,
        message: str,
        ioc_value: str,
        ioc_type: IocType,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.ioc_value = ioc_value
        self.ioc_type = ioc_type
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def _require_api_key() -> str:
    key = os.environ.get("GADIEL_VT_API_KEY", "").strip()
    if not key:
        raise EnvironmentError(
            "GADIEL_VT_API_KEY is not set. "
            "VirusTotal lookups cannot proceed without an API key."
        )
    return key


def _cache_ttl_hours() -> int:
    raw = os.environ.get("GADIEL_VT_CACHE_TTL_HOURS", "24").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 24


def _malicious_threshold() -> float:
    raw = os.environ.get("GADIEL_VT_MALICIOUS_THRESHOLD", "0.10").strip()
    try:
        val = float(raw)
        return max(0.0, min(1.0, val))
    except ValueError:
        return 0.10


def _request_timeout() -> int:
    raw = os.environ.get("GADIEL_VT_REQUEST_TIMEOUT_SECS", "15").strip()
    try:
        return max(1, int(raw))
    except ValueError:
        return 15


# ---------------------------------------------------------------------------
# Endpoint mapping
# ---------------------------------------------------------------------------

_ENDPOINT_MAP: dict[IocType, str] = {
    IocType.IP: "/ip_addresses/{value}",
    IocType.DOMAIN: "/domains/{value}",
    IocType.HASH: "/files/{value}",
    IocType.URL: "/urls/{value}",
}


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class VirusTotalClient:
    """Async VirusTotal v3 reputation client with cache-first lookup.

    Instantiated once per application lifetime (singleton in DI container).
    Uses a shared ``httpx.AsyncClient`` for connection pooling.
    """

    def __init__(self) -> None:
        self._api_key: str = _require_api_key()
        self._cache_ttl_hours: int = _cache_ttl_hours()
        self._malicious_threshold: float = _malicious_threshold()
        self._timeout: int = _request_timeout()
        self._http: httpx.AsyncClient = httpx.AsyncClient(
            base_url=_VT_BASE,
            headers={"x-apikey": self._api_key},
            timeout=self._timeout,
        )

    async def lookup_ioc(
        self, ioc_value: str, ioc_type: IocType
    ) -> IocReputationResult:
        """Look up IOC reputation, checking cache before calling VirusTotal.

        Args:
            ioc_value: The indicator string to look up.
            ioc_type: Category of the indicator.

        Returns:
            An ``IocReputationResult`` from cache or fresh from VirusTotal.

        Raises:
            VirusTotalClientError: The API call failed.
        """
        log_ctx = {"ioc_value": ioc_value, "ioc_type": ioc_type.value}

        cached = await self._get_cached(ioc_value, ioc_type)
        if cached is not None:
            logger.debug("IOC reputation cache hit.", extra=log_ctx)
            return cached

        logger.debug("IOC reputation cache miss; calling VirusTotal API.", extra=log_ctx)
        result = await self._call_api(ioc_value, ioc_type)
        await self._write_cache(result)
        return result

    async def aclose(self) -> None:
        """Close the underlying HTTP client.  Call during app shutdown."""
        await self._http.aclose()

    # ------------------------------------------------------------------
    # Cache helpers
    # ------------------------------------------------------------------

    async def _get_cached(
        self, ioc_value: str, ioc_type: IocType
    ) -> IocReputationResult | None:
        """Return a cached result if one exists and has not expired."""
        now = datetime.now(tz=timezone.utc)
        async with get_db_session() as session:
            result = await session.execute(
                select(IocReputationCacheORM).where(
                    and_(
                        IocReputationCacheORM.ioc_value == ioc_value,
                        IocReputationCacheORM.ioc_type == ioc_type.value,
                        IocReputationCacheORM.source == "virustotal",
                        IocReputationCacheORM.expires_at > now,
                    )
                )
            )
            row: IocReputationCacheORM | None = result.scalar_one_or_none()

        if row is None:
            return None

        return IocReputationResult(
            ioc_value=row.ioc_value,
            ioc_type=IocType(row.ioc_type),
            source=row.source,
            malicious_votes=row.malicious_votes,
            total_votes=row.total_votes,
            malicious_ratio=row.malicious_ratio,
            is_malicious=row.is_malicious,
            threat_labels=row.threat_labels or [],
            fetched_at=row.fetched_at,
            cached=True,
            raw_response=row.raw_response or {},
        )

    async def _write_cache(self, result: IocReputationResult) -> None:
        """Persist a fresh IOC reputation result to the cache table."""
        now = datetime.now(tz=timezone.utc)
        expires_at = now + timedelta(hours=self._cache_ttl_hours)

        async with get_db_session() as session:
            # Upsert: delete existing row then insert fresh one.
            existing = await session.execute(
                select(IocReputationCacheORM).where(
                    and_(
                        IocReputationCacheORM.ioc_value == result.ioc_value,
                        IocReputationCacheORM.ioc_type == result.ioc_type.value,
                        IocReputationCacheORM.source == result.source,
                    )
                )
            )
            existing_row = existing.scalar_one_or_none()
            if existing_row is not None:
                await session.delete(existing_row)

            session.add(
                IocReputationCacheORM(
                    ioc_value=result.ioc_value,
                    ioc_type=result.ioc_type.value,
                    source=result.source,
                    is_malicious=result.is_malicious,
                    malicious_votes=result.malicious_votes,
                    total_votes=result.total_votes,
                    malicious_ratio=result.malicious_ratio,
                    threat_labels=result.threat_labels,
                    raw_response=result.raw_response,
                    fetched_at=result.fetched_at,
                    expires_at=expires_at,
                )
            )

    # ------------------------------------------------------------------
    # API call
    # ------------------------------------------------------------------

    async def _call_api(
        self, ioc_value: str, ioc_type: IocType
    ) -> IocReputationResult:
        """Make a live VirusTotal v3 API call and parse the response.

        Args:
            ioc_value: Indicator string.
            ioc_type: Indicator category.

        Returns:
            A freshly-fetched ``IocReputationResult``.

        Raises:
            VirusTotalClientError: HTTP error or unexpected response shape.
        """
        endpoint_template = _ENDPOINT_MAP.get(ioc_type)
        if endpoint_template is None:
            raise VirusTotalClientError(
                message=f"No VirusTotal endpoint for ioc_type={ioc_type.value}.",
                ioc_value=ioc_value,
                ioc_type=ioc_type,
            )

        url = endpoint_template.format(value=ioc_value)

        try:
            response = await self._http.get(url)
        except httpx.RequestError as exc:
            raise VirusTotalClientError(
                message=f"Network error calling VirusTotal for {ioc_value}: {exc}",
                ioc_value=ioc_value,
                ioc_type=ioc_type,
            ) from exc

        if response.status_code == 404:
            # Unknown IOC — treat as not malicious with zero votes.
            return self._build_unknown_result(ioc_value, ioc_type)

        if response.status_code != 200:
            raise VirusTotalClientError(
                message=(
                    f"VirusTotal API returned HTTP {response.status_code} "
                    f"for {ioc_type.value}={ioc_value}."
                ),
                ioc_value=ioc_value,
                ioc_type=ioc_type,
                status_code=response.status_code,
            )

        try:
            payload: dict = response.json()
        except Exception as exc:
            raise VirusTotalClientError(
                message=f"VirusTotal response was not valid JSON for {ioc_value}: {exc}",
                ioc_value=ioc_value,
                ioc_type=ioc_type,
            ) from exc

        return self._parse_response(ioc_value, ioc_type, payload)

    def _parse_response(
        self, ioc_value: str, ioc_type: IocType, payload: dict
    ) -> IocReputationResult:
        """Parse a VirusTotal v3 API response into an ``IocReputationResult``.

        Args:
            ioc_value: The queried indicator.
            ioc_type: The indicator category.
            payload: The raw JSON response dict.

        Returns:
            A populated ``IocReputationResult``.
        """
        now = datetime.now(tz=timezone.utc)
        attributes: dict = payload.get("data", {}).get("attributes", {})
        last_analysis: dict = attributes.get("last_analysis_stats", {})

        malicious_votes: int = last_analysis.get("malicious", 0)
        suspicious_votes: int = last_analysis.get("suspicious", 0)
        total_votes: int = sum(last_analysis.values()) if last_analysis else 0

        # Include suspicious votes in the numerator for a conservative verdict.
        effective_malicious = malicious_votes + suspicious_votes
        ratio: float | None = (
            round(effective_malicious / total_votes, 4) if total_votes > 0 else None
        )
        is_malicious: bool = (ratio or 0.0) >= self._malicious_threshold

        # Extract threat category labels from last_analysis_results.
        analysis_results: dict = attributes.get("last_analysis_results", {})
        threat_labels: list[str] = []
        seen_labels: set[str] = set()
        for engine_result in analysis_results.values():
            category = engine_result.get("category", "")
            result_label = engine_result.get("result", "")
            if category in ("malicious", "suspicious") and result_label:
                label = result_label.lower().strip()
                if label and label not in seen_labels:
                    seen_labels.add(label)
                    threat_labels.append(label)

        return IocReputationResult(
            ioc_value=ioc_value,
            ioc_type=ioc_type,
            source="virustotal",
            malicious_votes=effective_malicious,
            total_votes=total_votes,
            malicious_ratio=ratio,
            is_malicious=is_malicious,
            threat_labels=threat_labels,
            fetched_at=now,
            cached=False,
            raw_response=payload,
        )

    def _build_unknown_result(
        self, ioc_value: str, ioc_type: IocType
    ) -> IocReputationResult:
        """Return a neutral result for IOCs unknown to VirusTotal."""
        return IocReputationResult(
            ioc_value=ioc_value,
            ioc_type=ioc_type,
            source="virustotal",
            malicious_votes=0,
            total_votes=0,
            malicious_ratio=None,
            is_malicious=False,
            threat_labels=[],
            fetched_at=datetime.now(tz=timezone.utc),
            cached=False,
            raw_response={},
        )
