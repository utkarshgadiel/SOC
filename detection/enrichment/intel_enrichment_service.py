"""
Intel Enrichment Service for the Gadiel SOC Bhakti layer.

``IntelEnrichmentService`` is Phase 1 step 3.  It accepts a correlated
``Incident`` and enriches it with:

1. MITRE ATT&CK technique mapping    (``MitreMapper``)
2. IOC reputation lookups             (``VirusTotalClient`` — v1 only)
3. Risk scoring                       (``RiskScoringEngine``)

All three branches run concurrently via ``asyncio.gather``.  If one or more
branches fail, ``EnrichmentPartialFailureError`` is raised with a record of
which branches succeeded so callers can decide whether a partially-enriched
Incident is acceptable.

OTX support is deferred to v2.  ``IntelSource.OTX`` is enumerated in
``schemas/enums.py`` but no ``OtxClient`` is instantiated here.

Error contract (API_SPEC.md):
    ``EnrichmentPartialFailureError`` — one or more branches failed.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from detection.enrichment.mitre_mapper import MitreMapper
from detection.enrichment.risk_scoring_engine import RiskScoringEngine
from detection.enrichment.virustotal_client import VirusTotalClient
from detection.repositories.incident_repository import IncidentRepository
from schemas.enums import IocType
from schemas.incident import Incident, IocReputationResult, MitreTechnique, RiskScore

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Typed exception
# ---------------------------------------------------------------------------


class EnrichmentPartialFailureError(Exception):
    """Raised when one or more enrichment branches fail.

    Attributes:
        incident_id: UUID of the Incident being enriched.
        succeeded_branches: Names of branches that completed successfully.
        failed_branches: Mapping of branch name → exception.
    """

    def __init__(
        self,
        message: str,
        incident_id,
        succeeded_branches: list[str],
        failed_branches: dict[str, Exception],
    ) -> None:
        super().__init__(message)
        self.incident_id = incident_id
        self.succeeded_branches = succeeded_branches
        self.failed_branches = failed_branches


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class IntelEnrichmentService:
    """Enriches a correlated Incident with MITRE, IOC reputation, and risk data.

    Args:
        mitre_mapper: Maps Incident alert tags to ATT&CK techniques.
        virustotal_client: Looks up IOC reputation via VirusTotal API.
        risk_scoring_engine: Computes a composite risk score.
        incident_repository: Persists the enriched Incident.
    """

    def __init__(
        self,
        mitre_mapper: MitreMapper,
        virustotal_client: VirusTotalClient,
        risk_scoring_engine: RiskScoringEngine,
        incident_repository: IncidentRepository,
    ) -> None:
        self._mitre = mitre_mapper
        self._vt = virustotal_client
        self._risk = risk_scoring_engine
        self._repo = incident_repository

    async def enrich(self, incident: Incident) -> Incident:
        """Run all enrichment branches concurrently and update the Incident.

        Args:
            incident: A correlated Incident not yet enriched.

        Returns:
            The same Incident with ``mitre_techniques``, ``ioc_results``,
            ``risk_score``, ``risk_level``, and ``enriched_at`` populated.

        Raises:
            EnrichmentPartialFailureError: One or more branches failed.
        """
        log_ctx = {"incident_id": str(incident.incident_id)}
        logger.info("Starting enrichment.", extra=log_ctx)

        # Run MITRE mapping and IOC lookups concurrently.
        mitre_task = asyncio.create_task(self._run_mitre(incident))
        ioc_task = asyncio.create_task(self._run_ioc_lookups(incident))

        mitre_result: list[MitreTechnique] | Exception
        ioc_result: list[IocReputationResult] | Exception

        mitre_result, ioc_result = await asyncio.gather(
            mitre_task, ioc_task, return_exceptions=True
        )

        succeeded: list[str] = []
        failed: dict[str, Exception] = {}

        mitre_techniques: list[MitreTechnique] = []
        ioc_results: list[IocReputationResult] = []

        if isinstance(mitre_result, Exception):
            failed["mitre_mapping"] = mitre_result
            logger.error(
                "MITRE mapping branch failed.",
                extra={**log_ctx, "error": str(mitre_result)},
                exc_info=mitre_result,
            )
        else:
            succeeded.append("mitre_mapping")
            mitre_techniques = mitre_result

        if isinstance(ioc_result, Exception):
            failed["ioc_reputation"] = ioc_result
            logger.error(
                "IOC reputation branch failed.",
                extra={**log_ctx, "error": str(ioc_result)},
                exc_info=ioc_result,
            )
        else:
            succeeded.append("ioc_reputation")
            ioc_results = ioc_result

        # Risk scoring depends on both MITRE and IOC results — run after gather.
        risk_score: RiskScore | None = None
        try:
            risk_score = await self._risk.score(
                incident=incident,
                mitre=mitre_techniques,
                intel=ioc_results,
            )
            succeeded.append("risk_scoring")
        except Exception as exc:
            failed["risk_scoring"] = exc
            logger.error(
                "Risk scoring branch failed.",
                extra={**log_ctx, "error": str(exc)},
                exc_info=True,
            )

        if failed:
            raise EnrichmentPartialFailureError(
                message=(
                    f"Enrichment for incident {incident.incident_id} partially failed. "
                    f"Failed branches: {list(failed.keys())}. "
                    f"Succeeded: {succeeded}."
                ),
                incident_id=incident.incident_id,
                succeeded_branches=succeeded,
                failed_branches=failed,
            )

        now = datetime.now(tz=timezone.utc)
        enriched = incident.model_copy(
            update={
                "mitre_techniques": mitre_techniques,
                "ioc_results": ioc_results,
                "risk_score": risk_score,
                "risk_level": risk_score.level if risk_score else None,
                "enriched_at": now,
                "updated_at": now,
            }
        )

        enriched = await self._repo.update(enriched)

        logger.info(
            "Enrichment complete.",
            extra={
                **log_ctx,
                "mitre_count": len(mitre_techniques),
                "ioc_count": len(ioc_results),
                "risk_level": enriched.risk_level.value if enriched.risk_level else None,
            },
        )
        return enriched

    # ------------------------------------------------------------------
    # Branch helpers
    # ------------------------------------------------------------------

    async def _run_mitre(self, incident: Incident) -> list[MitreTechnique]:
        """Run MITRE technique mapping branch."""
        return await self._mitre.map_techniques(incident)

    async def _run_ioc_lookups(self, incident: Incident) -> list[IocReputationResult]:
        """Run IOC reputation lookups for all observables on the Incident."""
        tasks = []

        for ip in incident.source_ips:
            tasks.append(
                asyncio.create_task(
                    self._vt.lookup_ioc(ioc_value=ip, ioc_type=IocType.IP)
                )
            )
        for domain in incident.domains:
            tasks.append(
                asyncio.create_task(
                    self._vt.lookup_ioc(ioc_value=domain, ioc_type=IocType.DOMAIN)
                )
            )
        for hash_val in incident.file_hashes:
            tasks.append(
                asyncio.create_task(
                    self._vt.lookup_ioc(ioc_value=hash_val, ioc_type=IocType.HASH)
                )
            )

        if not tasks:
            logger.debug(
                "No IOCs to look up for incident.",
                extra={"incident_id": str(incident.incident_id)},
            )
            return []

        results = await asyncio.gather(*tasks, return_exceptions=True)
        ioc_results: list[IocReputationResult] = []
        for r in results:
            if isinstance(r, Exception):
                logger.warning(
                    "Individual IOC lookup failed; skipping.",
                    extra={"error": str(r)},
                )
            else:
                ioc_results.append(r)

        return ioc_results
