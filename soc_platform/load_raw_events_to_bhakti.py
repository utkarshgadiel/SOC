"""Load Anushka's normalized raw output into Bhakti's detection pipeline."""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid5

from dotenv import load_dotenv
from pydantic import AnyHttpUrl, TypeAdapter
from sqlalchemy import delete

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

load_dotenv()

from detection.correlation.correlation_engine import CorrelationEngine
from detection.models.db import async_session_factory, check_connection, engine
from detection.models.orm import (
    AlertORM,
    Base,
    EventORM,
    IncidentORM,
    InvestigationORM,
    SigmaRuleORM,
)
from detection.repositories.incident_repository import IncidentRepository
from detection.services.alert_service import AlertService
from detection.services.detection_pipeline import DetectionPipeline
from detection.services.event_intake_service import EventIntakeService
from detection.sigma.evaluator import SigmaEvaluator
from schemas.enums import EntityType, Severity
from schemas.event import CorrelationHints, Event, FileContext, NetworkContext, ProcessContext, UserContext


LOG_SOURCE_RE = re.compile(r"[^a-z0-9_-]+")
HTTP_URL_ADAPTER = TypeAdapter(AnyHttpUrl)


RULE_LIBRARY: list[dict[str, Any]] = [
    {
        "name": "enterprise_malicious_network_activity",
        "title": "Enterprise Malicious Network Activity",
        "severity": "high",
        "tags": ["attack.command_and_control", "attack.t1071.001"],
        "rule_yaml": """
title: Enterprise Malicious Network Activity
status: experimental
logsource:
  product: enterprise_raw
  category: network
detection:
  selection:
    is_malicious: true
    source_type: network
  condition: selection
""".strip(),
    },
    {
        "name": "enterprise_malicious_identity_activity",
        "title": "Enterprise Malicious Identity Activity",
        "severity": "high",
        "tags": ["attack.credential_access", "attack.t1110"],
        "rule_yaml": """
title: Enterprise Malicious Identity Activity
status: experimental
logsource:
  product: enterprise_raw
  category: authentication
detection:
  selection:
    is_malicious: true
    source_type: identity
  condition: selection
""".strip(),
    },
    {
        "name": "enterprise_malicious_endpoint_activity",
        "title": "Enterprise Malicious Endpoint Activity",
        "severity": "critical",
        "tags": ["attack.execution", "attack.t1059"],
        "rule_yaml": """
title: Enterprise Malicious Endpoint Activity
status: experimental
logsource:
  product: enterprise_raw
  category: process_creation
detection:
  selection:
    is_malicious: true
    source_type: endpoint
  condition: selection
""".strip(),
    },
    {
        "name": "enterprise_malicious_file_activity",
        "title": "Enterprise Malicious File Activity",
        "severity": "critical",
        "tags": ["attack.impact", "attack.t1486"],
        "rule_yaml": """
title: Enterprise Malicious File Activity
status: experimental
logsource:
  product: enterprise_raw
  category: file_event
detection:
  selection:
    is_malicious: true
    source_type: file
  condition: selection
""".strip(),
    },
    {
        "name": "enterprise_malicious_event_fallback",
        "title": "Enterprise Malicious Event Fallback",
        "severity": "medium",
        "tags": ["attack.discovery", "attack.t1087"],
        "rule_yaml": """
title: Enterprise Malicious Event Fallback
status: experimental
logsource:
  product: enterprise_raw
  category: application
detection:
  selection:
    is_malicious: true
  condition: selection
""".strip(),
    },
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input-dir",
        type=Path,
        default=Path("output_raw_enterprise_full"),
        help="Directory containing Anushka normalized NDJSON files.",
    )
    parser.add_argument(
        "--malicious-only",
        action="store_true",
        help="Only ingest records already labeled malicious by Anushka's layer.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional cap on total events to ingest.",
    )
    parser.add_argument(
        "--keep-existing-events",
        action="store_true",
        help="Do not clear existing events/alerts/incidents before loading raw data.",
    )
    return parser


def sanitize_log_source(value: str | None) -> str:
    raw = (value or "enterprise_raw").strip().lower().replace(" ", "_")
    cleaned = LOG_SOURCE_RE.sub("_", raw).strip("_")
    return cleaned[:64] or "enterprise_raw"


def normalize_outcome(value: str | None, *, is_malicious: bool) -> str:
    normalized = (value or "").strip().lower()
    if normalized in {"success", "failure", "unknown"}:
        return normalized
    return "failure" if is_malicious else "success"


def normalize_severity(value: str | None, *, is_malicious: bool) -> Severity:
    normalized = (value or "").strip().lower()
    if normalized in Severity._value2member_map_:
        return Severity(normalized)
    return Severity.MEDIUM if is_malicious else Severity.INFORMATIONAL


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    if not value:
        return datetime.now(UTC)
    text = str(value).strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def parse_optional_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if len(normalized) == 64 and all(ch in "0123456789abcdef" for ch in normalized):
        return normalized
    return None


def parse_event_uuid(value: Any, fallback_seed: str) -> UUID:
    try:
        return UUID(str(value))
    except (TypeError, ValueError):
        return uuid5(NAMESPACE_URL, fallback_seed)


def parse_optional_url(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return str(HTTP_URL_ADAPTER.validate_python(text))
    except Exception:
        return None


def pick_entity(
    *,
    user: str | None,
    host: str | None,
    source_ip: str | None,
    domain: str | None,
    file_hash: str | None,
) -> tuple[EntityType | None, str | None]:
    if user:
        return EntityType.USER, user
    if host:
        return EntityType.HOST, host
    if domain:
        return EntityType.DOMAIN, domain
    if file_hash:
        return EntityType.FILE_HASH, file_hash
    if source_ip:
        return EntityType.SOURCE_IP, source_ip
    return None, None


def build_tags(event_doc: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    labels = event_doc.get("labels") or {}
    source = event_doc.get("source") or {}
    raw_features = event_doc.get("raw_features") or {}

    for candidate in (
        labels.get("family"),
        source.get("type"),
        source.get("product"),
        raw_features.get("mitre_tactic"),
        raw_features.get("mitre_technique"),
    ):
        if isinstance(candidate, str):
            cleaned = candidate.strip().lower().replace(" ", "_")
            if cleaned and cleaned not in tags:
                tags.append(cleaned)
    return tags


def map_normalized_event(event_doc: dict[str, Any]) -> Event:
    raw_features = event_doc.get("raw_features") or {}
    source = event_doc.get("source") or {}
    labels = event_doc.get("labels") or {}
    context = event_doc.get("context") or {}
    event_info = event_doc.get("event") or {}

    timestamp = parse_timestamp(event_doc.get("@timestamp") or raw_features.get("timestamp"))
    is_malicious = bool(labels.get("is_malicious"))

    hostname = raw_features.get("hostname") or context.get("hostname") or raw_features.get("asset_id") or "unknown-host"
    source_ip = raw_features.get("src_ip")
    destination_ip = raw_features.get("dst_ip")
    domain = raw_features.get("domain")
    file_hash = parse_sha256(raw_features.get("file_hash"))
    user_name = raw_features.get("user") or context.get("user")
    process_name = raw_features.get("process_name")
    request_url = parse_optional_url(raw_features.get("url"))

    entity_type, entity_value = pick_entity(
        user=user_name,
        host=hostname,
        source_ip=source_ip,
        domain=domain,
        file_hash=file_hash,
    )

    event_id = parse_event_uuid(
        event_info.get("id") or raw_features.get("event_id"),
        f"{hostname}:{timestamp.isoformat()}:{source_ip}:{destination_ip}:{raw_features.get('message')}",
    )

    extra = {
        "is_malicious": is_malicious,
        "label_family": labels.get("family"),
        "source_type": source.get("type"),
        "source_product": source.get("product"),
        "confidence": (event_doc.get("metrics") or {}).get("confidence"),
        "event_category": event_info.get("category"),
        "event_action": event_info.get("action"),
        "domain": domain,
        "url": request_url,
        "process_name": process_name,
        "file_hash": file_hash,
        "src_ip": source_ip,
        "dst_ip": destination_ip,
        "hostname": hostname,
        "user": user_name,
        "mitre_tactic": raw_features.get("mitre_tactic"),
        "mitre_technique": raw_features.get("mitre_technique"),
        "message": raw_features.get("message"),
        "organization_id": raw_features.get("organization_id"),
        "status_code": raw_features.get("status_code"),
        "raw_features": raw_features,
    }

    return Event(
        event_id=event_id,
        timestamp=timestamp,
        ingested_at=datetime.now(UTC),
        log_source=sanitize_log_source(source.get("product") or source.get("type")),
        event_category=str(event_info.get("category") or raw_features.get("event_category") or "unknown"),
        event_type=str(raw_features.get("source_type") or event_info.get("kind") or "security_event"),
        action=str(event_info.get("action") or raw_features.get("event_action") or "observed"),
        outcome=normalize_outcome(event_info.get("outcome"), is_malicious=is_malicious),
        severity=normalize_severity(event_info.get("severity"), is_malicious=is_malicious),
        host=str(hostname),
        host_ip=source_ip,
        network=NetworkContext(
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=raw_features.get("src_port"),
            destination_port=raw_features.get("dst_port"),
            protocol=raw_features.get("protocol"),
            bytes_sent=raw_features.get("bytes_out"),
            bytes_received=raw_features.get("bytes_in"),
            domain=domain,
            url=request_url,
        ),
        process=ProcessContext(
            name=process_name,
            command_line=raw_features.get("command_line"),
            user=user_name,
            sha256=file_hash,
        ) if process_name or raw_features.get("command_line") or file_hash else None,
        user=UserContext(
            username=user_name,
            uid=parse_optional_int(raw_features.get("user_id")),
        ) if user_name else None,
        file=FileContext(
            path=raw_features.get("file_path"),
            name=Path(str(raw_features.get("file_path"))).name if raw_features.get("file_path") else None,
            sha256=file_hash,
        ) if raw_features.get("file_path") or file_hash else None,
        correlation_hints=CorrelationHints(
            entity_type=entity_type,
            entity_value=entity_value,
            source_ips=[source_ip] if source_ip else [],
            file_hashes=[file_hash] if file_hash else [],
            domains=[domain] if domain else [],
        ) if entity_type and entity_value else None,
        tags=build_tags(event_doc),
        raw_log=raw_features.get("raw_log") or raw_features.get("message"),
        extra=extra,
    )


def iter_normalized_events(input_dir: Path):
    for path in sorted(input_dir.glob("*.ndjson")):
        if path.name.endswith(".bulk.ndjson") or path.name.endswith(".topic.ndjson"):
            continue
        if path.name.startswith("ingestion-run-"):
            continue
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield path, json.loads(line)


async def ensure_tables() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def clear_runtime_tables(clear_events: bool) -> None:
    async with async_session_factory() as session:
        await session.execute(delete(InvestigationORM))
        await session.execute(delete(AlertORM))
        await session.execute(delete(IncidentORM))
        if clear_events:
            await session.execute(delete(EventORM))
        await session.execute(delete(SigmaRuleORM))
        await session.commit()


async def seed_sigma_rules() -> None:
    async with async_session_factory() as session:
        for rule in RULE_LIBRARY:
            session.add(
                SigmaRuleORM(
                    rule_id=uuid5(NAMESPACE_URL, f"gadiel-enterprise-rule:{rule['name']}"),
                    name=rule["name"],
                    title=rule["title"],
                    severity=rule["severity"],
                    rule_yaml=rule["rule_yaml"],
                    tags=rule["tags"],
                    enabled=True,
                )
            )
        await session.commit()


def build_services() -> EventIntakeService:
    alert_service = AlertService()
    pipeline = DetectionPipeline(
        alert_service=alert_service,
        evaluator=SigmaEvaluator(),
    )
    correlation = CorrelationEngine(
        alert_service=alert_service,
        incident_repository=IncidentRepository(),
    )
    pipeline._correlation_engine = correlation
    return EventIntakeService(detection_pipeline=pipeline)


async def ingest_events(args: argparse.Namespace) -> None:
    await check_connection()
    await ensure_tables()

    if not args.keep_existing_events:
        await clear_runtime_tables(clear_events=True)
    else:
        await clear_runtime_tables(clear_events=False)

    await seed_sigma_rules()
    intake = build_services()

    ingested = 0
    skipped = 0
    alerts = 0
    incidents = 0

    for _, event_doc in iter_normalized_events(args.input_dir):
        if args.malicious_only and not bool((event_doc.get("labels") or {}).get("is_malicious")):
            skipped += 1
            continue

        event = map_normalized_event(event_doc)
        result = await intake.ingest_event(event)
        ingested += 1
        alerts += len(result.alerts_created)
        if result.incident_id is not None:
            incidents += 1

        if args.limit is not None and ingested >= args.limit:
            break

        if ingested % 1000 == 0:
            print(f"ingested={ingested} alerts={alerts} incidents={incidents} skipped={skipped}")

    print(f"done: ingested={ingested} alerts={alerts} incidents={incidents} skipped={skipped}")


def main() -> None:
    args = build_parser().parse_args()
    asyncio.run(ingest_events(args))


if __name__ == "__main__":
    main()
