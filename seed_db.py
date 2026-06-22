#!/usr/bin/env python3
"""
Seed database with fake data for development and testing.

Usage:
    python seed_db.py [--clear]

Options:
    --clear    Delete all existing data before seeding (default: no).

This script:
    1. Loads environment variables from .env
    2. Generates fake data using detection/services/fake_data_generator.py
    3. Persists data to all 7 tables in PostgreSQL
    4. Prints summary of seeded records

Compatibility:
    - Fake mode (now):  Populates with generated test data.
    - Real mode (later): Replace generate_fake_dataset() import with real
                         data source; this script logic stays the same.

Note on events / alerts / incidents:
    ``generate_fake_dataset()`` (and mock JSON files normalised by
    ``mock_data_loader.py``) produce dicts shaped like the pydantic
    ``schemas.event.Event`` / ``schemas.alert.Alert`` / ``schemas.incident.Incident``
    models — NOT like the ``EventORM`` / ``AlertORM`` / ``IncidentORM`` database
    columns. For these three tables we therefore round-trip through
    ``Model.model_validate(dict)`` then ``ModelORM.from_schema(model)``, which
    is the same conversion path production code uses (see
    ``detection/services/event_intake_service.py`` and
    ``detection/services/alert_service.py``). This avoids hand-mapping fields
    that don't exist at the top level (e.g. ``raw_payload`` on Event,
    ``rule_id`` on Alert — both are derived/nested, not top-level fields).
"""

import asyncio
import json
import sys
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from dotenv import load_dotenv

# Load environment first, before any database imports
load_dotenv()

from detection.models.db import async_session_factory
from detection.models.orm import (
    EventORM,
    SigmaRuleORM,
    AlertORM,
    IncidentORM,
    IocReputationCacheORM,
    KnowledgeDocumentORM,
    InvestigationORM,
)
from detection.services.mock_data_loader import get_data
from detection.services.fake_data_generator import generate_embedding
from schemas.event import Event
from schemas.alert import Alert
from schemas.incident import Incident


async def clear_all_data() -> None:
    """Delete all existing data from all tables (in reverse dependency order)."""
    async with async_session_factory() as session:
        # Order matters: investigations before incidents, etc.
        await session.execute(InvestigationORM.__table__.delete())
        await session.execute(IocReputationCacheORM.__table__.delete())
        await session.execute(AlertORM.__table__.delete())
        await session.execute(KnowledgeDocumentORM.__table__.delete())
        await session.execute(IncidentORM.__table__.delete())
        await session.execute(EventORM.__table__.delete())
        await session.execute(SigmaRuleORM.__table__.delete())
        await session.commit()
    print("✓ All existing data cleared.")


async def seed_database(num_events: int = 15, num_incidents: int = 8, use_mock: bool = True) -> None:
    """Populate database with mock or fake data.

    Priority:
    1. Load mock data if available in data/mock/ or data/mock_data.json
    2. Generate fake data as fallback
    3. Later: Replace with live data source

    Args:
        num_events: Number of events (if generating fake data).
        num_incidents: Number of incidents (if generating fake data).
        use_mock: Try to load mock data first.
    """
    print("🔄 Loading data...")
    dataset = get_data(use_mock=use_mock, num_events=num_events, num_incidents=num_incidents)

    async with async_session_factory() as session:
        # 1. Seed Sigma rules
        print("📝 Seeding sigma_rules...")
        for rule_dict in dataset.get("sigma_rules", []):
            sigma_rule_orm = SigmaRuleORM(
                rule_id=rule_dict["rule_id"],
                name=rule_dict["name"],
                title=rule_dict["title"],
                severity=rule_dict["severity"],
                rule_yaml=rule_dict["rule_yaml"],
                tags=rule_dict.get("tags"),
                enabled=rule_dict.get("enabled", True),
            )
            session.add(sigma_rule_orm)
        await session.flush()
        print(f"   ✓ {len(dataset.get('sigma_rules', []))} sigma rules added")

        # 2. Seed events
        # Event dicts are pydantic Event.model_dump() shape, not EventORM
        # column shape — round-trip through the schema then from_schema().
        print("📝 Seeding events...")
        for event_dict in dataset.get("events", []):
            event_schema = Event.model_validate(event_dict)
            event_orm = EventORM.from_schema(event_schema)
            session.add(event_orm)
        await session.flush()
        print(f"   ✓ {len(dataset.get('events', []))} events added")

        # 3. Seed alerts
        # Same reasoning as events — Alert dicts are pydantic Alert shape;
        # rule_id lives nested under rule_match, not at the top level.
        print("📝 Seeding alerts...")
        for alert_dict in dataset.get("alerts", []):
            alert_schema = Alert.model_validate(alert_dict)
            alert_orm = AlertORM.from_schema(alert_schema)
            session.add(alert_orm)
        await session.flush()
        print(f"   ✓ {len(dataset.get('alerts', []))} alerts added")

        # 4. Seed incidents
        # Same reasoning as events/alerts — Incident dicts are pydantic
        # Incident shape (alert_ids, nested mitre_techniques/ioc_results/
        # risk_score objects), not flat ORM columns.
        print("📝 Seeding incidents...")
        for incident_dict in dataset.get("incidents", []):
            incident_schema = Incident.model_validate(incident_dict)
            incident_orm = IncidentORM.from_schema(incident_schema)
            session.add(incident_orm)
        await session.flush()
        print(f"   ✓ {len(dataset.get('incidents', []))} incidents added")

        # Back-fill AlertORM.incident_id so that GET /incidents/{id}
        # returns real relatedAlertIds instead of an empty list.
        # The fake data generator creates alerts and incidents separately
        # and never sets the FK on the alert rows — this fixes that.
        print("Linking alerts to incidents...")
        link_count = 0
        for incident_dict in dataset.get("incidents", []):
            inc_schema = Incident.model_validate(incident_dict)
            if not inc_schema.alert_ids:
                continue
            await session.execute(
                AlertORM.__table__.update()
                .where(AlertORM.alert_id.in_(inc_schema.alert_ids))
                .values(incident_id=inc_schema.incident_id)
            )
            link_count += len(inc_schema.alert_ids)
        await session.flush()
        print(f"   ✓ {link_count} alert-incident links applied")

        # 5. Seed IOC reputation cache
        # Plain dicts (no corresponding pydantic schema / from_schema
        # helper) — hand-mapped fields are correct here.
        print("📝 Seeding ioc_reputation_cache...")
        for ioc_dict in dataset.get("ioc_reputation_cache", []):
            ioc_orm = IocReputationCacheORM(
                cache_id=ioc_dict["cache_id"],
                ioc_value=ioc_dict["ioc_value"],
                ioc_type=ioc_dict["ioc_type"],
                source=ioc_dict["source"],
                is_malicious=ioc_dict["is_malicious"],
                malicious_votes=ioc_dict["malicious_votes"],
                total_votes=ioc_dict["total_votes"],
                malicious_ratio=ioc_dict.get("malicious_ratio"),
                threat_labels=ioc_dict.get("threat_labels", []),
                raw_response=ioc_dict.get("raw_response", {}),
                fetched_at=datetime.fromisoformat(ioc_dict["fetched_at"]) if isinstance(ioc_dict["fetched_at"], str) else ioc_dict["fetched_at"],
                expires_at=datetime.fromisoformat(ioc_dict["expires_at"]) if isinstance(ioc_dict["expires_at"], str) else ioc_dict["expires_at"],
            )
            session.add(ioc_orm)
        await session.flush()
        print(f"   ✓ {len(dataset.get('ioc_reputation_cache', []))} IOC cache entries added")

        # 6. Seed KB documents
        # Plain dicts; embedding is a JSONB list[float] column.
        print("📝 Seeding kb_documents...")
        for kb_dict in dataset.get("kb_documents", []):
            kb_orm = KnowledgeDocumentORM(
                document_id=kb_dict["document_id"],
                document_type=kb_dict["document_type"],
                title=kb_dict["title"],
                content=kb_dict["content"],
                source_metadata=kb_dict.get("source_metadata", {}),
                embedding=kb_dict["embedding"],
                created_at=datetime.fromisoformat(kb_dict["created_at"]) if isinstance(kb_dict["created_at"], str) else kb_dict["created_at"],
                updated_at=datetime.fromisoformat(kb_dict["updated_at"]) if isinstance(kb_dict["updated_at"], str) else kb_dict["updated_at"],
            )
            session.add(kb_orm)
        await session.flush()
        print(f"   ✓ {len(dataset.get('kb_documents', []))} KB documents added")

        # 7. Seed investigations
        # Plain dicts; timeline/recommendations are JSONB lists, not
        # JSON strings — must be passed through unchanged.
        print("📝 Seeding investigations...")
        for inv_dict in dataset.get("investigations", []):
            inv_orm = InvestigationORM(
                investigation_id=inv_dict["investigation_id"],
                incident_id=inv_dict["incident_id"],
                severity=inv_dict["severity"],
                summary=inv_dict["summary"],
                executive_summary=inv_dict["executive_summary"],
                timeline=inv_dict["timeline"],
                root_cause=inv_dict["root_cause"],
                risk_level=inv_dict["risk_level"],
                risk_narrative=inv_dict["risk_narrative"],
                immediate_threats=inv_dict.get("immediate_threats", []),
                recommendations=inv_dict.get("recommendations", []),
                confidence_score=inv_dict.get("confidence_score", 0.5),
                mitre_technique_ids=inv_dict.get("mitre_technique_ids", []),
                affected_assets=inv_dict.get("affected_assets", []),
                llm_provider=inv_dict["llm_provider"],
                investigated_at=datetime.fromisoformat(inv_dict["investigated_at"]) if isinstance(inv_dict["investigated_at"], str) else inv_dict["investigated_at"],
            )
            session.add(inv_orm)
        await session.flush()
        print(f"   ✓ {len(dataset.get('investigations', []))} investigations added")

        # Commit all changes
        await session.commit()

    print("\n✅ Database seeding completed successfully!")
    print("\n📊 Summary:")
    print(f"   • Sigma Rules: {len(dataset.get('sigma_rules', []))}")
    print(f"   • Events:      {len(dataset.get('events', []))}")
    print(f"   • Alerts:      {len(dataset.get('alerts', []))}")
    print(f"   • Incidents:   {len(dataset.get('incidents', []))}")
    print(f"   • IOC Cache:   {len(dataset.get('ioc_reputation_cache', []))}")
    print(f"   • KB Docs:     {len(dataset.get('kb_documents', []))}")
    print(f"   • Investigations: {len(dataset.get('investigations', []))}")


async def main() -> None:
    """Parse CLI args and execute seeding."""
    clear_flag = "--clear" in sys.argv

    try:
        if clear_flag:
            print("⚠️  Clearing all existing data...")
            await clear_all_data()

        await seed_database(num_events=15, num_incidents=8)

    except Exception as exc:
        print(f"\n❌ Error during seeding: {exc}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())