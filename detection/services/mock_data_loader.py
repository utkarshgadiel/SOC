"""
Mock data loader for Gadiel SOC testing.

Priority order:
1. If mock data files exist in data/mock/ → Load from there
2. Else if mock data JSON exists → Load from there
3. Else → Generate fake data
4. Later: Replace with live data layer (same interface)

All sources must conform to ORM models.
"""

import json
from pathlib import Path
from typing import Optional, Any
from datetime import datetime, timezone, timedelta
from uuid import uuid4, UUID

from detection.services.fake_data_generator import (
    generate_fake_dataset,
    generate_embedding,
)


# ── Mock data directory ──────────────────────────────────────────────────

MOCK_DATA_DIR = Path(__file__).parent.parent.parent / "data" / "mock"
MOCK_DATA_JSON = Path(__file__).parent.parent.parent / "data" / "mock_data.json"


# ── Data loader ──────────────────────────────────────────────────────────


def load_mock_data() -> Optional[dict[str, list[Any]]]:
    """Try to load mock data from files.
    
    Checks in order:
    1. data/mock/*.json files (structured by table)
    2. data/mock_data.json (single file with all tables)
    
    Returns:
        Dictionary mapping table names to list of records, or None if no mock data.
    """
    # Priority 1: Check structured mock data folder
    if MOCK_DATA_DIR.exists() and MOCK_DATA_DIR.is_dir():
        mock_data = {}
        tables = [
            "sigma_rules",
            "events",
            "alerts",
            "incidents",
            "ioc_reputation_cache",
            "kb_documents",
            "investigations",
        ]
        
        for table in tables:
            table_file = MOCK_DATA_DIR / f"{table}.json"
            if table_file.exists():
                with open(table_file, "r") as f:
                    mock_data[table] = json.load(f)
        
        # If at least one table found, use this mock data (fill missing with empty lists)
        if mock_data:
            for table in tables:
                if table not in mock_data:
                    mock_data[table] = []
            print(f"✓ Loaded mock data from {MOCK_DATA_DIR}")
            return mock_data
    
    # Priority 2: Check single mock data JSON file
    if MOCK_DATA_JSON.exists():
        with open(MOCK_DATA_JSON, "r") as f:
            mock_data = json.load(f)
        print(f"✓ Loaded mock data from {MOCK_DATA_JSON}")
        return mock_data
    
    return None


def normalize_mock_data(mock_data: dict[str, list[Any]]) -> dict[str, list[Any]]:
    """Normalize mock data records to ORM-compatible format.
    
    Ensures all records have required fields with proper types.
    Compatible with both mock and live data sources.
    
    Args:
        mock_data: Raw mock data dict mapping table names to records.
    
    Returns:
        Normalized data ready for ORM insertion.
    """
    normalized = {}
    
    # Sigma rules normalization
    if "sigma_rules" in mock_data:
        normalized["sigma_rules"] = [
            {
                "rule_id": UUID(r.get("rule_id", str(uuid4()))) if isinstance(r.get("rule_id"), str) else r.get("rule_id", uuid4()),
                "name": r.get("name", r.get("title", "unknown").lower().replace(" ", "_")[:255]),
                "title": r.get("title", "Unknown Rule"),
                "severity": r.get("severity", "high"),
                "rule_yaml": r.get("rule_yaml", "rule: mock"),
                "tags": r.get("tags", []),
                "enabled": r.get("enabled", True),
            }
            for r in mock_data["sigma_rules"]
        ]
    
    # Events normalization
    if "events" in mock_data:
        normalized["events"] = [
            {
                "event_id": UUID(r.get("event_id", str(uuid4()))) if isinstance(r.get("event_id"), str) else r.get("event_id", uuid4()),
                "timestamp": r.get("timestamp", datetime.now(timezone.utc).isoformat()),
                "ingested_at": r.get("ingested_at", datetime.now(timezone.utc).isoformat()),
                "log_source": r.get("log_source", "syslog"),
                "event_category": r.get("event_category", "process_creation"),
                "event_type": r.get("event_type", "process_started"),
                "action": r.get("action", "created"),
                "outcome": r.get("outcome", "success"),
                "severity": r.get("severity", "medium"),
                "host": r.get("host", "unknown"),
                "host_ip": r.get("host_ip"),
                "raw_payload": r.get("raw_payload", {}),
            }
            for r in mock_data["events"]
        ]
    
    # Alerts normalization
    if "alerts" in mock_data:
        normalized["alerts"] = [
            {
                "alert_id": UUID(r.get("alert_id", str(uuid4()))) if isinstance(r.get("alert_id"), str) else r.get("alert_id", uuid4()),
                "event_id": UUID(r.get("event_id", str(uuid4()))) if isinstance(r.get("event_id"), str) else r.get("event_id", uuid4()),
                "rule_id": UUID(r.get("rule_id", str(uuid4()))) if isinstance(r.get("rule_id"), str) else r.get("rule_id", uuid4()),
                "rule_match": r.get("rule_match", {"rule_title": "mock"}),
                "severity": r.get("severity", "medium"),
                "status": r.get("status", "open"),
                "entity_type": r.get("entity_type", "host"),
                "entity_value": r.get("entity_value", "unknown"),
                "source_ips": r.get("source_ips", []),
                "file_hashes": r.get("file_hashes", []),
                "domains": r.get("domains", []),
                "created_at": r.get("created_at", datetime.now(timezone.utc).isoformat()),
                "updated_at": r.get("updated_at", datetime.now(timezone.utc).isoformat()),
            }
            for r in mock_data["alerts"]
        ]
    
    # Incidents normalization
    if "incidents" in mock_data:
        normalized["incidents"] = [
            {
                "incident_id": UUID(r.get("incident_id", str(uuid4()))) if isinstance(r.get("incident_id"), str) else r.get("incident_id", uuid4()),
                "title": r.get("title", "Mock Incident"),
                "description": r.get("description", "Mock incident for testing"),
                "incident_type": r.get("incident_type", "unknown"),
                "severity": r.get("severity", "medium"),
                "status": r.get("status", "open"),
                "entity_type": r.get("entity_type", "host"),
                "entity_value": r.get("entity_value", "unknown"),
                "event_count": r.get("event_count", 1),
                "source_ips": r.get("source_ips", []),
                "file_hashes": r.get("file_hashes", []),
                "domains": r.get("domains", []),
                "related_events": r.get("related_events", []),
                "mitre_techniques": r.get("mitre_techniques", []),
                "ioc_results": r.get("ioc_results", []),
                "risk_score": r.get("risk_score"),
                "risk_level": r.get("risk_level"),
                "enriched_at": r.get("enriched_at"),
                "created_at": r.get("created_at", datetime.now(timezone.utc).isoformat()),
                "updated_at": r.get("updated_at", datetime.now(timezone.utc).isoformat()),
                "tags": r.get("tags", []),
            }
            for r in mock_data["incidents"]
        ]
    
    # IOC reputation cache normalization
    if "ioc_reputation_cache" in mock_data:
        normalized["ioc_reputation_cache"] = [
            {
                "cache_id": UUID(r.get("cache_id", str(uuid4()))) if isinstance(r.get("cache_id"), str) else r.get("cache_id", uuid4()),
                "ioc_value": r.get("ioc_value", "unknown"),
                "ioc_type": r.get("ioc_type", "domain"),
                "source": r.get("source", "virustotal"),
                "is_malicious": r.get("is_malicious", False),
                "malicious_votes": r.get("malicious_votes", 0),
                "total_votes": r.get("total_votes", 0),
                "malicious_ratio": r.get("malicious_ratio"),
                "threat_labels": r.get("threat_labels", []),
                "raw_response": r.get("raw_response", {}),
                "fetched_at": r.get("fetched_at", datetime.now(timezone.utc).isoformat()),
                "expires_at": r.get("expires_at", (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()),
            }
            for r in mock_data["ioc_reputation_cache"]
        ]
    
    # KB documents normalization
    if "kb_documents" in mock_data:
        normalized["kb_documents"] = [
            {
                "document_id": UUID(r.get("document_id", str(uuid4()))) if isinstance(r.get("document_id"), str) else r.get("document_id", uuid4()),
                "document_type": r.get("document_type", "mitre"),
                "title": r.get("title", "Mock Document"),
                "content": r.get("content", "Mock document content"),
                "source_metadata": r.get("source_metadata", {}),
                "embedding": (
                    r.get("embedding") 
                    if r.get("embedding") and len(r.get("embedding", [])) == 384 
                    else generate_embedding(384)  # Auto-generate if missing, None, or wrong size
                ),
                "created_at": r.get("created_at", datetime.now(timezone.utc).isoformat()),
                "updated_at": r.get("updated_at", datetime.now(timezone.utc).isoformat()),
            }
            for r in mock_data["kb_documents"]
        ]
    
    # Investigations normalization
    if "investigations" in mock_data:
        normalized["investigations"] = [
            {
                "investigation_id": UUID(r.get("investigation_id", str(uuid4()))) if isinstance(r.get("investigation_id"), str) else r.get("investigation_id", uuid4()),
                "incident_id": UUID(r.get("incident_id", str(uuid4()))) if isinstance(r.get("incident_id"), str) else r.get("incident_id", uuid4()),
                "severity": r.get("severity", "medium"),
                "summary": r.get("summary", "Mock investigation"),
                "executive_summary": r.get("executive_summary", "Mock executive summary"),
                "timeline": r.get("timeline", "[]"),
                "root_cause": r.get("root_cause", "Mock root cause"),
                "risk_level": r.get("risk_level", "medium"),
                "risk_narrative": r.get("risk_narrative", "Mock risk narrative"),
                "immediate_threats": r.get("immediate_threats", []),
                "recommendations": r.get("recommendations", []),
                "confidence_score": r.get("confidence_score", 0.5),
                "mitre_technique_ids": r.get("mitre_technique_ids", []),
                "affected_assets": r.get("affected_assets", []),
                "llm_provider": r.get("llm_provider", "groq"),
                "investigated_at": r.get("investigated_at", datetime.now(timezone.utc).isoformat()),
            }
            for r in mock_data["investigations"]
        ]
    
    return normalized


def get_data(use_mock: bool = True, num_events: int = 15, num_incidents: int = 8) -> dict[str, list[Any]]:
    """Get data from mock, or fall back to fake data generation.
    
    Priority:
    1. Load mock data if available (and use_mock=True)
    2. Generate fake data otherwise
    
    This interface works with:
    - Mock data (now)
    - Fake data (fallback)
    - Live data (later — replace this function)
    
    Args:
        use_mock: Whether to try loading mock data first.
        num_events: If generating fake data, number of events.
        num_incidents: If generating fake data, number of incidents.
    
    Returns:
        Dictionary mapping table names to list of records.
    """
    if use_mock:
        mock_data = load_mock_data()
        if mock_data:
            return normalize_mock_data(mock_data)
    
    # Fall back to fake data
    print("ℹ️  No mock data found. Generating fake data...")
    return generate_fake_dataset(num_events=num_events, num_incidents=num_incidents)
