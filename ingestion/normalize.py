"""Normalization helpers for CICIDS-style flow records."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

from ingestion.config import DATASET_NAME, EVENT_CATEGORY, EVENT_KIND


WHITESPACE_RE = re.compile(r"\s+")
NON_ALNUM_RE = re.compile(r"[^a-z0-9_]")


def sanitize_column_name(name: str) -> str:
    value = name.strip().lower()
    value = value.replace("/", " per ")
    value = value.replace("-", " ")
    value = WHITESPACE_RE.sub("_", value)
    value = NON_ALNUM_RE.sub("", value)
    value = re.sub(r"_+", "_", value).strip("_")
    return value


def parse_value(raw: str) -> Any:
    if raw is None:
        return None

    if not isinstance(raw, str):
        if isinstance(raw, float):
            if math.isnan(raw) or math.isinf(raw):
                return None
        return raw

    text = raw.strip()
    if text == "":
        return None

    lower = text.lower()
    if lower in {"nan", "infinity", "inf", "-inf", "infinite"}:
        return None

    try:
        if "." not in text and "e" not in lower:
            return int(text)
        value = float(text)
        if math.isnan(value) or math.isinf(value):
            return None
        return value
    except ValueError:
        return text


def label_family(raw_label: str) -> str:
    normalized = raw_label.strip()
    if not normalized:
        return "unknown"
    if normalized.upper() == "BENIGN":
        return "benign"
    return sanitize_column_name(normalized)


def classify_outcome(raw_label: str) -> str:
    return "success" if raw_label.strip().upper() == "BENIGN" else "alert"


def classify_severity(raw_label: str) -> str:
    return "informational" if raw_label.strip().upper() == "BENIGN" else "medium"


def build_event_id(source_file: str, record_number: int, normalized_row: dict[str, Any]) -> str:
    seed = f"{source_file}:{record_number}:{normalized_row.get('destination_port')}:{normalized_row.get('flow_duration')}:{normalized_row.get('label')}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]


def normalize_record(
    row: dict[str, str],
    source_archive: str,
    source_file: str,
    record_number: int,
) -> dict[str, Any]:
    normalized_row = {
        sanitize_column_name(key): parse_value(value)
        for key, value in row.items()
    }

    raw_label = str(normalized_row.get("label") or "UNKNOWN")
    family = label_family(raw_label)
    is_malicious = family != "benign"

    event = {
        "@timestamp": None,
        "event": {
            "id": build_event_id(source_file, record_number, normalized_row),
            "category": EVENT_CATEGORY,
            "dataset": DATASET_NAME,
            "kind": EVENT_KIND,
            "original_label": raw_label,
            "outcome": classify_outcome(raw_label),
            "severity": classify_severity(raw_label),
        },
        "ingestion": {
            "record_number": record_number,
            "source_archive": source_archive,
            "source_file": source_file,
        },
        "labels": {
            "family": family,
            "is_malicious": is_malicious,
            "raw": raw_label,
        },
        "metrics": {
            "destination_port": normalized_row.get("destination_port"),
            "flow_duration": normalized_row.get("flow_duration"),
            "total_forward_packets": normalized_row.get("total_fwd_packets"),
            "total_backward_packets": normalized_row.get("total_backward_packets"),
            "total_length_of_forward_packets": normalized_row.get("total_length_of_fwd_packets"),
            "total_length_of_backward_packets": normalized_row.get("total_length_of_bwd_packets"),
            "flow_bytes_per_second": normalized_row.get("flow_bytes_per_s"),
            "flow_packets_per_second": normalized_row.get("flow_packets_per_s"),
        },
        "raw_features": normalized_row,
        "source": {
            "type": "network_flow_csv",
        },
    }
    return event


def normalize_enterprise_record(
    row: dict[str, Any],
    source_archive: str,
    source_file: str,
    record_number: int,
) -> dict[str, Any]:
    normalized_row = {
        sanitize_column_name(key): parse_value(value)
        for key, value in row.items()
    }

    raw_label = "MALICIOUS" if normalized_row.get("is_malicious") else "BENIGN"
    family = "malicious" if normalized_row.get("is_malicious") else "benign"
    event_timestamp = normalized_row.get("timestamp")

    event = {
        "@timestamp": event_timestamp,
        "event": {
            "id": str(normalized_row.get("event_id") or build_event_id(source_file, record_number, normalized_row)),
            "category": str(normalized_row.get("event_category") or EVENT_CATEGORY),
            "dataset": "gadiel_soc_enterprise",
            "kind": str(normalized_row.get("source_type") or "security_event"),
            "original_label": raw_label,
            "outcome": str(normalized_row.get("outcome") or "unknown"),
            "severity": str(normalized_row.get("severity") or "informational"),
            "action": str(normalized_row.get("event_action") or ""),
        },
        "ingestion": {
            "record_number": record_number,
            "source_archive": source_archive,
            "source_file": source_file,
        },
        "labels": {
            "family": family,
            "is_malicious": bool(normalized_row.get("is_malicious")),
            "raw": raw_label,
        },
        "metrics": {
            "destination_port": normalized_row.get("dst_port"),
            "flow_duration": None,
            "total_forward_packets": None,
            "total_backward_packets": None,
            "total_length_of_forward_packets": normalized_row.get("bytes_out"),
            "total_length_of_backward_packets": normalized_row.get("bytes_in"),
            "flow_bytes_per_second": None,
            "flow_packets_per_second": None,
            "confidence": normalized_row.get("confidence"),
        },
        "raw_features": normalized_row,
        "source": {
            "type": str(normalized_row.get("source_type") or "enterprise_jsonl"),
            "product": str(normalized_row.get("source_product") or ""),
        },
        "context": {
            "asset_id": normalized_row.get("asset_id"),
            "hostname": normalized_row.get("hostname"),
            "user": normalized_row.get("user"),
            "src_ip": normalized_row.get("src_ip"),
            "dst_ip": normalized_row.get("dst_ip"),
            "domain": normalized_row.get("domain"),
            "incident_id": normalized_row.get("incident_id"),
            "mitre_tactic": normalized_row.get("mitre_tactic"),
            "mitre_technique": normalized_row.get("mitre_technique"),
            "message": normalized_row.get("message"),
        },
    }
    return event
