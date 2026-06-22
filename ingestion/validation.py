"""Validation helpers for normalized events."""

from __future__ import annotations

from typing import Any


REQUIRED_TOP_LEVEL_KEYS = ("event", "ingestion", "labels", "metrics", "source")
REQUIRED_EVENT_KEYS = ("id", "category", "dataset", "kind", "outcome")


def validate_event_structure(event: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    for key in REQUIRED_TOP_LEVEL_KEYS:
        if key not in event:
            errors.append(f"missing top-level key: {key}")

    event_section = event.get("event", {})
    if not isinstance(event_section, dict):
        errors.append("event section must be an object")
        return errors

    for key in REQUIRED_EVENT_KEYS:
        if key not in event_section:
            errors.append(f"missing event key: {key}")

    labels = event.get("labels", {})
    if isinstance(labels, dict) and "is_malicious" not in labels:
        errors.append("missing labels.is_malicious")

    metrics = event.get("metrics", {})
    if isinstance(metrics, dict):
        destination_port = metrics.get("destination_port")
        if destination_port is not None and not isinstance(destination_port, int):
            errors.append("metrics.destination_port must be an integer or null")

    return errors
