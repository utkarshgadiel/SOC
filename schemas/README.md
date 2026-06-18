# Shared Event Contract

This folder defines the Phase 1 contract owned by Anushka and consumed later by the detection layer.

## Normalized event

`network_flow_event.schema.json` is the first shared contract for the CICIDS-style dataset.

Each normalized event contains:

- `event` metadata for dataset, classification, and event type
- `ingestion` metadata for traceability to the original archive and file
- `labels` for the original dataset class and a derived malicious/benign flag
- `metrics` for commonly used normalized flow values
- `raw_features` for the full sanitized feature set used by later analytics

## Phase 1 contract promise

Downstream services can rely on:

- one NDJSON record per CSV row
- stable top-level sections
- normalized feature names in snake_case
- numeric values cast where possible
- missing or invalid numeric values represented as `null`
