# Gadiel SOC Backend Flow - Anushka Layer

This document explains the backend flow owned by Anushka across the three phases.

## Phase 1

Goal:
Turn raw source data into structured backend events.

Flow:

`raw dataset -> ingestion -> normalization -> NDJSON / bulk / topic outputs -> PostgreSQL run metadata`

What this phase handles:

- source reading
- field cleaning
- schema normalization
- storage-ready output generation
- local infrastructure setup

## Phase 2

Goal:
Make processed events searchable and investigation-ready.

Flow:

`normalized events -> SQLite feature store -> query layer -> investigation context`

What this phase handles:

- historical event storage
- summary queries
- malicious event filtering
- context generation for analyst or AI investigation workflows

## Phase 3

Goal:
Support controlled automated response with traceability.

Flow:

`investigation context -> safe playbook runner -> audit database -> tamper-evident audit trail`

What this phase handles:

- whitelisted response actions
- dry-run / approved / execute modes
- playbook result generation
- hash-chained audit logging

## Current Input State

The backend currently supports:

- older CICIDS-style zip/CSV data
- new enterprise raw JSONL zip data

## Future Live Data State

When the live API arrives, only the input adapter should change significantly.

Expected future flow:

`live API -> source adapter -> shared pipeline -> normalized events -> existing downstream backend flow`

This means the normalized event contract remains the stable integration point for other teammates.
