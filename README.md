# Gadiel SOC - Phase 1 Foundation

This workspace now contains the first implementation slice for Anushka's Phase 1 responsibilities from the project plan:

- dataset ingestion
- normalization into a shared event contract
- search-ready and topic-ready output
- ingestion metadata for PostgreSQL
- project structure for the rest of the team

It also now contains the first implementation slice for Anushka's Phase 2 responsibilities:

- historical feature store
- fast local query interface
- AI-ready investigation context generation

It now also contains the first implementation slice for Anushka's Phase 3 responsibilities:

- safe local response playbook runner
- append-only audit trail with hash chaining
- controlled dry-run / approved / execute modes

## Current dataset

The input dataset is the CICIDS-style network traffic archive in:

- `archive (2).zip`

It contains multiple CSV files with flow-level network telemetry and a `Label` column.

## Project structure

- `ingestion/` - CSV ingestion and normalization pipeline
- `platform/` - platform notes and upcoming infra pieces
- `schemas/` - shared normalized event schema contract

## First deliverable

Run the ingestion pipeline on the zip file and produce normalized NDJSON:

```powershell
python ingestion/process_zip.py --zip-path "archive (2).zip" --output-dir output
```

Limit records during testing:

```powershell
python ingestion/process_zip.py --zip-path "archive (2).zip" --output-dir output --limit 1000
```

This now generates per source file:

- `.ndjson` normalized events
- `.bulk.ndjson` OpenSearch bulk ingest payloads
- `.topic.ndjson` topic envelopes for Redpanda/Kafka publishing
- `ingestion-run-*.json` run manifests for PostgreSQL metadata loading

Start the local Phase 1 platform services:

```powershell
docker compose up -d
```

Load a generated manifest into PostgreSQL:

```powershell
python platform/load_manifest_to_postgres.py --manifest output/ingestion-run-YYYYMMDDTHHMMSSZ.json --dsn "postgresql://gadiel:gadiel_dev_password@localhost:5432/gadiel_soc"
```

## Phase 2 deliverables

Build the Phase 2 SQLite feature store from the normalized event outputs:

```powershell
python platform/build_feature_store.py --input-dir output --db-path output/feature_store.db
```

Query the historical store:

```powershell
python platform/query_feature_store.py --db-path output/feature_store.db --overview
python platform/query_feature_store.py --db-path output/feature_store.db --malicious-only --label-family ddos --limit 5
```

Generate AI-ready investigation context:

```powershell
python platform/generate_investigation_context.py --db-path output/feature_store.db --label-family ddos --output output/investigation_ddos.json
```

## Phase 3 deliverables

Run a safe response playbook in dry-run mode:

```powershell
python platform/run_playbook.py --context-file output/investigation_ddos.json --mode dry-run --output output/playbook_ddos.json
```

Inspect the audit trail:

```powershell
python platform/view_audit_log.py --audit-db output/autonomous_ops.db --limit 10
```

## What this gives the team

- a stable normalized event structure for downstream detection work
- per-source NDJSON files ready for search/indexing or Kafka publishing later
- a clear place to plug into OpenSearch, PostgreSQL, Redis, and Redpanda
- a local historical feature store and query layer for investigation workflows

## Next recommended step

Next recommended step after local services are up:

1. publish the topic envelopes to Redpanda directly
2. bulk-load the OpenSearch payloads into real indices
3. add run health and validation checks
