# Gadiel SOC - Phase 1 Foundation

This workspace now contains the first implementation slice for Anushka's Phase 1 responsibilities from the project plan:

- dataset ingestion
- normalization into a shared event contract
- search-ready and topic-ready output
- ingestion metadata for PostgreSQL
- project structure for the rest of the team
- live-data-ready ingestion structure with source adapters and validation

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
- `soc_platform/` - platform notes and backend platform utilities
- `schemas/` - shared normalized event schema contract
- `detection/` - Bhakti's detection, enrichment, correlation, and persistence layer
- `ai/` - Bhakti's investigation and reporting layer
- `api/` - shared FastAPI routes for frontend/backend integration
- `frontend/` - Anshika's Next.js frontend application

## First deliverable

Run the ingestion pipeline on the zip file and produce normalized NDJSON:

```powershell
python ingestion/process_zip.py --zip-path "archive (2).zip" --output-dir output
```

Limit records during testing:

```powershell
python ingestion/process_zip.py --zip-path "archive (2).zip" --output-dir output --limit 1000
```

Or use the generic source runner that is ready for future live inputs:

```powershell
python ingestion/run_source.py --source-type zip_csv --input-path "archive (2).zip" --output-dir output
```

Use the new raw enterprise dataset with:

```powershell
python ingestion/run_source.py --source-type enterprise_jsonl_zip --input-path "raw_dataset.zip" --output-dir output_raw_enterprise
```

The live-data preparation pieces are now:

- `ingestion/adapters.py` for source-specific connectors
- `ingestion/pipeline.py` for shared processing
- `ingestion/validation.py` for event checks
- `ingestion/sources/live_source_template.json` for future live-source config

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
python soc_platform/load_manifest_to_postgres.py --manifest output/ingestion-run-YYYYMMDDTHHMMSSZ.json --dsn "postgresql://gadiel:gadiel_dev_password@localhost:5432/gadiel_soc"
```

## Phase 2 deliverables

Build the Phase 2 SQLite feature store from the normalized event outputs:

```powershell
python soc_platform/build_feature_store.py --input-dir output --db-path output/feature_store.db
```

Query the historical store:

```powershell
python soc_platform/query_feature_store.py --db-path output/feature_store.db --overview
python soc_platform/query_feature_store.py --db-path output/feature_store.db --malicious-only --label-family ddos --limit 5
```

Generate AI-ready investigation context:

```powershell
python soc_platform/generate_investigation_context.py --db-path output/feature_store.db --label-family ddos --output output/investigation_ddos.json
```

## Phase 3 deliverables

Run a safe response playbook in dry-run mode:

```powershell
python soc_platform/run_playbook.py --context-file output/investigation_ddos.json --mode dry-run --output output/playbook_ddos.json
```

Inspect the audit trail:

```powershell
python soc_platform/view_audit_log.py --audit-db output/autonomous_ops.db --limit 10
```

## What this gives the team

- a stable normalized event structure for downstream detection work
- per-source NDJSON files ready for search/indexing or Kafka publishing later
- a clear place to plug into OpenSearch, PostgreSQL, Redis, and Redpanda
- a local historical feature store and query layer for investigation workflows

## Demo Commands

Use these commands to show that Anushka's backend layer is working:

```powershell
docker compose ps
```

```powershell
python soc_platform/query_feature_store.py --db-path output_raw_enterprise_full/feature_store_enterprise.db --overview
```

```powershell
python soc_platform/view_audit_log.py --audit-db output/autonomous_ops.db --limit 5
```

Frontend files from Anshika now live in `frontend/`.
Backend detection and AI files from Bhakti now live in `detection/`, `ai/`, and `api/`.

## Future Live API Integration

The backend is now prepared for the next two input stages:

1. raw structured data
2. live API ingestion

What is already ready:

- source adapter structure in `ingestion/adapters.py`
- shared processing in `ingestion/pipeline.py`
- validation in `ingestion/validation.py`
- live-source placeholder config in `ingestion/sources/live_source_template.json`

What will be added when the real live API arrives:

- API connector implementation
- API key / token handling through environment variables
- retry, rate limit, and polling logic
- exact field mapping from the API response into the normalized event contract

## Next recommended step

Next recommended step after local services are up:

1. publish the topic envelopes to Redpanda directly
2. bulk-load the OpenSearch payloads into real indices
3. replace the `live_placeholder` adapter with the real live-data connector when the source details arrive
