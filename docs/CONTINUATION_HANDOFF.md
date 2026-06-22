# Gadiel SOC — Bhakti Layer: Continuation Handoff

## Project Overview

Multi-team Security Operations Centre (SOC) platform. Chanchal owns the
**Bhakti layer** only, which covers `schemas/`, `detection/`, and `ai/`.
Anshika owns `api/`, `ingestion/`, `soc_platform/`, `frontend/`, `dashboards/`,
`infrastructure/`, and all DevOps artefacts.

## Stack (v1 — Final)

| Concern | Technology |
|---|---|
| Language | Python 3.12 |
| Validation | Pydantic v2 |
| Database | PostgreSQL + pgvector |
| ORM | SQLAlchemy 2 async |
| LLM | Groq — llama-3.3-70b-versatile |
| Embeddings | sentence-transformers — BAAI/bge-small-en-v1.5 (dim=384) |
| Threat Intel | VirusTotal v3 API (cache-first) |
| Detection | pySigma rule evaluation |
| Vector search | pgvector cosine distance |

OTX is deferred to v2. OpenAI / Claude APIs are NOT used.

## Folder Structure

```
gadiel-soc/
├── schemas/
│   ├── __init__.py
│   ├── enums.py
│   ├── event.py
│   ├── alert.py
│   ├── incident.py
│   ├── ai_input.py
│   └── ai_output.py
├── detection/
│   ├── __init__.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── db.py
│   │   └── orm.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── event_intake_service.py
│   │   ├── detection_pipeline.py
│   │   └── alert_service.py
│   ├── correlation/
│   │   ├── __init__.py
│   │   └── correlation_engine.py
│   ├── enrichment/
│   │   ├── __init__.py
│   │   ├── intel_enrichment_service.py
│   │   ├── virustotal_client.py
│   │   ├── mitre_mapper.py
│   │   └── risk_scoring_engine.py
│   ├── sigma/
│   │   ├── __init__.py
│   │   └── evaluator.py
│   └── repositories/
│       ├── __init__.py
│       └── incident_repository.py
├── ai/
│   ├── __init__.py
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── timeline_agent.py
│   │   ├── root_cause_agent.py
│   │   ├── risk_agent.py
│   │   ├── report_agent.py
│   │   └── investigation_agent.py
│   ├── services/
│   │   ├── __init__.py
│   │   ├── llm_provider.py        ← GroqProvider
│   │   ├── ai_input_builder.py
│   │   └── investigation_service.py
│   ├── rag/
│   │   ├── __init__.py
│   │   ├── retriever.py
│   │   └── embedder.py            ← BAAI/bge-small-en-v1.5
│   └── reports/
│       ├── __init__.py
│       └── report_assembler.py
├── docs/
│   └── CONTINUATION_HANDOFF.md
└── requirements.txt
```

## Completed Files (all)

### schemas/
- enums.py — all shared enumerations (StrEnum, Python 3.12)
- event.py — Event, EventIngestResult; event_id NOT defaulted (upstream supplies it)
- alert.py — Alert, SigmaRuleMatch, ALERT_STATUS_TRANSITIONS state machine
- incident.py — Incident, MitreTechnique, IocReputationResult, RiskScore
- ai_input.py — AIInput, IncidentSummary, KnowledgeDocument, OrganizationContext
- ai_output.py — AIOutput, TimelineEvent, RiskAssessment, ReportSections, InvestigationResult

### detection/models/
- db.py — async SQLAlchemy engine + session factory; GADIEL_DB_* env vars
- orm.py — all ORM models: EventORM, AlertORM, IncidentORM, SigmaRuleORM,
           IocReputationCacheORM, KnowledgeDocumentORM, InvestigationORM
           embedding dim defaults to 384 (BAAI/bge-small-en-v1.5)

### detection/services/
- event_intake_service.py — single entry point; idempotent duplicate handling
- detection_pipeline.py — Sigma evaluation with TTL rule cache + asyncio.Lock
- alert_service.py — create_alert, update_status, get_open_alerts_for_entity,
                     assign_to_incident

### detection/correlation/
- correlation_engine.py — entity-pivot correlation; creates/appends Incidents

### detection/repositories/
- incident_repository.py — async CRUD for incidents table

### detection/enrichment/
- intel_enrichment_service.py — concurrent MITRE + IOC + risk; partial failure error
- virustotal_client.py — VT v3 async client; cache-first; TTL write-back
- mitre_mapper.py — rule-tag extraction + pgvector RAG fallback
- risk_scoring_engine.py — 4-signal weighted composite score [0-100]

### detection/sigma/
- evaluator.py — pySigma wrapper; compile + match; wildcard support

### ai/rag/
- retriever.py — pgvector cosine similarity search; cosine distance → similarity
- embedder.py — sentence-transformers BAAI/bge-small-en-v1.5; async via thread pool

### ai/services/
- llm_provider.py — LLMProvider Protocol + GroqProvider (llama-3.3-70b-versatile)
                    JSON mode enabled; structured output via response_format
- ai_input_builder.py — concurrent RAG retrieval; builds AIInput
- investigation_service.py — Phase 2 orchestrator; persists AIOutput

### ai/agents/
- timeline_agent.py — reconstructs ordered attack timeline
- root_cause_agent.py — root-cause narrative
- risk_agent.py — narrative RiskAssessment
- report_agent.py — ReportSections (summary, exec summary, recommendations)
- investigation_agent.py — orchestrates 4 agents in sequence

### ai/reports/
- report_assembler.py — pure function; InvestigationResult → AIOutput

### Root
- requirements.txt — all Python dependencies

## Architecture Decisions

1. Single connection pool: `detection/models/db.py` — both detection and ai
   import engine/session_factory from here. Never duplicated.
2. Embedding dim NOT hard-coded: read from `GADIEL_EMBEDDING_DIM` env var.
   Default is 384 (bge-small-en-v1.5). Set in deployment env.
3. OTX deferred: IntelSource.OTX enumerated but no OtxClient instantiated.
   IntelEnrichmentService only calls VirusTotalClient.
4. Agents use LLMProvider Protocol only — never import GroqProvider directly.
5. GroqProvider uses response_format={"type":"json_object"} for structured output.
6. Embedder runs in thread-pool executor (loop.run_in_executor) — CPU-bound
   sentence-transformers does not block the asyncio event loop.
7. BGE query prefix applied: "Represent this sentence for searching relevant
   passages: {text}" — required for BAAI/bge models in retrieval mode.
8. All timestamps timezone-aware (UTC). Naive datetimes rejected at model layer.
9. event_id on Event has no default_factory — upstream (Anushka) always supplies it.
10. DetectionPipeline rule cache: asyncio.Lock with double-checked pattern
    prevents thundering herd on stale cache.

## Key Environment Variables

```
# Database
GADIEL_DB_HOST, GADIEL_DB_PORT, GADIEL_DB_NAME, GADIEL_DB_USER, GADIEL_DB_PASSWORD
GADIEL_DB_POOL_SIZE=10, GADIEL_DB_MAX_OVERFLOW=20, GADIEL_DB_SSL_MODE=require

# Embeddings
GADIEL_EMBEDDING_DIM=384
GADIEL_EMBEDDING_MODEL=BAAI/bge-small-en-v1.5
GADIEL_EMBEDDING_DEVICE=cpu

# LLM — Groq
GADIEL_GROQ_API_KEY=<key>
GADIEL_GROQ_MODEL=llama-3.3-70b-versatile
GADIEL_GROQ_MAX_TOKENS=4096
GADIEL_GROQ_TEMPERATURE=0.1

# VirusTotal
GADIEL_VT_API_KEY=<key>
GADIEL_VT_CACHE_TTL_HOURS=24
GADIEL_VT_MALICIOUS_THRESHOLD=0.10

# Correlation
GADIEL_CORRELATION_WINDOW_MINUTES=60
GADIEL_CORRELATION_THRESHOLD=2

# Risk scoring weights (must sum to 100)
GADIEL_RISK_W_SEVERITY=35
GADIEL_RISK_W_IOC=30
GADIEL_RISK_W_MITRE=20
GADIEL_RISK_W_VOLUME=15

# Organisation context
GADIEL_ORG_NAME, GADIEL_ORG_INDUSTRY, GADIEL_ORG_SLA_MINUTES
GADIEL_ORG_CRITICAL_ASSETS (comma-separated)
GADIEL_SOC_EMAIL

# RAG
GADIEL_RAG_TOP_K=5

# Sigma
GADIEL_SIGMA_RULE_CACHE_TTL_SECONDS=300
```

## Current Status

ALL files are COMPLETE. The Bhakti layer is fully generated.

What Anshika's team still needs to build (outside Bhakti scope):
- api/ — FastAPI routes + DI wiring that instantiates and injects all Bhakti services
- Alembic migrations (run against the ORM Base from detection/models/orm.py)
- Docker / Kubernetes / Terraform
- ingestion/ normalisation layer
- frontend / dashboards

## Known Assumptions

- pgvector extension installed in Postgres before running migrations.
- BAAI/bge-small-en-v1.5 downloaded from HuggingFace on first run
  (cached in GADIEL_EMBEDDING_CACHE_DIR).
- Groq llama-3.3-70b-versatile supports JSON mode (response_format).
- SigmaRuleORM rows pre-seeded before DetectionPipeline is used.
- KnowledgeDocumentORM rows pre-seeded with embeddings before investigation.

## Known Issues / Future Work

- pySigma evaluator implements basic AND/OR/NOT condition logic; advanced
  Sigma aggregation conditions (count, near) return False with a log warning.
  Full pySigma backend integration is a v2 task.
- MitreMapper uses JSONB path query for technique_id lookup; requires GIN
  index on kb_documents.source_metadata for production performance.
- OtxClient stub not generated — add in v2 by implementing the same interface
  as VirusTotalClient and wiring into IntelEnrichmentService._run_ioc_lookups.
- No retry logic on GroqProvider; add tenacity-based exponential backoff in v2.
- InvestigationORM has no from_schema / to_schema helpers; add if AIOutput
  read-back from DB is needed by Anshika's API layer.
