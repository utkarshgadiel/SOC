# Gadiel SOC — Database Setup & Fake Data Generation Guide

## ✅ Completed Setup

All tables have been created and populated with fake test data. The system is now ready for testing your detection phases.

### Tables Created (7 total)

```
✓ sigma_rules              (5 rules)
✓ events                   (15 events)
✓ alerts                   (26 alerts)
✓ incidents                (5 incidents)
✓ ioc_reputation_cache     (5 IOC entries)
✓ kb_documents             (5 knowledge base docs)
✓ investigations           (5 investigation results)
```

---

## 📂 New Files & Directories

### Alembic Migration System
```
alembic/
├── env.py                                    ← Configured for async + environment variables
├── script.py.mako
├── versions/
│   └── 94f1a9757085_initial_*.py           ← Initial migration (all 7 tables)
├── alembic.ini                               ← Updated with environment variable support
└── README
```

### Fake Data Generation
```
detection/services/
└── fake_data_generator.py                   ← Generates realistic fake data (no Groq calls)

seed_db.py                                    ← Root-level seeding script
```

---

## 🚀 Quick Start: Verify Tables Exist

### Query in PostgreSQL

```sql
-- List all tables in gadiel_soc database
SELECT table_name 
FROM information_schema.tables 
WHERE table_schema = 'public'
ORDER BY table_name;
```

Expected output:
```
 table_name
────────────────────────
 alerts
 events
 incidents
 investigations
 ioc_reputation_cache
 kb_documents
 sigma_rules
```

### Query from Python

```python
from detection.models.db import async_session_factory
from detection.models.orm import EventORM

async with async_session_factory() as session:
    events = await session.execute(select(EventORM).limit(5))
    for event in events.scalars():
        print(f"Event {event.event_id}: {event.host}")
```

---

## 🔄 Manage Fake Data

### Seed Database (Add New Fake Data)

```bash
cd c:\Users\lenovo\Desktop\gadiel-soc
.\venv\Scripts\Activate.ps1
python seed_db.py
```

Output:
```
✓ 5 sigma rules added
✓ 15 events added
✓ 26 alerts added
✓ 5 incidents added
✓ 5 IOC cache entries added
✓ 5 KB documents added
✓ 5 investigations added
```

### Clear & Re-seed (Fresh Database)

```bash
python seed_db.py --clear
```

This will:
1. Delete all existing data (in reverse dependency order)
2. Insert new fake data

---

## 🎯 How It Works: Fake vs. Real Data

### FAKE MODE (Now)

The `seed_db.py` script:
1. Uses `detection/services/fake_data_generator.py` to generate test data
2. Inserts data into all 7 ORM tables
3. Does **NOT** call external APIs (no Groq, no VirusTotal)
4. Generates realistic security event patterns
5. Creates proper relationships (events → alerts → incidents)

### REAL MODE (Later)

When you're ready to connect real data sources:

1. **Keep schemas unchanged** — all data is normalized to ORM models
2. **Replace data source** in each service:
   - `EventIntakeService` receives events from upstream (Anushka)
   - `DetectionPipeline` generates alerts from Sigma rules
   - `CorrelationEngine` groups alerts into incidents
   - `IntelEnrichmentService` adds threat intelligence
   - `InvestigationService` runs Phase 2 AI

3. **No code changes** to `seed_db.py` or ORM models needed

---

## 📊 Fake Data Structure

All fake data is pre-seeded with realistic values:

### Events
- 15 events from various hosts (web-prod, api-prod, jump-host, workstations)
- Log sources: Windows security, syslog, firewall, proxy
- Contains raw JSONB payloads matching upstream canonical event format

### Sigma Rules
- 5 rules covering: privilege escalation, PowerShell, brute force, DNS exfiltration, SMB lateral movement
- Each rule has MITRE technique tags (T1548, T1134, T1086, T1048, T1021)

### Alerts
- 26 alerts generated from rule matches on events
- Mapped to entities (users, hosts, IPs, domains)
- Statuses: open, investigating, resolved

### Incidents
- 5 incidents created by correlating alerts by entity
- Include MITRE techniques, IOC reputation results, risk scores
- Status distribution: open, investigating, resolved

### IOC Reputation Cache
- 5 cached IOC lookups (domains, IPs, file hashes)
- Simulates VirusTotal responses without API calls
- Includes malicious votes, threat labels, expiration timestamps

### KB Documents
- 5 knowledge base documents for RAG
- Types: MITRE technique details, threat reports
- Each includes a normalized embedding vector (384 dimensions)
- Stored as JSONB (pgvector extension not installed; can be migrated later)

### Investigations
- 5 investigation results (Phase 2 AI output)
- Timeline events, root cause narratives, risk assessments
- Recommendations and MITRE technique IDs

---

## ⚠️ Known Limitations

### pgvector Not Installed

The `kb_documents.embedding` column stores embeddings as JSONB arrays instead of pgvector's Vector type because:
- PostgreSQL 17 doesn't have pgvector extension installed on your server
- Migration uses JSONB as a fallback
- **Full pgvector support** requires:
  1. PostgreSQL server-side installation: `CREATE EXTENSION vector;`
  2. Update migration to use `Vector(384)` type
  3. Re-run migration

To enable pgvector later:
1. Install on PostgreSQL server: `sudo apt-get install postgresql-17-pgvector`
2. Update `alembic/versions/94f1a9757085_*.py` line 96:
   ```python
   # Change FROM:
   sa.Column('embedding', postgresql.JSONB(...), nullable=False),
   # Change TO:
   import pgvector.sqlalchemy
   sa.Column('embedding', pgvector.sqlalchemy.Vector(384), nullable=False),
   ```
3. Create new migration: `alembic revision --autogenerate -m "Add pgvector support"`
4. Apply: `alembic upgrade head`

---

## 🔧 Configuration Files

### alembic/env.py

**Key changes made:**
- Imports ORM `Base` for autogenerate support
- Reads database config from `GADIEL_DB_*` environment variables (not `alembic.ini`)
- Uses `psycopg2` for sync database operations during migrations
- Loads `.env` via `python-dotenv`

### alembic.ini

**Key changes made:**
- Updated sqlalchemy.url to note that it reads from environment variables
- Working directory stays as project root

---

## 📝 Usage Examples

### Example 1: Test Detection Pipeline

```python
from detection.models.db import async_session_factory
from detection.models.orm import EventORM, AlertORM
from sqlalchemy import select

async def test_detection():
    async with async_session_factory() as session:
        # Get all events
        result = await session.execute(select(EventORM).limit(5))
        events = result.scalars().all()
        print(f"Found {len(events)} events")
        
        # Get alerts for first event
        if events:
            event_id = events[0].event_id
            result = await session.execute(
                select(AlertORM).where(AlertORM.event_id == event_id)
            )
            alerts = result.scalars().all()
            print(f"Event {event_id} has {len(alerts)} alerts")

asyncio.run(test_detection())
```

### Example 2: Query Incidents by Status

```python
from detection.models.orm import IncidentORM
from sqlalchemy import select

async def get_open_incidents():
    async with async_session_factory() as session:
        result = await session.execute(
            select(IncidentORM).where(IncidentORM.status == "open")
        )
        return result.scalars().all()
```

### Example 3: Vector Search (When pgvector is enabled)

```python
from detection.ai.rag.retriever import Retriever

retriever = Retriever(embed_fn=embed_func)
results = await retriever.similarity_search(
    query="privilege escalation techniques",
    top_k=3,
    doc_type="mitre"  # Optional filter
)
for doc in results:
    print(f"Title: {doc.title}")
    print(f"Content: {doc.content[:200]}...")
```

---

## 🎓 Architecture: Data Flow

### Fake Data Generation Flow

```
seed_db.py
    ↓
detection/services/fake_data_generator.py
    ├── generate_embedding()           → Random normalized vectors (384 dims)
    ├── generate_fake_event()          → Canonical event schema
    ├── generate_fake_alert()          → Alert from event + rule match
    ├── generate_fake_incident()       → Incident from correlated alerts
    ├── generate_fake_ioc_reputation() → VT-like reputation cache
    ├── generate_fake_kb_document()    → RAG document + embedding
    └── generate_fake_investigation()  → Phase 2 AI result
    ↓
detection/models/orm.py
    ├── EventORM
    ├── SigmaRuleORM
    ├── AlertORM
    ├── IncidentORM
    ├── IocReputationCacheORM
    ├── KnowledgeDocumentORM
    └── InvestigationORM
    ↓
PostgreSQL gadiel_soc database
    (7 tables with proper relationships & indexes)
```

---

## ✨ Next Steps: Phase Testing

Your system is now ready to test:

1. **Detection Phase** → Add custom Sigma rules, test with fake events
2. **Enrichment Phase** → Verify MITRE mapping, IOC caching, risk scoring
3. **Correlation Phase** → Test incident grouping by entity
4. **Investigation Phase** (Phase 2) → Verify AI agent outputs
5. **RAG Phase** → Test knowledge base retrieval (when pgvector installed)

All fake data is compatible with real data later—just swap the data source without schema changes.

---

## 🆘 Troubleshooting

### "No such table" Error

**Problem:** ORM says table doesn't exist
**Solution:**
```bash
alembic upgrade head  # Ensure all migrations applied
```

### "OperationalError: Cannot connect"

**Problem:** Database connection fails
**Solution:** Verify `.env` file has correct credentials
```bash
echo $GADIEL_DB_HOST, $GADIEL_DB_PORT, $GADIEL_DB_USER, $GADIEL_DB_PASSWORD
```

### "pgvector type not available"

**Problem:** kb_documents embedding column is JSONB, not Vector
**Solution:** Expected for now. See "pgvector Not Installed" section above.

### Can't import modules

**Problem:** `ModuleNotFoundError: No module named 'detection'`
**Solution:** Run from project root with venv activated:
```bash
cd c:\Users\lenovo\Desktop\gadiel-soc
.\venv\Scripts\Activate.ps1
python seed_db.py
```

---

## 📞 Quick Reference Commands

```bash
# Activate venv
.\venv\Scripts\Activate.ps1

# Seed fake data
python seed_db.py

# Clear & re-seed
python seed_db.py --clear

# Generate new migration (if schema changes)
python -m alembic revision --autogenerate -m "Description"

# Apply pending migrations
python -m alembic upgrade head

# View migration history
python -m alembic history

# Start FastAPI server (with tables pre-created)
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

---

## Summary

✅ **Database:** PostgreSQL 17, gadiel_soc database, 7 tables created  
✅ **Migrations:** Alembic v1.13+ configured for async + environment variables  
✅ **Fake Data:** 61 records seeded across all tables (no external API calls)  
✅ **Compatibility:** Schemas are final; real data layers can plug in later  
✅ **Testing:** Ready to test all phases (detection, enrichment, correlation, investigation)

Your Gadiel SOC Bhakti layer is fully operational! 🚀
