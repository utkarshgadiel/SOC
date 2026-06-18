CREATE TABLE IF NOT EXISTS ingestion_runs (
    run_id TEXT PRIMARY KEY,
    dataset_archive TEXT NOT NULL,
    output_dir TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ NOT NULL,
    limit_per_file INTEGER,
    total_files INTEGER NOT NULL,
    total_records BIGINT NOT NULL,
    total_malicious_records BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ingestion_run_files (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES ingestion_runs(run_id) ON DELETE CASCADE,
    source_file TEXT NOT NULL,
    normalized_output TEXT NOT NULL,
    bulk_output TEXT NOT NULL,
    topic_output TEXT NOT NULL,
    records BIGINT NOT NULL,
    malicious_records BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ingestion_run_files_run_id
    ON ingestion_run_files (run_id);
