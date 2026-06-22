# Platform Layer Notes

This folder now contains the local platform pieces for Anushka's Phase 1 work:

- PostgreSQL metadata schema for ingestion runs
- manifest loader script for PostgreSQL
- root `docker-compose.yml` for OpenSearch, PostgreSQL, Redis, and Redpanda
- environment configuration through `.env.example`

Current milestone:

- ingestion and normalization contract in `ingestion/` and `schemas/`
- storage-ready outputs for OpenSearch and topic-ready outputs for Redpanda
- Phase 2 SQLite feature store and investigation query tooling
- Phase 3 safe playbook execution and hashed audit logging
