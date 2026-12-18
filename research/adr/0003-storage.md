# ADR-0003: Storage: SQLite hot, optional Parquet cold, hash-chained evidence

- Status: Proposed
- Date: 2026-12-18

## Context
The constraints forbid a mandatory external database. The handoff lists SQLite hot storage and optional Parquet/Zstd as candidates, with rusqlite or redb, and requires tamper-evident evidence.

## Decision
- **rusqlite** (MIT, verified at `rusqlite/rusqlite@bf5fe478`) with the `bundled` feature, WAL mode and one DB file per role. The agent uses the same engine for its spool.
- **Evidence** blobs are stored as files named by their BLAKE3 hash. Each evidence row holds `prev_hash`, which makes a per-asset hash chain, and the chain head is periodically signed. This is tamper-*evident*, not tamper-proof.
- **Cold storage** (optional, cargo feature): Parquet+Zstd partitions queried with DataFusion (Apache-2.0). Not compiled into the agent.
- **Back-pressure**: bounded queues. Under pressure, telemetry is sampled or dropped by priority, and every drop is counted and reported. Findings and evidence are never dropped. They spill to disk, or ingestion slows.
- **redb** (Apache-2.0 OR MIT, v5) is not selected now. Revisit only if a benchmark shows SQLite's agent spool cost is too high.

## Alternatives
- redb everywhere. Pure Rust, but it has no SQL, so ad-hoc queries and reporting need more code. Deferred.
- An embedded DuckDB. Its dependency weight and licence were not checked. Not evaluated.

## Consequences
- SQLite allows one writer at a time, so ingest must batch writes. EPS limits are unknown (benchmark plan).
- Retention policy must be explicit, because the disk budget is finite.

## Constraint flags
None.
