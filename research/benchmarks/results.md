# Benchmark results (v0.5, first run)

First, cheapest measurements from [plan.md](plan.md): E1 (binary size), E2 (idle RSS), E3 (SQLite insert EPS), plus E1b (Rustinel release sizes). All numbers below are **Verified** in the sense of "measured by us on this machine on this day"; what they imply for the budgets is marked Hypothesis. Raw output, unedited: [raw/2026-12-18-macos-m1max.txt](raw/2026-12-18-macos-m1max.txt).

## Environment

| Item | Value |
|---|---|
| Date | 2026-12-18 (run started 05:55 UTC) |
| Machine | Apple M1 Max, 10 cores (8 performance + 2 efficiency), 64 GiB RAM, internal SSD, on AC power |
| OS | macOS 27.3 (build 26C62), arm64 |
| Toolchain | rustc 1.100.0 (0ef1bc386 2026-11-09), cargo 1.100.0 |
| Crates (from `Cargo.lock`) | yara-x 1.25.0 (wasmtime 48.0.12, cranelift-codegen 0.135.12, pulley-interpreter 48.0.12), rusqlite 0.44.0 with libsqlite3-sys 0.41.0 bundling SQLite 3.55.0, tokio 1.54.2, rustls 0.23.49 with ring 0.17.14, sysinfo 0.40.5, serde_json 1.0.157 |
| Isolation | Scratch directory under `/tmp`, outside the repo. No network use by the programs (nothing opens a socket); crates were downloaded from crates.io by cargo |
| Other load | Interactive desktop session; no builds running during measurement |
| Sources | [experiments/](experiments/): `hello.rs`, `yarax.rs` (also used for `yarax-pulley`), `skeleton.rs`, `sqlite_eps.rs`, `profiles.toml`, `Cargo.lock`, `measure.sh`, `e1b_rustinel_sizes.sh` |

Command: `sh research/benchmarks/experiments/measure.sh <target-dir> <scratch-dir>` after building every program with `--profile release` and `--profile size` (see plan.md for the exact setup).

## E1: binary size (macOS arm64, stripped)

| Binary | `release` (bytes) | `size` (bytes) | `size` in MB (10^6) |
|---|---:|---:|---:|
| hello (baseline) | 343,024 | 285,984 | 0.29 |
| sqlite-eps (rusqlite, bundled SQLite) | 2,176,992 | 1,438,608 | 1.44 |
| yarax (YARA-X default) | 21,152,128 | 10,848,848 | 10.85 |
| yarax-pulley (YARA-X `pulley` feature) | 21,239,536 | 10,898,544 | 10.90 |
| skeleton (tokio, rustls/ring, rusqlite, sysinfo, serde_json, YARA-X) | 23,825,760 | 12,467,920 | 12.47 |

Readings:
- **YARA-X alone is ~10.6 MB** of the 15 MB budget with the size profile (10.85 minus the 0.29 baseline). The size profile halves it (21.2 to 10.8 MB).
- The `pulley` feature adds the interpreter but does not remove Cranelift: +50 KB, no saving.
- The skeleton is 12.47 MB, leaving **~2.5 MB** for everything not yet linked: Aya + probes (Linux), ferrisetw (Windows), endpoint-sec (macOS), rsigma, the mTLS client stack, the check engine and the update verifier. Hypothesis: that does not fit on every OS; to be measured per target (E1 on Linux and Windows). The headroom is optimistic: the skeleton builds a rustls `ClientConfig` but never performs a handshake (raw output `tls_versions=0`), so with fat LTO much of the TLS client path is probably not linked yet.

## E1b: Rustinel v1.12.0 release binaries

Script: [experiments/e1b_rustinel_sizes.sh](experiments/e1b_rustinel_sizes.sh) (re-run 2026-12-18, same numbers). Assets downloaded from the GitHub release and checked with `shasum -a 256 -c` against `rustinel-1.12.0-checksums-sha256.txt` (all OK). The minisign signature on that file was not checked (no minisign binary). Nothing was run.

| Asset | Binary as shipped | Stripped with `llvm-strip` |
|---|---:|---:|
| x86_64-unknown-linux-musl | 48,520,624 (static-pie, not stripped) | 35,898,792 |
| aarch64-apple-darwin (`Rustinel.app/Contents/MacOS/rustinel`) | 35,882,832 | 25,632,032 |
| x86_64-pc-windows-msvc (`rustinel.exe`) | 29,780,136 | not measured |

## E2: idle RSS (macOS, `size` profile)

Method: start the program, wait for `READY` plus 5 s, sample `ps -o rss=`; peak is `/usr/bin/time -l` "maximum resident set size" at exit. Three runs each; median (range). YARA rule sets are generated: rule *i* has one text string and one hex pattern; the program compiles the rules, scans a 1 MiB buffer once and idles.

| Program | Idle RSS KiB, median (range) | Peak MiB | 1 MiB scan µs, median |
|---|---:|---:|---:|
| hello | 1,536 (1,536 to 1,536) | 1.5 | - |
| yarax, 1 rule | 10,560 (10,560 to 10,624) | 10.3 | 139 |
| yarax-pulley, 1 rule | 11,136 (11,104 to 11,264) | 10.9 | 130 |
| yarax, 100 rules | 12,416 (12,304 to 13,136) | 12.1 | 842 |
| yarax-pulley, 100 rules | 13,152 (13,072 to 13,152) | 12.8 | 875 |
| yarax, 1,000 rules | 20,032 (20,016 to 20,768) | 19.6 | 898 |
| yarax-pulley, 1,000 rules | 20,208 (19,904 to 20,240) | 19.7 | 980 |
| yarax, 10,000 rules | 90,320 (90,144 to 93,120) | 88.2 | 1,316 |
| yarax-pulley, 10,000 rules | 90,560 (90,416 to 90,720) | 88.4 | 2,255 |
| skeleton (1,000-row spool, ~1,250-process snapshot kept, 100 rules) | 30,848 (30,752 to 30,848) | 30.1 | - |

Readings:
- RSS grows roughly 7 to 8 KiB per compiled rule of this shape. **10,000 rules (the size of a large public YARA pack) cost ~90 MB**, three times the whole agent budget. Hypothesis: the agent must ship a small, curated YARA set (hundreds of rules), and large scans belong to an on-demand scanner process that exits afterwards (E9).
- Pulley costs ~70% more scan time at 10,000 rules (2,255 vs 1,316 µs per MiB) and about the same memory. It matters only on macOS under Endpoint Security.
- The skeleton already sits at **~30.1 MiB (31.6 MB)**, at the 30 MB budget before any sensor is added. Part of that is the kept process snapshot (`sysinfo` with all ~1,250 processes). Hypothesis: dropping the snapshot after use and a smaller rule set bring it well below; measure in the next round.
- macOS `ps` RSS includes resident shared-library pages; Linux `VmRSS` and Windows working set are not directly comparable (plan rule 4).

## E3: SQLite insert throughput (WAL, ~500-byte rows)

Each row: integer timestamp, host (20 distinct), kind (5 distinct), body ~450 to 500 bytes. Three runs each; median (range). File size is database plus WAL after the run.

| Rows | Batch (rows/txn) | `synchronous` | Secondary indexes | Rows/s median (range) | Bytes on disk |
|---:|---:|---|---:|---:|---:|
| 200,000 | 1 | NORMAL | 0 | 79,392 (79,384 to 81,226) | 102,489,712 |
| 1,000,000 | 100 | NORMAL | 0 | 449,664 (443,530 to 476,167) | 494,366,488 |
| 1,000,000 | 1,000 | NORMAL | 0 | 534,767 (528,149 to 534,975) | 493,700,688 |
| 1,000,000 | 10,000 | NORMAL | 0 | 509,675 (502,463 to 512,227) | 497,643,920 |
| 1,000,000 | 1,000 | NORMAL | 2 | 268,581 (262,522 to 285,423) | 533,586,080 |
| 1,000,000 | 1,000 | FULL | 0 | 538,760 (525,477 to 546,307) | 493,700,688 |
| 1,000,000 | 1,000 | FULL | 2 | 277,707 (270,875 to 278,302) | 533,586,080 |
| 20,000 | 1 | FULL | 0 | 9,316 (7,036 to 12,866) | 13,561,360 |

Readings:
- Batched inserts reach **~0.5 million rows/s** on this machine; two secondary indexes halve that. A pilot of 20 devices at a generous 100 events/s each is 2,000 events/s, two orders of magnitude below. Hypothesis: SQLite is not the bottleneck for the pilot (H6); the 1 vCPU / 1 GB VM run must confirm it.
- Per-row commits are the cliff: 79k rows/s with NORMAL, ~9k rows/s with FULL. Ingest must batch (ADR-0003 already says so).
- **Caveat**: `FULL` equals `NORMAL` at batch 1,000 here. On macOS SQLite's sync uses `fsync()`, which does not force the drive cache to media unless `PRAGMA fullfsync` is on, so these FULL numbers overstate durable throughput. The durability experiment (E10) must run on Linux and with `fullfsync` on macOS.
- Disk: ~494 bytes per row without indexes, ~534 with two. One million events ≈ 0.5 GB, so retention needs a byte budget, not just days.

## What this changes

| Hypothesis | Status after this run |
|---|---|
| H1 agent ≤15 MB | **At risk.** YARA-X alone ~10.6 MB; skeleton 12.47 MB before sensors. Rustinel is 25.6 to 35.9 MB stripped. See [decisions-needed.md](../decisions-needed.md) D2 |
| H2 agent idle RSS ≤30 MB | **At risk.** Skeleton ~30 MiB with 100 rules and a kept process snapshot; rule count dominates |
| H6 SQLite keeps up with the pilot | **Likely** (Hypothesis): ~0.5 M rows/s batched on the Mac; VM confirmation pending |
| H3, H4, H5, H7, H8 | Not measured yet (plan E4 to E12) |
