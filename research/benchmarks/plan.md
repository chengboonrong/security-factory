# Benchmark plan (v0.5)

A reproducible plan for the performance hypotheses in HANDOFF.md. Results go in [results.md](results.md); experiment sources live in [experiments/](experiments/).

## Hypotheses under test

| ID | Hypothesis (HANDOFF.md) | Experiments |
|---|---|---|
| H1 | Endpoint agent binary ≤15 MB | E1 |
| H2 | Endpoint agent idle RSS ≤30 MB | E2, E4 |
| H3 | Endpoint agent low-load CPU ≤1% | E4, E5 |
| H4 | securityd idle RSS ≤256 MB, cold start ≤3 s | E6 |
| H5 | Pilot runs on 1 vCPU / 1 GB; typical 2 vCPU / 2 GB | E3, E6, E9 on sized VMs |
| H6 | SQLite hot storage keeps up with pilot ingest (5 to 20 devices) | E3, E8 |
| H7 | Never discard critical evidence to meet budgets | E10 |
| H8 | AI never authorises itself (correctness, not speed) | E7 |

Exclusions, as HANDOFF.md says: OS, optional external scanners and local inference are not counted in the budgets; they are measured separately where relevant.

## Rules for every run
1. **Isolated**: a temp directory outside the repo, or a disposable VM. No scanning or active testing of any network or host other than local loopback. No production data.
2. **Record**: hardware (CPU model, cores, RAM), OS and kernel version, power state for laptops, Rust toolchain, exact crate versions (`Cargo.lock`), build profile, full command line, and raw numbers.
3. **Repeat**: at least 3 runs, report the median and the range. Note anything else running.
4. **Same-machine comparisons only**: never compare numbers from different machines as if they were one series.
5. **Label** every number Verified (measured by us, here), Claim (someone else's number) or Hypothesis.

## Build profiles
- `release`: Cargo defaults plus `strip = true`.
- `size`: `opt-level = "s"`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`. This is the profile a shipped agent would use; `release` shows how much the profile buys.

## Experiments

| ID | What | How | Metric | Where | Status |
|---|---|---|---|---|---|
| E1 | Agent binary size per linked library | Minimal binaries: `hello` (baseline), `yarax` (YARA-X default, Cranelift JIT), `yarax-pulley` (YARA-X Pulley interpreter, needed under macOS Endpoint Security), `skeleton` (tokio + rustls/ring + rusqlite bundled + sysinfo + serde_json + YARA-X). Build both profiles; `ls -l`. Later: `cargo bloat --crates` for the breakdown, and Linux x86_64/aarch64 musl and Windows x64 targets | Stripped bytes | Mac (done), Linux and Windows VMs | **First results** |
| E1b | Rustinel release binary sizes | [experiments/e1b_rustinel_sizes.sh](experiments/e1b_rustinel_sizes.sh): download v1.12.0 assets, verify SHA-256 from the release checksum file, measure, `llvm-strip` a copy | Bytes | Any | **Done** |
| E2 | Agent idle RSS | Same binaries: run, wait for `READY` plus 5 s, take one RSS sample per run, three runs (`ps -o rss=` on macOS, `VmRSS` on Linux, `WorkingSet64` and `PrivateMemorySize64` on Windows). YARA rule count sweep 1, 100, 1,000, 10,000 | KiB RSS | Mac (done), VMs | **First results** |
| E3 | SQLite insert EPS | `sqlite-eps`: WAL, ~500-byte rows, batch 1 / 100 / 1,000 / 10,000, `synchronous` NORMAL / FULL, 0 or 2 secondary indexes, 200k to 1M rows | rows/s, bytes on disk | Mac (done), 1 vCPU / 1 GB VM | **First results** |
| E4 | Rustinel resource use | Its own `scripts/bench` on a Linux VM (root + eBPF; not possible on the Mac without the ES setup), default rules, idle and its synthetic workload | RSS, CPU %, drops | Linux VM | Planned |
| E5 | Agent CPU under low load | eBPF prototype (Aya) + fixed workload (e.g. 50 process starts/s, 200 file writes/s) for 10 min; `pidstat -u 1` | median and p95 CPU % | Linux VM | Planned |
| E6 | securityd idle RSS and cold start | axum + rusqlite + Cedar + embedded static UI skeleton; time from exec to first `200` on loopback `GET /healthz`; RSS after 60 s idle | ms, KiB | 1 vCPU / 1 GB VM, Mac | Planned |
| E7 | Cedar "AI never approves" invariant | Cedar schema with `Human`, `AiAgent`, `Service`; policy set; `cedar-policy-symcc` proof that no `AiAgent` request on `approve`/`execute`/`edit_policy`/`edit_scope`/`add_template` is permitted; plus eval latency per request | proof result; µs/request | Mac | Planned |
| E8 | Evidence hash chain | BLAKE3 hash + file write + evidence row insert for 1 KiB, 64 KiB and 1 MiB blobs | blobs/s, MiB/s | Mac, VM | Planned |
| E9 | Scan peak | YARA-X over a fixed local corpus (OS binaries directory copy) with a throttled worker; peak RSS and CPU | KiB, CPU % | Mac, VM | Planned |
| E10 | Crash recovery and loss | `kill -9` the spool writer mid-batch 100 times; count committed vs acknowledged rows; then power-loss simulation on a VM (hard reset) | lost acknowledged rows (target 0) | VM | Planned |
| E11 | Battery | macOS `powermetrics` energy impact of the agent over 1 h idle vs without | mW, energy impact | Mac laptop | Planned |
| E12 | Network and disk per event | Bytes per telemetry event over mTLS (loopback) and in the spool | bytes/event | Mac | Planned |

## Reproducing the first results (E1, E2, E3)

From a scratch directory outside the repo, with Rust installed:

```sh
mkdir -p /tmp/sf-bench && cd /tmp/sf-bench
for p in hello yarax yarax-pulley skeleton sqlite-eps; do cargo new -q --vcs none $p; done
(cd yarax && cargo add yara-x@=1.25.0)
(cd yarax-pulley && cargo add yara-x@=1.25.0 --features pulley)
(cd sqlite-eps && cargo add rusqlite@=0.44.0 --features bundled)
(cd skeleton && cargo add yara-x@=1.25.0 rusqlite@=0.44.0 --features rusqlite/bundled \
   && cargo add tokio@=1.54.2 --features rt,time,macros,net \
   && cargo add rustls@=0.23.49 --no-default-features --features ring,std,tls12 \
   && cargo add sysinfo@=0.40.5 serde_json@=1.0.157)
# copy experiments/<name>.rs to <name>/src/main.rs and append experiments/profiles.toml to each Cargo.toml
export CARGO_TARGET_DIR=/tmp/sf-bench/target
for p in hello yarax yarax-pulley skeleton sqlite-eps; do (cd $p && cargo build --profile release && cargo build --profile size); done
sh /path/to/repo/research/benchmarks/experiments/measure.sh /tmp/sf-bench/target
```

`measure.sh` prints one line per measurement; the numbers in results.md are its raw output.

The `cargo add` lines pin direct dependencies. For transitive ones, copy [experiments/Cargo.lock](experiments/Cargo.lock) (the `skeleton` lockfile; the other three experiments resolved identical versions for every crate they share with it) into each project before building, or run `cargo update --precise` for any crate that drifts.
