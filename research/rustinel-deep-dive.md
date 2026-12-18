# Rustinel deep dive (v0.5)

Code-level read of [Karib0u/rustinel](https://github.com/Karib0u/rustinel) as the base candidate for `security-agent` (ADR-0001 asked: "Evaluate Rustinel before writing an agent from scratch").

- **Pinned commit**: `91b58782bd78a6747765696b628cea0940b4efe3` (2026-12-17, `main`, crate version `1.13.0-rc.1`). This is the same commit pinned in v0.4 [sources.md](sources.md); HEAD had not moved on 2026-12-18.
- **Method**: source tarball from the GitHub API, read with grep and file reads; docs under `docs/` at the same commit; release assets of **v1.12.0** (2026-11-27) downloaded and checked against the release's SHA-256 file (the minisign signature on that file was **not** checked: no minisign binary on the test Mac). Nothing was built, installed or run.
- Labels as in sources.md: **Verified** (read in source or docs at the pinned commit, or measured by us), **Claim** (Rustinel's own docs, not tested), **Hypothesis** (ours).

## Verdict

| Option | Fit | Recommendation |
|---|---|---|
| Fork Rustinel as `security-agent` | Strong detection core, but 2 to 3 times over the binary budget, runs fully privileged, has active response, ECS output, no server transport and no audit checks. A fork would carry ~130k lines of single-maintainer code | **No, not now** |
| Use as a library | No library API: not on crates.io (Verified: crates.io returns "crate `rustinel` does not exist"), 29 `pub mod` in `src/lib.rs` with no stability promise | **No** |
| **Run alongside as an optional External sensor** | Apache-2.0, signed releases, ECS NDJSON alerts over HMAC-signed webhooks. securityd ingests them like any External tool (ADR-0008). Our agent stays small and read-only for audit checks | **Yes for MVP telemetry**, opt-in per host |
| Reference design | Many patterns worth copying (below) | **Yes** |

The main reasons, all Verified below: binary size (stripped 25.6 MB macOS arm64, 35.9 MB Linux x86_64), privilege (uid 0 / LocalSystem / root), and scope (Rustinel declares inventory and exposure out of scope; those are our audit engine's core).

## Architecture (Verified from `docs/architecture.md` and `src/`)

- **One binary**, `rustinel`, with subcommands (`run`, `setup`, `doctor`, `rules`, `update`, `capture`, `replay`). Tokio runtime. ~130k lines of Rust in 298 files including tests; 1,481 `#[test]` functions.
- **Event path**: platform sensor → bounded `sensor_events` channel → `HostState` enrichment into a provenance-carrying `CanonicalEvent` → admission router → Sigma/IOC detection. Separate bounded queues for artifact work: image jobs (256) and written-file jobs (8,192), with a 250 ms settle window, so file writes cannot starve image scans.
- **Detection**: Sigma via `rsigma-parser`/`rsigma-eval` 0.29 (the same MIT engine ADR-0005 picked), YARA-X 1.21 for files and optional process memory, IOC lists (hashes, domains, IPs). Rules hot-reload; correlation state resets on reload (Claim, `docs/limitations.md`).
- **Sensors** (`src/sensor/`):
  - Windows: ETW via `ferrisetw` 1.2 plus Event Log channels (Security, Defender, PowerShell, etc.).
  - Linux: Aya 0.16 eBPF, 55 tracepoints, 7 kprobes, 1 kretprobe, 2 fentry, 8 fexit, ring buffers; auth via journal/auth log.
  - macOS: Endpoint Security via `endpoint-sec` 0.6 (HarfangLab), network and DNS from packet capture on `/dev/bpf*`.
- **Output**: alerts as ECS 9.6.0 NDJSON files (`logs/alerts.json.<date>`) and optional webhooks, one POST per alert, HMAC-SHA256 signed with a timestamp, at-least-once with a delivery ID (Claim, `docs/output.md`). No OCSF. Sigma `author` is carried as `rule.author` (truncated at 512 bytes), which helps DRL 1.1 attribution ([licensing.md](licensing.md)).
- **Updates**: `rustinel update` and `rustinel rules` accept only artifacts signed with a minisign key built into the binary (`minisign-verify`), then check SHA-256; macOS also checks the Apple Team ID (Claim, `docs/security.md`; `minisign-verify` and `self-replace` in Cargo.toml Verified).
- **Input trust**: refuses config, rule folders and IOC files that a non-owner, non-admin account can write, including parent folders (Claim, `docs/security.md`; implemented in `src/utils/trust.rs`, 1,054 lines).
- **Loss accounting**: each queue counts drops; a loss alert per stage and category per 60 s window (Claim, `docs/output.md`).

## Privilege model (Verified)

| Platform | How it runs | Evidence |
|---|---|---|
| Linux | systemd `User=root` with `CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_SYS_RESOURCE CAP_KILL CAP_SYS_PTRACE CAP_DAC_READ_SEARCH`, `NoNewPrivileges=true` | `rustinel.service` |
| Windows | Service with `account_name: None`, which Windows runs as LocalSystem | `src/platform/windows.rs` (`ServiceInfo`); LocalSystem default is from the Win32 `CreateService` docs (Claim, not re-read) |
| macOS | root LaunchDaemon (`com.rustinel.agent.plist`), signed `Rustinel.app` with `com.apple.developer.endpoint-security.client`, plus Full Disk Access | `packaging/macos/` |

Notes:
- On Linux the bounding set drops `CAP_SYS_ADMIN` and `CAP_DAC_OVERRIDE`, but uid 0 still owns most system files, so this is "root with fewer capabilities", not an unprivileged agent. `CAP_KILL` and `CAP_SYS_PTRACE` exist for active response and memory scanning; our read-only agent would drop both (Hypothesis: the rest is the minimum for eBPF plus `/proc` enrichment, per `docs/installation.md`).
- **Active response** (`src/response/mod.rs`, 1,402 lines) kills processes on alert severity. Off by default (Claim). Our agent must not contain it at all (ADR-0002: actions only in `security-executor`), so a fork would delete or feature-gate it.
- macOS: the entitlement belongs to Rustinel's Apple Developer team (Team ID `37TYDYTJ3M` in `docs/security.md`). A fork cannot reuse it; we would need our own grant. It does show that Apple grants this entitlement to an independent open-source project: the v1.12.0 `Rustinel.app` is notarised, signed with an individual's Developer ID for that team, and its embedded provisioning profile grants `com.apple.developer.endpoint-security.client` (Verified locally with `codesign -d --entitlements` and `security cms -D`; nothing was run). See [decisions-needed.md](decisions-needed.md).
- macOS YARA-X runs on the **Pulley interpreter**, because "Endpoint Security clients cannot use hardened runtime relaxation entitlements" (Cargo.toml comment, Verified). This means slower YARA scans on macOS (Hypothesis) and affects our own agent too, if it uses ES.

## Platform support (Claim, `docs/installation.md`, `docs/coverage.md`)

| Platform | Versions | Telemetry |
|---|---|---|
| Windows | 10, 11, Server 2016+ (x64) | Process, network, file, DNS, registry, image load, PowerShell, WMI, services/tasks, security audit, Defender, driver loads |
| Linux | kernel 5.8+, x86_64 and arm64, tracefs, BTF for some fields | Process, network, file, DNS (port 53), auth (sshd, sudo, su, PAM) |
| macOS | 11+, Apple Silicon (Intel best effort) | Process, network (packet capture, best-effort process match), file, DNS queries |

No Windows on ARM, no BSD, no mobile (deliberate).

## Gaps against our agent requirements

Requirements from HANDOFF.md, [architecture.md](architecture.md) and ADR-0001/0002/0003/0004.

| Requirement | Rustinel | Gap | Label |
|---|---|---|---|
| Binary ≤15 MB | v1.12.0 release: Linux x86_64 musl 48.5 MB (35.9 MB stripped), macOS arm64 35.9 MB (25.6 MB stripped), Windows x64 29.8 MB | **2 to 3 times over** | Verified (measured, [benchmarks/results.md](benchmarks/results.md)) |
| Idle RSS ≤30 MB, CPU ≤1% | No RSS target published; Linux idle CPU target "median below 3%, p95 below 8%" (`docs/benchmarking.md`) | Unknown RSS; CPU target 3 times looser than ours | Claim / unmeasured |
| Read-only, no actions | Active response (kill) in the same binary | Remove | Verified |
| Least privilege | Root/LocalSystem everywhere | Same as any eBPF/ETW/ES sensor; our split (audit agent vs telemetry sensor) limits blast radius | Verified |
| Audit checks (posture, encryption, accounts, software, browsers, AI tools) | "Rustinel collects no software inventory and no vulnerability exposure data" (`docs/coverage.md`, "Not in scope") | Entire audit engine missing | Verified (docs) |
| mTLS to securityd, enrolment, server-sent scope | None. Files and webhooks only; config is local | Missing | Verified |
| Never drop findings | "If the alert file's own queue is full, the loss alert is dropped like any other alert"; webhook queues drop when full | Alerts can be dropped (counted). Our rule: findings spill to disk, never drop | Claim (docs) |
| Durable local spool | No; alert file plus in-memory webhook queue; 5 s drain at shutdown | Missing | Claim (docs) |
| OCSF / internal finding model | ECS 9.6.0 | Mapping layer needed in securityd | Verified |
| Signed updates | minisign + SHA-256 + Apple Team ID | Matches ADR-0004; reuse the pattern | Verified |
| Apache-2.0, clean | Userspace Apache-2.0. **eBPF crate declares `license = "Apache-2.0"`, has no `license` ELF section, and calls GPL-only helpers** (below) | Licence inconsistency to fix before any reuse of probes | Verified |

### The eBPF licence issue (Verified)
- `ebpf/Cargo.toml` and `ebpf-common/Cargo.toml` declare `license = "Apache-2.0"`. No file in the repo contains "GPL" (grep of the whole tree).
- `ebpf/src/` defines no `#[link_section = "license"]`. Aya's template does (`b"Dual MIT/GPL\0"`, [licensing.md](licensing.md)).
- `aya-obj` 0.6.0 (the version in Rustinel's `Cargo.lock`), `src/obj.rs` line 414: if the object has no `license` section, the loader uses `CString::new("GPL")`. So the kernel is told "GPL" for code whose source licence is Apache-2.0.
- The probes call `bpf_probe_read_kernel` (11 direct calls, plus 1 call to `bpf_probe_read_kernel_str_bytes`), which the kernel marks `gpl_only` (v0.4, Verified at `torvalds/linux@93204efc`). Without the "GPL" default they would not load.
- Consequence for us: we cannot copy these probes into a `GPL-2.0-only OR MIT` directory without the author's permission, because Apache-2.0 code cannot be relicensed by us (and Apache-2.0 vs GPL-2.0-only compatibility is a known open point: **Counsel**). Options: ask upstream to dual-license the probes (they are almost all one author's work: 478 of ~495 human commits), or write our own probes. This is worth raising upstream regardless; it is a finding about their project, not a judgement.

## Maintenance health (Verified, GitHub API, 2026-12-18)

| Signal | Value |
|---|---|
| Age | Created 2026-01-31; first release v0.1.0 on 2026-02-01 |
| Releases | 44 GitHub releases; latest stable v1.12.0 (2026-11-27), v1.13.0-rc.1 (2026-12-17); roughly one minor release a month |
| Commits (last 90 days) | 277 (Sep 58, Oct 129, Nov 62, Dec to the 18th 28) |
| Contributors | Karib0u 478 commits, dependabot 139, seven others with 1 to 6 each |
| External PRs merged | 18 (not by the owner or dependabot) |
| Issues | 41 open, 310 closed |
| Governance | `docs/code-signing-policy.md`: Authors, Reviewers and Approvers are all `Karib0u` |
| Supply chain | `deny.toml`, workflows `supply-chain.yml`, `zizmor.yml`, SignPath-signed Windows binary, Rust 1.98 MSRV, `warnings = "deny"` |
| Stars / forks | 560 / 68 |

Reading: very active and carefully engineered, but a **bus factor of one** and under a year old. That argues against making it a hard dependency of our core and for the External-sensor integration, which we can drop or swap without touching our agent.

## Patterns to reuse (Hypothesis: worth adopting)
1. Input trust check on every config and rule path, including parents (`src/utils/trust.rs`).
2. Separate bounded queues per work type with explicit drop counters and periodic loss alerts.
3. Minisign-signed rule catalog plus per-pack SHA-256, and a release key compiled into the binary.
4. `doctor` subcommand that checks privileges, entitlements, BTF and field availability, and reports silent rules (rules for data the platform never collects).
5. Reading a written file once by identity (inode / file ID), never by path alone, and fanning the bytes out to hashing, PE parsing and YARA.
6. HMAC-signed webhook with a delivery ID for idempotent ingest.

## What to do next
- Measure Rustinel idle RSS and CPU on a Linux VM (needs root and eBPF; not done on the Mac, see [benchmarks/plan.md](benchmarks/plan.md)).
- Prototype securityd ingest of Rustinel's ECS webhook into the internal finding model ([data-model.md](data-model.md)).
- Open an upstream issue about the eBPF `license` section (owner's call; outward-facing).
