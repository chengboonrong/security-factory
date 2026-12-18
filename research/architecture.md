# Candidate architecture (v0.4, preliminary)

This builds on HANDOFF.md "Candidate architecture" and on the decisions in [audit-feasibility.md](audit-feasibility.md). Every choice here is a preliminary ADR under [adr/](adr/). Crate facts (licence, pinned SHA, activity) are in [sources.md](sources.md). No code has been written, and nothing has been benchmarked.

## Roles (one binary each)

```
               securityctl (admin CLI, mTLS client)
                      │
   browser ── HTTPS ──┤
                      ▼
 ┌──────────────────────────── securityd ─────────────────────────────┐
 │ API+embedded UI │ inventory │ audit scheduler │ ingest (bounded)   │
 │ detection (L0 rules: own checks, Sigma, YARA-X) │ correlation (L1) │
 │ findings+evidence store (SQLite) │ policy (Cedar) │ workflow/approvals │
 │ external-tool adapters (subprocess, optional) │ AI gateway (optional, off) │
 └───────┬──────────────────────────────────────────────┬─────────────┘
         │ mTLS, signed jobs                            │ local socket, signed approved action
         ▼                                              ▼
  security-agent (per endpoint)                 security-executor (separate process/user)
  read-only checks + telemetry,                 only runs actions with a valid approval,
  local spool (SQLite), no actions              allow-listed action types, own audit log
```

| Role | Runs as | Writes to the system? | Notes |
|---|---|---|---|
| `securityd` | unprivileged service user | No | Modular monolith (Tokio + axum). Audit and monitoring are separate modules with separate queues, so a scan peak cannot starve ingestion (ADR-0001) |
| `security-agent` | minimum needed per OS (Linux: capabilities, not root, where eBPF allows; Windows/macOS: service/daemon, see open questions) | No | Native checks + telemetry; bounded spool; obeys server-sent scope (ADR-0001, ADR-0004) |
| `security-executor` | separate privileged account, separate binary | Yes, but only from allow-listed action templates | Verifies the approval signature and the Cedar decision again on its own side. It never trusts securityd alone (ADR-0002) |
| `securityctl` | admin's user | No (talks to API) | Enrolment, scope management, break-glass emergency stop |

## Data flow for a finding

1. The scheduler, a change trigger, CI or an operator starts an **audit job** with an explicit **scope**: assets, check sets, and `read_only` vs `active`.
2. The agent, a server-side check or an external-tool adapter produces raw results. These are **untrusted input**: parsed with size limits and never executed.
3. Results are normalised into the internal **Finding** (ADR-0007), with evidence blobs stored content-addressed and hash-chained (ADR-0003).
4. L0 rules and L1 correlation set severity and confidence. If AI is enabled, it may add an explanation and a *proposed* remediation, marked as AI-generated (ADR-0006).
5. A remediation becomes an **action request**. Cedar evaluates it (ADR-0005). If policy requires it, a human approves in the approval inbox. The executor runs it, and a **verification** audit re-checks the finding.

## Storage

SQLite (rusqlite, `bundled`) holds hot data in WAL mode, one database per role. Evidence blobs are kept on the filesystem, addressed by BLAKE3 hash. Optional cold storage is Parquet+Zstd, queried with DataFusion behind a cargo feature. redb is **not** selected: one embedded engine is simpler, and redb would be reconsidered only if agent spool benchmarks show SQLite is too heavy (ADR-0003).

## Standards

- **Internal finding model** maps to **SARIF 2.1.0** for code, web and mobile artifact findings (CI integration) and to **OCSF 1.10** findings classes for everything else. Verified at `ocsf/ocsf-schema@46ec52ee`: Vulnerability Finding (uid 2), Compliance Finding (3), Detection Finding (4), Application Security Posture Finding (7); Security Finding (1) is deprecated since 1.1.0.
- **SBOM**: CycloneDX first (permissive Rust crate available), SPDX export later.
- **Rules**: our own declarative check format; Sigma (rsigma) for log detection; YARA-X for files.
- **Mappings** (CWE, CVE, CVSS, CIS, OWASP ASVS/MASVS, NIST CSF) are stored as references on each rule, not as separate engines.

## Constraint check

Each non-negotiable constraint in HANDOFF.md is checked against this design. **FLAG** marks a conflict or risk that needs a decision.

| Constraint | Status | Detail |
|---|---|---|
| Rust-first, modular monolith, single binary per role | OK | Four binaries; securityd is one process with modules |
| No mandatory Docker/K8s/Kafka/Redis/Elasticsearch/external DB | OK | SQLite embedded. Fleet (MySQL+Redis), Wazuh (indexer) and nano (Docker, PostgreSQL, Valkey) were rejected as core for this reason |
| No mandatory Python/Node | **FLAG** | Runtime is fine. However, the embedded Svelte/TypeScript UI needs **Node at build time**. Decide whether build-time Node is acceptable, or use a prebuilt and checked-in UI bundle, or a Rust/HTML UI (e.g. server-rendered with htmx). Prowler, MobSF, SSLyze, Semgrep and ZAP need Python or Java, so they are optional External tools only |
| No mandatory LLM; AI never authorises itself | OK by design | AI gateway is off by default, and AI output can only create *requests* (ADR-0005, ADR-0006). This must be enforced in the executor, not only in the UI |
| Vendor-neutral | **FLAG (minor)** | macOS real-time telemetry depends on an Apple-granted entitlement. Without it the agent can only poll. This is a platform dependency, and nothing can remove it |
| Resource-bounded (agent ≤30 MB RSS, ≤15 MB binary) | **FLAG (unmeasured)** | YARA-X + an eBPF loader + a Sigma engine + rustls in one agent binary could exceed 15 MB. No measurement yet. Wasmtime and DataFusion are kept out of the agent entirely. Benchmark plan needed |
| Least privilege | **FLAG** | Some endpoint reads need admin/SYSTEM on Windows (e.g. BitLocker status, security log), and eBPF needs CAP_BPF/root on Linux. The agent is read-only, but it is privileged on those platforms. Mitigations: minimal capability set on Linux; on Windows, a split read-helper is an option to evaluate |
| Never discard critical evidence to meet budgets | OK by design | Bounded queues shed *telemetry* by priority but never findings and evidence. They spill to disk and back-pressure instead (ADR-0003) |
| Apache-2.0 candidate | **FLAG (eBPF)** + OK, with care | **The Linux agent will ship GPL-licensed eBPF bytecode.** The kernel gives GPL-only helpers only to programs whose licence string passes `license_is_gpl_compatible()`. Verified at `torvalds/linux@93204efc`: `include/linux/license.h` accepts only "GPL", "GPL v2", "GPL and additional rights", "Dual BSD/GPL", "Dual MIT/GPL" and "Dual MPL/GPL", and `kernel/trace/bpf_trace.c` marks `bpf_probe_read_kernel` and `bpf_perf_event_output` `.gpl_only = true`. Pulsar uses the same split (Apache-2.0 userspace, GPL-2.0 probes). Decision in ADR-0001: probes are separate source files under `GPL-2.0-only OR MIT` with licence string "Dual MIT/GPL", and the release NOTICE says so. Userspace stays Apache-2.0. Not yet reviewed by counsel. Beyond that, all proposed **linked** userspace crates are permissive (MIT/Apache/BSD/ISC/CC0, MPL-2.0 file-level for VRL if used). GPL/AGPL tools are External only. Watch: rmcp is in an MIT→Apache transition (both apply), Regorus's manifest says `MIT AND Apache-2.0 AND BSD-3-Clause`, semgrep-rules and SigmaHQ rules carry non-OSI or attribution licences |
| Read-only by default; active testing scoped; remediation separately authorised | OK by design | `read_only` vs `active` is part of job scope; the executor is a different binary and a different authorisation (ADR-0002) |

## ADR index

| ADR | Title | Status |
|---|---|---|
| [0001](adr/0001-process-topology.md) | Process topology: four role binaries, modular monolith | Proposed |
| [0002](adr/0002-privileged-executor.md) | Isolated executor and approval chain | Proposed |
| [0003](adr/0003-storage.md) | Storage: SQLite hot, optional Parquet cold, hash-chained evidence | Proposed |
| [0004](adr/0004-transport-identity.md) | Enrolment, mTLS, scoped credentials, signed updates | Proposed |
| [0005](adr/0005-policy-engine.md) | Policy engine: Cedar for authorisation, Regorus deferred | Proposed |
| [0006](adr/0006-ai-layer.md) | Optional AI layer behind a read-only tool boundary | Proposed |
| [0007](adr/0007-finding-schema.md) | Internal finding model with SARIF and OCSF export | Proposed |
| [0008](adr/0008-external-tools.md) | External tool adapters as untrusted subprocesses | Proposed |

## Open questions

1. Is build-time Node acceptable for the UI? (constraint FLAG)
2. Should the macOS agent ship without the Endpoint Security entitlement, polling only, until Apple grants it?
3. Is the agent binary budget of ≤15 MB met with YARA-X and eBPF included? (benchmark)
4. On Windows, can the agent run as a non-SYSTEM service plus a small privileged read-helper?
5. What is the license-review owner and process for rule content (Sigma DRL, Semgrep Rules License, CIS text)?
