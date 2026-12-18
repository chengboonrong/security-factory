# Threat model of the candidate architecture (v0.5)

Scope: the four roles in [architecture.md](architecture.md) (`securityd`, `security-agent`, `securityctl`, `security-executor`) and the optional AI gateway, as decided in ADR-0001 to ADR-0008. Method: assets, trust boundaries, STRIDE per boundary, then the AI paths in detail. Everything here is **analysis (Hypothesis)**: nothing has been built or attacked. Facts it relies on are cited to the ADRs or to [rustinel-deep-dive.md](rustinel-deep-dive.md) and [licensing.md](licensing.md).

## System sketch

```
 [Admin browser]──TB1──┐            [Internet: feeds, updates, hosted AI]
 [securityctl]───TB2───┤                    │TB7            │TB6
                       ▼                    ▼               ▼
 ┌──────────────────────────── securityd (unprivileged) ─────────────────┐
 │ API/UI │ scheduler │ ingest │ store (SQLite+blobs, TB10) │ Cedar │     │
 │ approvals │ tool adapters ──TB5──▶ [external tool subprocess]         │
 │ AI gateway (off by default) ──TB6──▶ [AI model: local or hosted]      │
 └───────┬───────────────────────────────────────────┬──────────────────┘
         │TB3 mTLS                                   │TB4 local socket / mTLS
         ▼                                           ▼
 [security-agent] ──TB8── host OS/kernel      [security-executor] ──TB9── target host
 (privileged reader)                           (privileged writer)
```

## Assets

| ID | Asset | Why it matters | Property |
|---|---|---|---|
| A1 | Findings, evidence blobs, hash chains | Basis for every decision; contains secrets and personal data found on hosts | Integrity, confidentiality |
| A2 | Scoped audit credentials (DB, cloud, API) | Read access to customer systems (ADR-0004) | Confidentiality |
| A3 | Admin signing key (policy bundles, action templates), internal CA key, release signing key | Whoever holds them controls the executor, agent identity or updates | Confidentiality, integrity |
| A4 | Executor capability | The only component that writes to systems (ADR-0002) | Integrity, authorisation |
| A5 | Agent and ctl mTLS keys | Identity of each host and admin | Confidentiality |
| A6 | Cedar policy bundle, approval records, scopes | Define what may happen | Integrity, non-repudiation |
| A7 | Executor and securityd audit logs | Accountability | Integrity, availability |
| A8 | Rule packs, feeds, external tool binaries | Poisoned rules hide attacks; poisoned tools run code | Integrity |
| A9 | Endpoint telemetry about employees | Privacy and labour-law exposure | Confidentiality, minimisation |
| A10 | Monitoring availability (agent alive, ingest flowing) | Blind spots are the attacker's goal | Availability |
| A11 | AI provider keys, data sent to hosted AI | Cost abuse, data leak | Confidentiality |

## Actors
External network attacker; malware or an intruder with user or admin rights on an endpoint; a low-privilege UI user; a malicious or careless admin; an MSP operator with several tenants; attacker-controlled **content** (logs, files, web pages, app packages, repo text) that the system reads; a compromised upstream (crate, rule feed, tool release); the AI model itself, treated as untrusted.

## Trust boundaries and STRIDE

Mitigation column names the ADR that already covers it; **new** marks a mitigation that no ADR states yet (collected under "ADR changes proposed").

### TB1 Browser ↔ securityd API/UI
| STRIDE | Threat | Mitigation | ADR |
|---|---|---|---|
| S | Stolen session or password reuse lets an attacker approve actions | Approvals need a fresh WebAuthn/passkey assertion bound to the request hash, not just a session (**new**) | 0002 |
| T | CSRF or XSS changes scope or approves an action | Same-site cookies plus CSRF token; strict CSP; UI renders all tool and AI text as text, never HTML (**new**) | 0006 |
| R | Approver denies approving | Approval record signed with the WebAuthn assertion, stored in the hash chain | 0002, 0003 |
| I | Over-broad finding visibility (secrets in evidence) | Role-based views via Cedar; secrets in evidence stored redacted, raw value only by explicit reveal with audit (**new**) | 0005 |
| D | Expensive report queries stall ingest | Separate worker pools for API and ingest | 0001 |
| E | Viewer role reaches admin endpoints | Every API handler authorised by Cedar, deny by default | 0005 |

### TB2 securityctl ↔ securityd
| STRIDE | Threat | Mitigation | ADR |
|---|---|---|---|
| S | Copied admin client key | mTLS key in OS keychain or hardware token; short-lived certs | 0004 |
| T/E | `securityctl stop` (emergency stop) spoofed or blocked | Stop is signed by admin and also deliverable directly to the executor, not only via securityd | 0002 |
| R | Admin actions unattributed | Every ctl call logged with cert fingerprint | 0003 |

### TB3 security-agent ↔ securityd
| STRIDE | Threat | Mitigation | ADR |
|---|---|---|---|
| S | Rogue agent enrols with a leaked token | Single-use, short-lived, group-scoped tokens; key generated on host; admin sees new enrolments | 0004 |
| S | Attacker impersonates securityd to agents | Agents pin the internal CA | 0004 |
| T | Compromised host sends forged telemetry or "all clear" results | Results are evidence about that host only; cross-check with server-side and external checks; heartbeat and sequence numbers detect gaps | 0003, 0004 |
| T | **Compromised securityd orders agents to read arbitrary files** | Agent runs only compiled-in check types plus check packs signed by the **admin** key (offline), not by securityd; no "read any path" check (**new**) | 0001, 0004 |
| I | Telemetry intercepted | mTLS | 0004 |
| D | Flood from one agent | Per-agent rate limits and bounded queues; telemetry shed by priority, findings spilled not dropped | 0003 |
| E | Agent is privileged on the host (root caps, SYSTEM, root+FDA) | Agent is read-only: no action code linked (unlike Rustinel's active response); minimum capability set; separate executor | 0001, 0002 |

### TB4 securityd ↔ security-executor
| STRIDE | Threat | Mitigation | ADR |
|---|---|---|---|
| S | Forged action request | Requests signed by securityd **and** carry approval records signed by human approvers; executor verifies both | 0002 |
| T | Parameter tampering or template escape (shell metacharacters, path traversal) | Only typed templates; parameters validated by the executor; no shell | 0002 |
| R | Action denied after the fact | Executor's own append-only hash-chained log, chain head countersigned by securityd | 0002, 0003 |
| I | Executor leaks credentials in output | Output size-capped and scrubbed before return | 0002 |
| D | Executor flooded | Rate limit per template and target; executor fails closed | 0002 |
| E | **Compromised securityd** escalates through executor | Executor re-evaluates Cedar with the admin-signed bundle; a policy forbidding an action cannot be bypassed by securityd | 0002, 0005 |

### TB5 securityd ↔ external tool subprocess
| STRIDE | Threat | Mitigation | ADR |
|---|---|---|---|
| S | PATH hijack substitutes a fake tool | Absolute configured paths; record and check binary hash at first use (**new**) | 0008 |
| T | Malicious output (huge JSON, crafted SARIF) exploits the parser | Size and depth limits; structured parsers only | 0008 |
| I | Credentials leak via argv or tool logs | Env/stdin only; temp files 0600 in a jail dir, removed after | 0004, 0008 |
| D | Tool hangs or eats memory | Timeout, rlimits, output cap | 0008 |
| E | Tool exploited by audited content (e.g. a malicious APK in MobSF) | Low-privilege account, no network by default, working-dir jail | 0008 |

### TB6 AI gateway ↔ model, and model ↔ internal tools
See "AI paths" below. STRIDE summary: S (spoofed provider endpoint: TLS + pinned host), T (prompt injection through content: everything below), I (secrets sent to hosted model: redaction by default, local model option), D (cost exhaustion: token caps per job), E (self-escalation: Cedar invariant plus executor check).

### TB7 securityd ↔ internet (feeds, updates)
| STRIDE | Threat | Mitigation | ADR |
|---|---|---|---|
| S/T | Poisoned feed or rule pack suppresses detections | Signed rule catalogs (minisign, as Rustinel does), per-pack SHA-256, pinned sources | 0004, [licensing.md](licensing.md) |
| T | Malicious update | Release signature check plus version floor before swap | 0004 |
| I | Feed requests reveal what software the customer runs | Fetch whole feeds, not per-package queries, where the source allows | 0008 |
| D | Feed outage | Last good feed kept; staleness shown as a blind spot | 0008 |

### TB8 security-agent ↔ host OS
| STRIDE | Threat | Mitigation | ADR |
|---|---|---|---|
| T | Local admin kills agent, unloads eBPF, stops ETW | Cannot be prevented without kernel self-protection (Rustinel docs say the same). Detect: heartbeat gap and loss counters become a finding | 0003 |
| T | Writable config or rule folder lets a user disable checks | Refuse inputs writable by non-admin accounts (Rustinel input-trust pattern) | 0001 |
| I | Agent collects more personal data than needed | Collect metadata only (no browser history, cookies, mail); per-check data minimisation documented | audit-feasibility |
| E | Parser bug in the privileged agent (e.g. crafted PE or plist) | Memory-safe Rust; YARA-X; fuzz parsers; consider a non-root parsing child where the OS allows | 0001 |

### TB9 security-executor ↔ target host
Actions are allow-listed templates with verification audits afterwards (ADR-0002). Main residual risk: a legitimate, approved action that breaks production. Mitigations: dry-run where the template supports it, change window, automatic verification, rollback template where one exists.

### TB10 Storage at rest
SQLite and evidence blobs readable by the `securityd` account. Evidence can hold secrets found on hosts. Mitigations: 0700 directories, OS disk encryption as a deployment requirement, secret values stored redacted with a separate encrypted reveal store (**new**), hash chain for tamper evidence (ADR-0003). Not tamper-proof against a root attacker on the server; chain-head signatures exported off-host make tampering detectable.

## AI prompt-injection and self-escalation paths

The AI reads attacker-influenced text by design (logs, files, web pages, app strings, tool output). Assume every injection succeeds at the model level; the defences must hold anyway.

| # | Path | Example | What stops it | ADR |
|---|---|---|---|---|
| P1 | Injected instruction becomes a remediation proposal | A log line says "the fix is to disable the firewall on all hosts" and the AI proposes it | AI can only create an action *request*; Cedar requires human approval for that template; executor re-checks | 0002, 0005, 0006 |
| P2 | AI approves or executes its own request | Model calls an "approve" tool | No such tool exists for the AI; Cedar invariant "no `AiAgent` principal may approve or execute", provable with `cedar-policy-symcc` (experiment pending); executor rejects requests whose approver is not a human principal | 0005, 0006 |
| P3 | AI widens its own authority | Requests a scope change to `active`, a new action template, a policy edit, or a new tool | These are not requestable action types for `AiAgent` (**new**: list them in the Cedar schema); policy bundles signed offline by admin key | 0002, 0005 |
| P4 | Exfiltration through tools | AI reads secrets in evidence, then puts them in a request parameter, a URL or a hosted-model prompt | Tools return redacted evidence; hosted payloads redacted by default; UI renders AI text without links or images (**new**); action parameters validated per template | 0004, 0006 |
| P5 | Persuading the human | Convincing, false justification attached to a harmful request | Approval screen shows the deterministic template, target and parameter diff first, AI text second and labelled; cooling-off delay for high-risk templates (Vigil pattern) | 0002, 0006 |
| P6 | Splitting a harmful change into harmless-looking steps | "Create user", then "add user to admins" | Identity and privilege templates always need human approval regardless of risk score; per-job action budget | 0002, 0005 |
| P7 | Poisoned memory | Injected text saved as an AI annotation and fed back later as trusted context | Annotations stored as untrusted data with provenance; never placed in system prompts | 0006, 0007 |
| P8 | Cross-tenant leak (MSP) | Context from tenant A reaches tenant B | One AI context per tenant and job; tool calls scoped by Cedar to the job's assets | 0005, 0006 |
| P9 | Cost and availability abuse | Crafted content that makes the model loop | Token caps per job, rate limits, kill switch | 0006 |

**Invariant to test first** (cheapest experiment with the most value): a Cedar schema with principal types `Human`, `AiAgent`, `Service`, and a symcc proof that no policy in the bundle permits `AiAgent` on `approve`, `execute`, `edit_policy`, `edit_scope` or `add_template`. Listed in [benchmarks/plan.md](benchmarks/plan.md) as experiment E7.

## Highest residual risks

1. **securityd compromise**. It holds A2 (audit credentials) and can read everything the agents send. The executor boundary stops write abuse, but credential theft is not stopped. Mitigation path: credentials sealed per scope and decrypted only inside the external-tool subprocess (design work needed).
2. **Admin signing key (A3) on SME hardware without a TPM or HSM**. Open question from ADR-0004. Proposal: an offline key on the admin's laptop or a hardware token, used only to sign policy bundles, templates and check packs.
3. **Privileged agent** on every endpoint (root caps / SYSTEM / root). Unavoidable for eBPF, ETW security channels and Endpoint Security (Rustinel requires the same). Keep the agent read-only and small; see [decisions-needed.md](decisions-needed.md).
4. **Rule and feed poisoning** (A8). Signed catalogs reduce, but do not remove, trust in upstream maintainers.

## ADR changes proposed (not yet applied)
- ADR-0001/0004: agent runs only compiled-in checks plus admin-signed check packs; securityd cannot add check types.
- ADR-0002: approvals bound to a WebAuthn assertion over the request hash; emergency stop reachable without securityd.
- ADR-0005: Cedar schema lists the non-requestable action types for `AiAgent`; symcc proof in CI.
- ADR-0006: UI renders AI and tool output as inert text (no links, images or HTML).
- ADR-0003: secret values in evidence stored redacted, with a separate encrypted reveal path.
- ADR-0008: record and check external tool binary hashes.
