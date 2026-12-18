# Decisions needed from the owner (v0.5)

Each item gives options, a recommendation and the evidence behind it, so it can be decided without re-reading the research. Labels as in [sources.md](sources.md): **Verified**, **Claim**, **Hypothesis**. Nothing here is decided until the owner says so; the ADRs stay "Proposed".

| # | Decision | Recommendation | Urgency |
|---|---|---|---|
| D1 | Build-time Node for the UI | No Node: server-rendered Rust templates plus vendored htmx | Before any UI prototype |
| D2 | Agent binary budget | Keep 15 MB and 30 MB for the always-on agent by moving YARA-X into an on-demand scanner binary | Before agent prototype |
| D3 | Linux agent privilege | Dedicated non-root user with `CAP_BPF`, `CAP_PERFMON` only; no `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` or `CAP_KILL` | Before agent prototype |
| D4 | Windows agent privilege | Virtual service account with `SeSecurityPrivilege`; tiny SYSTEM read-helper with a fixed query list for BitLocker and similar | Before Windows prototype |
| D5 | macOS Endpoint Security entitlement | Apply now; ship polling until granted; Rustinel as optional sensor meanwhile | Apply now (lead time) |
| D6 | Rego vs Cedar | Cedar only for MVP; Regorus later and optional | Low; confirms ADR-0005 |
| D7 | Which "nano" and "NullShift" | Confirm nano = `nano-rs/nano`, NullShift = `hegazi-sec/nullshift`, both reference only | Low |
| D8 | Counsel review of licence items | Engage before first public release | Before release |
| D9 | CIS mapping | Own checks with bare CIS ids only; no vendor membership for MVP | Before compliance reports |
| D10 | Proposed ADR changes from the threat model (11) | Accept all; apply to ADRs 0001 to 0008 in v0.6 | Before any prototype that touches approvals or the agent |
| D11 | Admin signing-key storage | Offline key on a hardware token (FIDO2/PIV) held by the admin, signing only policy bundles, templates and check packs | Before executor prototype |
| D12 | Open an upstream issue on Rustinel's eBPF licence section | Yes, a short factual issue, after the owner reads the wording | Any time; outward-facing |
| D13 | Rustinel as optional telemetry sensor on Linux and Windows too | Yes for MVP, opt-in per host, behind the TB11 ingest controls | Before MVP telemetry work |

## D1. Build-time Node for the UI

HANDOFF.md forbids **mandatory** Node; v0.4 flagged that a Svelte/TypeScript UI needs Node at build time (architecture.md constraint check).

| Option | Node needed | Notes |
|---|---|---|
| A. Svelte + Node at build time only | Build only | Richest UI; npm dependency tree enters the build of a security product; contributors need Node |
| B. Prebuilt, checked-in UI bundle | UI developers only | Reproducibility suffers (binary blob in repo); same supply chain, moved |
| **C. Server-rendered Rust templates (askama or maud) + htmx** | **None** | Pages are mostly tables, forms and an approval inbox. htmx is one vendored JS file. Fewer moving parts and a strict CSP is easy |
| D. Rust/WASM frontend (Leptos, Dioxus) | None, but a wasm toolchain | Heavier build, smaller ecosystem |

Evidence (Verified, 2026-12-18): htmx `bigskysoftware/htmx@51c3e67bcedc`, release v4.0.2, licence file "Zero-Clause BSD"; askama `askama-rs/askama@a466e7f08c6c`, v0.16.1, MIT and Apache-2.0 files; maud `lambda-fairy/maud@f2781f773c79`, v0.28.0, Apache-2.0 (GitHub API); Svelte `sveltejs/svelte@9fb5f5cdd172`, svelte@5.61.1, MIT.

**Recommendation: C.** It meets the constraint without interpretation, shrinks the supply chain, and fits the threat model's "render tool and AI output as inert text" rule (CSP without inline scripts). Revisit only if a view needs heavy client-side interaction (for example, an interactive attack graph); that view could then be a separately built, signed bundle.

## D2. Agent binary budget

Evidence (Verified, measured on macOS arm64, [benchmarks/results.md](benchmarks/results.md)):
- YARA-X alone adds ~10.6 MB to a stripped, size-optimised binary; the agent skeleton (tokio, rustls, rusqlite, sysinfo, serde_json, YARA-X) is 12.47 MB before any sensor, check engine or Sigma engine.
- Idle RSS: skeleton ~30.1 MiB; YARA-X with 10,000 compiled rules ~90 MB, with 1,000 rules ~20 MB.
- Rustinel, the closest existing agent, ships 25.6 MB (macOS arm64) to 35.9 MB (Linux x86_64) stripped.

| Option | Notes |
|---|---|
| A. Keep 15 MB / 30 MB for one agent binary with everything | Unlikely to fit (Hypothesis from the numbers above); would force dropping YARA-X |
| B. Raise the budget to ~30 MB binary / ~60 MB RSS | Simple; still well below Rustinel; weakens the "lightweight" claim |
| **C. Split: always-on `security-agent` (checks, telemetry, spool, mTLS; no YARA-X) within 15 MB / 30 MB, plus `security-scan`, a separate on-demand binary with YARA-X that the agent launches for a scoped scan and that exits afterwards** | Budget holds for the resident part; scan peaks become measurable and bounded (E9); a small curated YARA set can still run in the scanner on file events |
| D. Keep YARA-X in the agent, but cap the resident rule set (a few hundred rules) | ~13 to 15 MB RSS for YARA-X; binary still ~10.6 MB of it, so the binary budget breaks |

**Recommendation: C**, and state the budget per binary: agent ≤15 MB / ≤30 MB idle; scanner ≤15 MB binary, peak RSS bounded per scan job and not counted as idle. Confirm on Linux and Windows (E1, E2 per target) before the ADR is updated. It also matches HANDOFF.md's exclusion of "optional scanners" from the endpoint budget.

## D3. Linux agent privilege

Evidence (Verified at `torvalds/linux@93204efc`, `include/uapi/linux/capability.h`): "CAP_PERFMON and CAP_BPF are required to load tracing programs"; `CAP_PERFMON` allows `bpf_probe_read` "to read arbitrary kernel memory"; `CAP_SYS_ADMIN` is needed only for `bpf_probe_write_user` and system-wide program iteration. Rustinel's unit runs as `User=root` with seven capabilities including `CAP_KILL`, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` (Verified, [rustinel-deep-dive.md](rustinel-deep-dive.md)).

| Option | Notes |
|---|---|
| A. root | Simplest; violates least privilege |
| B. uid 0 with a capability bounding set (Rustinel) | Still owns root files |
| **C. Dedicated `security-agent` user, `AmbientCapabilities=CAP_BPF CAP_PERFMON`** | Enough for tracing programs. Network programs would add `CAP_NET_ADMIN` |
| D. C plus `CAP_DAC_READ_SEARCH` | Reads any file: only if specific checks need root-only files |

**Recommendation: C**, and add read access to specific root-only files (for example `/etc/shadow` metadata for account checks) through group ownership or ACLs set at install, not `CAP_DAC_READ_SEARCH`. `CAP_PERFMON` still lets probes read kernel memory, so the probes themselves are part of the trusted base. Needs a Linux VM experiment (E5) to confirm Aya loads with C (Hypothesis).

## D4. Windows agent privilege

Evidence (Verified, Microsoft Learn, read 2026-12-18):
- `Win32_EncryptableVolume` (BitLocker status): "You must have administrator privileges."
- Event Logging security: users "can read and clear the Security log if they have been granted the SE_SECURITY_NAME privilege (the 'manage auditing and security log' user right)". The policy page adds that a holder "can also view and clear the Security log".
- `CreateService`: if the account name is NULL, "CreateService uses the LocalSystem account". Rustinel passes `None` (Verified in its source), so it runs as LocalSystem.

| Option | Notes |
|---|---|
| A. LocalSystem service (Rustinel) | Everything works; maximal blast radius |
| **B. Virtual service account (`NT SERVICE\security-agent`) granted `SeSecurityPrivilege`, plus a SYSTEM read-helper exposing a fixed list of read-only queries over a local pipe** | Agent reads the Security log; helper answers BitLocker and other admin-only queries. Note `SeSecurityPrivilege` also allows *clearing* the Security log, so it is not harmless |
| C. Virtual account only, admin-only checks skipped | Loses disk-encryption and some posture checks: unacceptable for the audit scope |

**Recommendation: B**, with the helper's query list compiled in and reviewed like an executor template list. Which ETW providers a non-SYSTEM account may consume is not verified: a Windows VM experiment is needed before committing (Hypothesis).

## D5. macOS Endpoint Security entitlement

Evidence:
- Apple's entitlement page: "You must request this entitlement from Apple" (Verified, developer.apple.com documentation JSON for `com.apple.developer.endpoint-security.client`). Turnaround time is not documented there.
- Rustinel's v1.12.0 `Rustinel.app` is "Notarized Developer ID", Team ID `37TYDYTJ3M` (an individual developer account), and its embedded provisioning profile grants `com.apple.developer.endpoint-security.client` (Verified locally with `codesign -d --entitlements` and `security cms -D`, nothing run). So Apple grants it to small open-source projects (Hypothesis from one example).
- ES clients cannot use hardened-runtime JIT relaxations, so YARA-X runs on its Pulley interpreter (Rustinel Cargo.toml comment, Verified); E1/E2 measure that variant.

| Option | Notes |
|---|---|
| **A. Apply now under the project's Developer ID; ship polling until granted** | Lead time unknown, so start early. Needs an Apple Developer Program membership and an org identity (owner's call) |
| B. Never use ES; poll only | Misses short-lived processes and file events |
| C. Use Rustinel (its own signed app and entitlement) as an optional External sensor on macOS | Real-time telemetry now without our own entitlement; adds a second agent and its 25.6 MB stripped binary |

**Recommendation: A, plus C as an opt-in bridge** while the request is pending.

## D6. Rego (Regorus) vs Cedar

Evidence: Regorus licence discrepancy is **resolved**: `MIT AND Apache-2.0 AND BSD-3-Clause` is accurate and all permissive ([licensing.md](licensing.md)). Cedar is Apache-2.0 with schema validation and `cedar-policy-symcc` (v0.4). The threat model's key invariant ("no `AiAgent` may approve, execute or edit policy") is a Cedar symcc proof (experiment E7).

| Option | Notes |
|---|---|
| **A. Cedar for authorisation only (ADR-0005 as proposed)** | One policy language, provable invariant |
| B. Regorus for everything | Reuses OPA ecosystem; no equivalent proof tool; Rego is a general language with a bigger attack surface |
| C. Both now | Two languages to secure and teach |

**Recommendation: A.** Add Regorus later as an optional import path for customers' existing OPA policies; the licence no longer blocks it.

## D7. Which "nano" and which "NullShift"

Fresh GitHub search on 2026-12-18 (Verified via `gh search repos` and `gh api repos/...`):

| Name | Candidates | Best match |
|---|---|---|
| nano | `nano-rs/nano` (Rust, 150 stars, pushed 2026-12-17, AGPL-3.0 plus proprietary enterprise parts); `fabian-hk/nano_siem` (Python, 7 stars, last push 2024-05-20, AGPL-3.0, Traefik log SIEM) | `nano-rs/nano`: the only Rust one, and the handoff lists it under Rust |
| NullShift | `hegazi-sec/nullshift` (Python, 4 stars, Apache-2.0, AI SOC triage, "shadow mode"); `vchhikara/nullshift` (Python, 1 star, MIT, identity-governance admission control); others are games or empty | `hegazi-sec/nullshift`: the only AI SOC one, and the handoff lists it under AI SOC |

**Recommendation:** confirm both best matches. Neither changes the architecture: nano is AGPL and needs PostgreSQL/Valkey (rejected as a base in v0.4), NullShift contributed only the "shadow mode" idea (ADR-0006). If the owner meant something else, name it and it will be verified in v0.6.

## D8. Counsel review

From [licensing.md](licensing.md): (1) GPL-2.0 probe object embedded in the Apache-2.0 agent binary, or shipped alongside; (2) dual MIT reliance for the probes; (3) Semgrep Rules License and MSP use; (4) DRL 1.1 next to Apache-2.0; (5) CC-BY-SA feed data in an offline bundle; (6) bare CIS recommendation ids in checks; (7) reuse of Rustinel's Apache-2.0 eBPF code, whose ELF carries the default "GPL" licence string; (8) mirroring the Trivy DB OCI artifact or shipping it in an offline bundle; (9) contributor terms for the probes: a DCO or CLA that grants both GPL-2.0 and MIT. Item 9 is also an owner decision: who signs off contributions, and whether the project uses a DCO (lighter) or a CLA (allows relicensing later). **Recommendation:** one counsel session covering all nine before the first public release; DCO for contributions unless counsel advises a CLA. Until then, follow the conservative choice listed for each.

## D9. CIS mapping

Evidence (Verified): non-member Benchmark PDFs are CC BY-NC-SA 4.0 with terms forbidding derivative works and compliance claims; CIS runs a Product Vendor membership and "CIS Benchmarks Certified" listing ([licensing.md](licensing.md)).

| Option | Notes |
|---|---|
| **A. Own checks, bare CIS ids as references (pending counsel), no "CIS compliant" claims** | Free; users cross-reference themselves |
| B. CIS Product Vendor membership and certification | Paid; lets us use content and claim certification |
| C. No CIS references at all | Loses a common SME language |

**Recommendation: A** for MVP; revisit B if customers ask for CIS reports.

## D10. Proposed ADR changes from the threat model

[threat-model.md](threat-model.md) lists these as "not yet applied". ADRs stay Proposed until the owner accepts them.

| # | ADR | Change | Why (threat-model ref) |
|---|---|---|---|
| 1 | 0001, 0004 | Agent runs only compiled-in checks plus admin-signed check packs; securityd cannot add check types | TB3 T: compromised securityd ordering arbitrary reads |
| 2 | 0002 | Approvals carry a WebAuthn assertion over the request hash, verified by the executor; emergency stop reachable without securityd | TB1, TB2, TB4: today securityd signs approvals itself |
| 3 | 0005 | Cedar schema lists the action types `AiAgent` may never request; symcc proof in CI | P2, P3 |
| 4 | 0006 | UI renders AI and tool output as inert text (no links, images or HTML) | TB1 T, P4 |
| 5 | 0003 | Secret values in evidence stored redacted, with a separate encrypted reveal path | TB1 I, TB10 |
| 6 | 0008 | Record and check external tool binary hashes | TB5 S |
| 7 | 0004, 0008 | Rustinel webhook ingest: own listener, per-host secret, TLS, timestamp window, delivery-ID dedupe | TB11 |
| 8 | 0004, 0008 | Server-side checks in the External-tool subprocess model, credentials decrypted only there and sent only to scope targets | TB12, residual risk 1 |
| 9 | 0006 | rmcp server off by default, local socket with mTLS, each MCP client a Cedar `AiAgent` | TB13 |
| 10 | 0003 | Agent spool and Parquet partitions covered by sequence numbers and the signed chain head | TB14 |
| 11 | new | Notifications carry no evidence and no approve links | TB15 |

**Recommendation:** accept all eleven. Items 1 to 6 were in the v0.5 threat model; 7 to 11 were added after the PR #2 review. Item 2 matters most: without it, a compromised securityd can forge approvals for any action the policy allows with approval.

## D11. Admin signing-key storage

ADR-0002 leaves the storage of the admin signing key open (Consequences), and ADR-0004 leaves key storage on SME servers without a TPM open. The key signs Cedar policy bundles, action templates and check packs (threat model A3).

| Option | Notes |
|---|---|
| A. File on the securityd host | Simplest; a securityd compromise then owns the key, which defeats the executor boundary |
| **B. Hardware token (FIDO2 or PIV) held by the admin; signing happens in `securityctl` on the admin's machine** | Key never on the server; a few signatures a month in practice (Hypothesis) |
| C. Offline key file on the admin's laptop, passphrase-protected | No hardware cost; weaker if the laptop is compromised |
| D. TPM or OS keystore on the server | Not available on many SME servers (ADR-0004); still on the host securityd runs on |

**Recommendation: B, with C as the fallback** for owners without a token. Keep a second, sealed recovery key. Which signature scheme (minisign, Sigstore or other) is still open in ADR-0004.

## D12. Upstream issue on Rustinel's eBPF licence

Finding ([rustinel-deep-dive.md](rustinel-deep-dive.md)): its probes declare Apache-2.0, carry no `license` section, and Aya then tells the kernel "GPL" by default. Raising it is outward-facing and public.

| Option | Notes |
|---|---|
| **A. Open a short factual issue** (what the code declares, what Aya defaults to, the kernel rule) and ask whether the author would dual-license the probes `GPL-2.0-only OR MIT` like Aya's template | Helps upstream; a yes would let us reuse the probes later |
| B. Contact the maintainer privately | Less public; same content |
| C. Do nothing | Leaves a known issue in a project we may integrate |

**Recommendation: A**, after the owner approves the wording. No legal conclusion in the issue, only the facts.

## D13. Rustinel as an optional telemetry sensor on Linux and Windows

D5 covers macOS only. The deep dive recommends Rustinel as an opt-in External sensor for MVP telemetry on all three OSes, with its ECS webhooks going into securityd.

| Option | Notes |
|---|---|
| **A. Opt-in on all OSes for MVP** | Real-time telemetry without writing our own sensors yet. Costs: a second privileged process per host (root or LocalSystem), 25.6 to 35.9 MB of extra binary, a bus factor of one, and the TB11 ingest controls |
| B. macOS only (D5) | Linux and Windows get no real-time telemetry until our own sensors exist |
| C. Not at all | Our agent polls only in MVP |

**Recommendation: A**, opt-in per host and never required, with the coverage UI showing hosts without it as a telemetry blind spot. Re-decide once our own eBPF and ETW sensors are measured (E4, E5).
