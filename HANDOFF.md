# Security Factory — consolidated research handoff v0.3

## Mission and scope
Research a lightweight, Rust-first, genuinely open-source, self-hostable cybersecurity platform for SMEs (5–100 employees; initial pilot 5–20 devices). Cover proactive full-stack auditing, continuous monitoring, detection, evidence-driven investigation, controlled remediation and verification. Research and planning only; isolated authorized experiments and UI prototypes are permitted, not production implementation.

## Non-negotiable constraints
Rust-first, not Rust-only; modular monolith; single binary per role where practical; no mandatory Docker, Kubernetes, Kafka, Redis, Elasticsearch, external database, Python, Node or LLM. Local-first, rule-first, AI-on-demand, vendor-neutral, resource-bounded, least privilege. AI is optional and never authorizes its own actions. Learn from competitors without automatically adopting them.

## Mandatory audit coverage
Server: Linux/Windows configuration, patches, SSH, TLS, network exposure, backend/API authentication and authorization, databases, containers, cloud IAM/storage, dependencies, secrets, file integrity, backups, AI infrastructure and supply chain.
Client: Windows/macOS/Linux endpoint posture, disk encryption, accounts, software, processes, browsers, network settings and AI tools; web frontend source/build artifacts, XSS, CSP, CORS, CSRF, token storage, third-party scripts, exposed secrets; Android/iOS/Flutter artifacts, permissions, local storage, TLS, authentication, deep links, privacy and SDKs. Mobile platform restrictions must be explicitly documented.
Cross-layer: correlate client artifacts, API specifications, backend policies, database permissions and runtime evidence; test trust boundaries, server-side authorization, session lifecycle and data exposure only within explicitly authorized scope.
Audit modes: on-demand, scheduled, change-triggered, CI/CD, pre-release, post-deployment, incident-driven. Read-only by default; active testing explicitly scoped; remediation separately authorized.

## Candidate architecture
securityd central service with embedded UI/API, asset inventory, audit scheduler, ingestion, detection, correlation, workflow, evidence, policy and optional AI. security-agent collects endpoint telemetry and runs scoped checks; securityctl administers; isolated security-executor handles approved privileged actions. Separate audit and monitoring engines. Durable bounded queues, SQLite hot storage, optional Parquet/Zstd historical storage. Candidate crates: Tokio, Axum, Serde, rusqlite/redb, DataFusion (optional), Regorus/Cedar, Rig/custom AI, rmcp, Wasmtime (optional), Aya, notify, sysinfo, YARA-X, rustls, tracing, clap. Embedded Svelte/TypeScript UI. All selections provisional.

## Intelligence and safety
L0 deterministic rules; L1 statistical correlation; L2 lightweight AI; L3 complex investigation; L4 exceptional multi-agent work. AI proposes; deterministic policy validates; human approves when required; isolated executor acts; verification and audit follow. Untrusted logs/tool output, scoped credentials, mTLS, signed updates, plugin isolation, rate limits, emergency stop, tamper-evident evidence, no self-escalation. Normalize findings with asset, component, rule, evidence, severity, confidence, CVE/CWE, impact, remediation, verification and lifecycle. Evaluate SARIF, OCSF, Sigma, CVSS, CIS, OWASP ASVS/MASVS, NIST CSF, SPDX/CycloneDX.

## Research targets
Commercial: Microsoft Security Copilot, Torq, Dropzone AI, Prophet, Crogl, Tines, Swimlane, Huntress, Blackpoint. AI SOC: AiSOC, Vigil SOC, SocTalk, Wazuh Autopilot, NullShift. Rust: nano, Pulsar, Kunai, uSIEM, Vector, Aya, YARA-X, Regorus, Cedar, Rig, RustSec, Rustic. Audit/integration: Lynis, osquery, OpenSCAP, Trivy, Prowler, ZAP, Nuclei, MobSF, Semgrep, Gitleaks, SSLyze, Wazuh, CrowdSec, Fleet, Velociraptor, Suricata, Zeek, Shuffle, MISP, OpenCTI, DFIR-IRIS. Verify existence, licenses, source architecture, maintenance and capabilities at pinned commits; prior claims are unverified until independently checked.

## Performance hypotheses
Endpoint idle RSS <=30 MB, low-load CPU <=1%, binary <=15 MB; core idle RSS <=256 MB, cold start <=3 s; pilot minimum 1 vCPU/1 GB, typical 2 vCPU/2 GB. Exclude OS, optional scanners and local inference; measure actual workloads, EPS, disk, latency, loss, crash recovery, battery and scan peaks. Never discard critical evidence to meet budgets.

## MVP and UX
Asset inventory, server configuration and endpoint audit, source/dependency audit, basic telemetry and deterministic findings, evidence, optional read-only AI, notifications, reporting, secure enrollment and updates. Research web/mobile/cross-layer coverage from day one; advanced dynamic checks and broad OS coverage may be phased with explicit gaps. UI: onboarding, coverage and blind spots, prioritized findings, evidence, approval inbox, resource usage and plain-language reporting. Apache-2.0 candidate; verify dependencies and community governance.

## Deliverables and execution
Produce competitor/source analysis, architecture and ADRs, PRD, threat model, audit specifications, data model, policy and workflow specification, integration standards, benchmark plan/results, licensing, UX prototypes, MVP acceptance criteria, roadmap, risk register and tracker. Record verified facts separately from claims and hypotheses; cite primary sources and commit hashes. Preserve cumulative versioned ZIPs. Immediate assignment: investigate Rust-native architecture and full-stack audit feasibility; compare native vs library vs external integration vs deferred; do not begin production development.
