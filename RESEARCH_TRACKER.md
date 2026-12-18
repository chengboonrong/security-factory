# Research tracker v0.4
- Consolidated scope and constraints: complete (v0.3).
- Competitor and repository verification: **v0.4 complete for the named Rust and audit/integration repos** (metadata, pinned SHA, licence from the licence file, activity) in `research/sources.md`. Commercial and AI SOC targets: summary table only, from vendor claims. Source architecture read only at README/manifest level. Deep code review is pending.
- Rust-native architecture and full-stack audit feasibility: **preliminary, v0.4**. See `research/audit-feasibility.md` (native/library/external/deferred per audit area, mobile restrictions), `research/architecture.md` and `research/adr/0001-0008`. Constraint flags are open: build-time Node for the UI, agent binary budget, Windows/Linux agent privilege, macOS Endpoint Security entitlement.
- Benchmark plan and results: pending. First targets: agent RSS and binary size with YARA-X + eBPF; Rustinel resource use; SQLite ingest EPS.
- Licence review: partial. Linked-crate licences verified; rule-content licences (Semgrep Rules License, SigmaHQ DRL 1.1, CIS text, OSV feeds, Trivy DB) and the Regorus manifest discrepancy are pending.
- Open identity questions: which "nano" and which "NullShift" the handoff meant (best matches recorded in `research/sources.md`).
- PRD, threat model, data model, UX prototypes and production readiness: pending.
