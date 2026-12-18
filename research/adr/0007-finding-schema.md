# ADR-0007: Internal finding model with SARIF and OCSF export

- Status: Proposed
- Date: 2026-12-18

## Context
The handoff requires these fields on every finding: asset, component, rule, evidence, severity, confidence, CVE/CWE, impact, remediation, verification and lifecycle. The standards to evaluate are SARIF, OCSF, Sigma, CVSS and SPDX/CycloneDX.

## Decision
- The **internal model** is our own type, because neither standard covers every field we need: lifecycle with approvals, verification results, confidence and the evidence chain. Main fields: `id, asset_ref, component, rule_id+version, source (native|library|external:<tool>@<version>), evidence[] (hash refs), severity, confidence, cve[], cwe[], cvss?, impact, remediation, verification{last_run, result}, lifecycle{state, history[]}, scope_ref, ai_annotations[]`.
- **SARIF 2.1.0 export** for source, web and mobile artifact findings, which suits CI and code hosts. Types from sarif-rs (MIT) are possible.
- **OCSF 1.10 export** for everything else, using the class names verified at `ocsf/ocsf-schema@46ec52ee`: Vulnerability Finding (2), Compliance Finding (3), Detection Finding (4), Application Security Posture Finding (7). Do **not** use Security Finding (1), which is deprecated since 1.1.0. Generate Rust types from the schema (Apache-2.0) ourselves. `yaleman/ocsf-rs` is MPL-2.0 (declared in its manifest and on crates.io), so its licence is not the blocker. It is a 0.0.1 alpha with one maintainer, and pinning OCSF 1.10 ourselves avoids waiting on its schema updates.
- **Ingest**: SARIF from External tools (Semgrep, Trivy and others emit it, Claim) and OCSF from Prowler (Claim, not checked) are mapped into the internal model.
- **SBOM**: CycloneDX first.

## Consequences
Two exporters to maintain. Round-tripping is lossy, so exports cannot be re-imported as the source of truth.

## Constraint flags
None.
