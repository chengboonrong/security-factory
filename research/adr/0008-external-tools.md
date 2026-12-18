# ADR-0008: External tool adapters as untrusted subprocesses

- Status: Proposed
- Date: 2026-12-18

## Decision
- Every External tool (Trivy, Prowler, ZAP, Nuclei, MobSF, Semgrep CE, SSLyze, Lynis, OpenSCAP, osquery, Gitleaks) is **optional**. It is detected on PATH or configured, and its version is pinned and recorded on each finding.
- Tools run as subprocesses under a low-privilege account with a timeout, output size cap and working-directory jail, and get network access by category, never by default:
  - **none** (default): Lynis, OpenSCAP, Gitleaks, Semgrep CE with local rules, osquery, MobSF static.
  - **feed/API egress (read-only)**: allow-listed hosts only, with no traffic to audited targets. This covers vulnerability DB and feed downloads (Trivy DB, OSV, RustSec) and read-only cloud APIs called with a read-only credential (Prowler against AWS/Azure/GCP endpoints). It is allowed in `read_only` scope. Each host is recorded on the job, and feeds should be fetched once by securityd and cached so tools can run offline where they support it.
  - **active**: traffic to audited targets (ZAP, Nuclei, SSLyze, our own probes). Needs `active` scope (next bullet).
- Output is untrusted. It is parsed from structured formats (JSON/SARIF/XML) with limits and mapped into the internal finding model (ADR-0007).
- We never link GPL, AGPL, LGPL or RPL code, and we never bundle their binaries in our release artifacts. Users install those tools themselves. This keeps our Apache-2.0 distribution clean. Any bundling of permissive tools (e.g. Trivy, Gitleaks) needs a NOTICE review.
- Active tools (ZAP, Nuclei, SSLyze and our own probes) need a job scope of `active` with an explicit target list and an approval.

## Consequences
The user experience depends on which tools are installed, and the coverage UI must show "not installed" as a blind spot.

## Constraint flags
None. This ADR exists to keep Python, Java and Docker tools from becoming mandatory. Feed/API egress is outbound traffic in `read_only` scope. It does not touch audited targets, so it does not break "read-only by default", but customers on locked-down networks must allow-list those hosts (open question: offline feed bundles).
