# ADR-0008: External tool adapters as untrusted subprocesses

- Status: Proposed
- Date: 2026-12-18

## Decision
- Every External tool (Trivy, Prowler, ZAP, Nuclei, MobSF, Semgrep CE, SSLyze, Lynis, OpenSCAP, osquery, Gitleaks) is **optional**. It is detected on PATH or configured, and its version is pinned and recorded on each finding.
- Tools run as subprocesses under a low-privilege account with a timeout, output size cap and working-directory jail, and receive no network access unless the job scope is `active`.
- Output is untrusted. It is parsed from structured formats (JSON/SARIF/XML) with limits and mapped into the internal finding model (ADR-0007).
- We never link GPL, AGPL, LGPL or RPL code, and we never bundle their binaries in our release artifacts. Users install those tools themselves. This keeps our Apache-2.0 distribution clean. Any bundling of permissive tools (e.g. Trivy, Gitleaks) needs a NOTICE review.
- Active tools (ZAP, Nuclei, SSLyze and our own probes) need a job scope of `active` with an explicit target list and an approval.

## Consequences
The user experience depends on which tools are installed, and the coverage UI must show "not installed" as a blind spot.

## Constraint flags
None. This ADR exists to keep Python, Java and Docker tools from becoming mandatory.
