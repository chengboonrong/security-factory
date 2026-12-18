# ADR-0005: Policy engine: Cedar for authorisation, Regorus deferred

- Status: Proposed
- Date: 2026-12-18

## Context
Candidates: Regorus (Rego interpreter; LICENSE says MIT, manifest says `MIT AND Apache-2.0 AND BSD-3-Clause`, "mostly compliant" with OPA v1.2.0 per its README) and Cedar (Apache-2.0, RBAC/ABAC, schema validation, symbolic verification crate). Two different jobs exist:
1. **Authorisation**: who or what may request, approve and execute which action on which asset.
2. **Audit rules**: does this config or artifact violate a check.

## Decision
- Use **Cedar** for job 1. It is built for authorisation, its policies can be validated against a schema, and `cedar-policy-symcc` can prove properties. For example, it can prove that no policy lets a principal of type `AiAgent` approve or execute. That is the "AI never authorises itself" invariant stated as a machine-checkable property (Hypothesis: to be tested in an experiment).
- For job 2, use **our own declarative check format** plus Sigma (rsigma, MIT) and YARA-X (BSD-3-Clause). Most checks are "read value, compare", and a general policy language adds cost without benefit.
- **Regorus is deferred.** Add it only if customers want to reuse existing OPA/Rego policies (e.g. Kubernetes or Terraform policy). Until then, resolve its licence discrepancy.

## Consequences
Two rule languages (Cedar plus the check format), each with a narrow role.

## Constraint flags
None.
