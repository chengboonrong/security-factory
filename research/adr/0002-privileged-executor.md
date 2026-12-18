# ADR-0002: Isolated executor and approval chain

- Status: Proposed
- Date: 2026-12-18

## Context
The handoff chain is: AI proposes, deterministic policy validates, a human approves when required, an isolated executor acts, then verification and audit follow. There must be no self-escalation and there must be an emergency stop.

## Decision
- `security-executor` is a separate binary, running under a separate account. It is reachable only over a local socket (or mTLS for remote hosts).
- It accepts only **action templates** compiled into it or signed by the admin key. Arbitrary shell is never accepted, including from the AI layer.
- Each request carries the action, target, parameters, requesting principal, approval records and expiry, all signed by securityd. **The executor re-evaluates the Cedar policy itself** with a policy bundle signed by the admin. A compromised securityd therefore cannot run an action the policy forbids.
- The executor writes its own append-only, hash-chained log and reports the result. securityd then schedules a verification audit.
- Emergency stop: `securityctl stop` sets a flag the executor checks before every action. The executor also refuses all actions when it cannot reach its policy bundle (fail closed).

## Alternatives
- Actions run inside securityd. Simpler, but one compromise then grants write access to every endpoint. Rejected.
- The agent performs actions. That breaks the read-only agent. Rejected.

## Consequences
- Two policy evaluations per action. This is cheap, because Cedar evaluates in memory (Hypothesis).
- The admin signing key is a high-value secret. Its storage is an open question for the threat model.

## Constraint flags
Least privilege: the executor is privileged by nature, so its action list must stay small and reviewed.
