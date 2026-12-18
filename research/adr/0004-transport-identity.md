# ADR-0004: Enrolment, mTLS, scoped credentials, signed updates

- Status: Proposed
- Date: 2026-12-18

## Decision
- **mTLS** with rustls (Apache-2.0 OR MIT OR ISC) between agent/ctl/executor and securityd. securityd runs a small internal CA, and its key is stored with file permissions (HSM/TPM is optional and later).
- **Enrolment**: a one-time token that is short-lived, single-use and scoped to an asset group. The agent generates its key locally, and only a CSR leaves the host.
- **Scoped credentials**: credentials for DB, cloud or API audits are stored encrypted, each bound to one audit scope. They are passed to External tools through environment variables or stdin, never on the command line, and are never given to the AI layer.
- **Signed updates**: release binaries are signed, and the agent verifies the signature before swapping. The signing scheme (minisign, Sigstore or similar) is still to choose. Rollback protection uses a version floor.
- **Untrusted input**: everything from agents, logs and tools is parsed with size and depth limits and is never interpreted as instructions.

## Open questions
Key storage on SME servers with no TPM. Which update signing scheme to use (and its licence).

## Constraint flags
None.
