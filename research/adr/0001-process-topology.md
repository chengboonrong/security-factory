# ADR-0001: Process topology: four role binaries, modular monolith

- Status: Proposed (v0.4, research only)
- Date: 2026-12-18

## Context
HANDOFF.md requires a modular monolith with a single binary per role where practical. It also requires separate audit and monitoring engines, bounded queues and least privilege.

## Decision
Four binaries in one Cargo workspace: `securityd`, `security-agent`, `securityctl` and `security-executor`. Inside `securityd`, audit and monitoring are separate modules with their own bounded Tokio channels and worker pools. They share the store, the policy module and the API. They are not separate services. HTTP is axum (MIT); the CLI is clap.

## Alternatives
- A single binary with role flags. Fewer artifacts, but the executor would ship privileged code into every install and the agent would carry server code. Rejected.
- Microservices. Breaks the constraints. Rejected.
- Reuse an existing Rust agent. Rustinel (Apache-2.0, Claim: Windows/Linux/macOS, Sigma/YARA) is the closest match found. Kunai is GPL-3.0 and Pulsar is Linux-only. **Evaluate Rustinel before writing an agent from scratch.**

## Consequences
- The audit and monitoring split is only logical, so a shared-store bottleneck is possible. Measure it (benchmark plan).
- Release engineering builds and signs four binaries on each OS.

## Constraint flags
None for the topology itself. The agent's binary size is flagged in architecture.md.
