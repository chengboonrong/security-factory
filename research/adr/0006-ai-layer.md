# ADR-0006: Optional AI layer behind a read-only tool boundary

- Status: Proposed
- Date: 2026-12-18

## Context
The handoff defines AI as optional and never self-authorising, with levels L0 to L4. Candidates: Rig (MIT, pre-1.0 at v0.47.2; providers include `ollama` and `llamacpp`, Verified from the repo tree) and rmcp (official MCP Rust SDK; licence in an MIT→Apache-2.0 transition).

## Decision
- The AI gateway is **off by default** and compiled behind a cargo feature. With it off, the product is fully functional at L0/L1.
- The AI gets **read-only tools only**: query findings, evidence and asset metadata through an internal tool interface (optionally exposed via rmcp). It **cannot** call the executor. Its only write is "create action request", which then goes through Cedar and human approval (ADR-0002, ADR-0005).
- **Untrusted context**: logs, tool output and artifacts are marked as data in prompts. Responses are parsed into a strict schema, and anything outside the schema is discarded. The UI labels all AI text as AI-generated.
- **Provider**: start with a thin custom client over an OpenAI-compatible HTTP API (which covers Ollama, llama.cpp server and many hosted APIs), so Rig's pre-1.0 API churn does not reach our core. Re-evaluate Rig at its 1.0.
- **Budgets**: rate limits, token caps per job and a kill switch. Payloads sent to hosted providers are redacted by default.
- Patterns borrowed from the surveyed AI SOCs (sources.md §D): "shadow mode" (NullShift), approval requests with an executor delay window (Vigil), tools reached only through a narrow tool server (Wazuh Autopilot), and a replayable decision ledger (AiSOC).

## Consequences
Less provider coverage than Rig gives on day one, which is acceptable because AI is optional.

## Constraint flags
None, provided the executor enforces the boundary itself (ADR-0002).
