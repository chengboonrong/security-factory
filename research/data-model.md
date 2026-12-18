# Data model: finding, asset, evidence, audit run (v0.5)

Implements ADR-0007 (internal model, SARIF and OCSF export) and ADR-0003 (SQLite, content-addressed hash-chained evidence) as a schema sketch. Research only: the SQL below was loaded into an in-memory SQLite 3.50.4 database (Python `sqlite3`) and its invariants were exercised by [benchmarks/experiments/data_model_check.py](benchmarks/experiments/data_model_check.py) (see "What the schema enforces" below). Nothing else was run.

Standards versions, Verified on 2026-12-18:
- **OCSF 1.10.0**: release tag `1.10` at `ocsf/ocsf-schema@2d209039d9c476ab76e83fb58b6f99374d40a994` (`version.json` says `1.10.0`). Correction to v0.4: the pin used there, `46ec52ee`, is `main` and reports `1.11.0-dev`. The finding classes and the objects used below are byte-identical at both commits, so the v0.4 class choices stand.
- **SARIF 2.1.0**: `oasis-tcs/sarif-spec@d428b42f8d4770c02cad2978d55b17252462eb2b`, `sarif-2.1/schema/sarif-schema-2.1.0.json`.

## Entities

```
asset 1─* component
asset 1─* finding *─1 rule
finding 1─* finding_event          (append-only lifecycle history)
finding *─* evidence               (via finding_evidence)
audit_run 1─* finding_event, audit_run 1─* evidence, audit_run *─1 scope
finding 1─* action_request 1─* approval   (ADR-0002)
finding 1─* ai_annotation          (ADR-0006, untrusted)
evidence: per-asset hash chain, chain_head signed periodically (ADR-0003)
```

## SQLite schema sketch

Conventions: ids are UUIDv7 text (time-ordered, generated in Rust); times are Unix milliseconds (INTEGER); JSON columns are TEXT checked with `json_valid`. One database per role (ADR-0003); this is the `securityd` database.

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE asset (
  id            TEXT PRIMARY KEY,
  kind          TEXT NOT NULL CHECK (kind IN ('host','container','cloud_account','cloud_resource',
                  'repo','web_app','mobile_app','api','database','ai_tool')),
  name          TEXT NOT NULL,
  external_ids  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(external_ids)), -- hostname, MAC, ARN, bundle id
  parent_id     TEXT REFERENCES asset(id),
  agent_id      TEXT,                     -- mTLS cert fingerprint when enrolled
  criticality   INTEGER NOT NULL DEFAULT 3 CHECK (criticality BETWEEN 1 AND 5),
  owner         TEXT,
  state         TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','retired')),
  first_seen    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL
);

CREATE TABLE component (                  -- software, service, config file, extension, model
  id        TEXT PRIMARY KEY,
  asset_id  TEXT NOT NULL REFERENCES asset(id),
  kind      TEXT NOT NULL CHECK (kind IN ('os','package','library','service','config','extension','model','endpoint')),
  name      TEXT NOT NULL,
  version   TEXT,
  purl      TEXT,                         -- CycloneDX/SPDX join key
  cpe       TEXT,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  UNIQUE (asset_id, kind, name, version)
);

CREATE TABLE rule (
  id           TEXT NOT NULL,             -- e.g. 'sf.linux.ssh.permit_root_login', 'sigma:<uuid>'
  version      TEXT NOT NULL,
  engine       TEXT NOT NULL CHECK (engine IN ('check','sigma','yara','external')),
  source       TEXT NOT NULL,             -- 'native' | 'library:<crate>' | 'external:<tool>@<version>'
  title        TEXT NOT NULL,
  finding_class TEXT NOT NULL CHECK (finding_class IN ('vulnerability','compliance','detection','app_posture')),
  default_severity INTEGER NOT NULL CHECK (default_severity BETWEEN 0 AND 5),
  author       TEXT,                      -- REQUIRED for DRL-1.1 content: kept in every export (licensing.md)
  licence_spdx TEXT NOT NULL,             -- 'Apache-2.0', 'DRL-1.1', 'LicenseRef-...'
  source_uri   TEXT,
  refs         TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(refs)), -- {cwe:[],cis:[],asvs:[],masvs:[],nist_csf:[],attack:[]}
  PRIMARY KEY (id, version)
);

CREATE TABLE scope (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  mode        TEXT NOT NULL CHECK (mode IN ('read_only','active')),
  selector    TEXT NOT NULL CHECK (json_valid(selector)), -- asset ids or groups, check sets, target list
  approved_by TEXT,                       -- required when mode = 'active'
  valid_from  INTEGER NOT NULL,
  valid_until INTEGER,
  signature   BLOB,                       -- admin signature over the canonical selector
  CHECK (mode = 'read_only' OR approved_by IS NOT NULL)
);

CREATE TABLE audit_run (
  id            TEXT PRIMARY KEY,
  trigger       TEXT NOT NULL CHECK (trigger IN ('on_demand','scheduled','change','ci','pre_release',
                  'post_deploy','incident','verification')),
  scope_id      TEXT NOT NULL REFERENCES scope(id),
  requested_by  TEXT NOT NULL,            -- principal: 'human:<id>' | 'service:<id>' | 'ai:<id>'
  verifies_finding_id TEXT REFERENCES finding(id),  -- set when trigger = 'verification'
  status        TEXT NOT NULL CHECK (status IN ('queued','running','succeeded','partial','failed','cancelled')),
  tool_versions TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(tool_versions)),
  coverage      TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(coverage)), -- checks run, skipped, blind spots
  started_at    INTEGER,
  finished_at   INTEGER,
  CHECK (requested_by NOT LIKE 'ai:%' OR trigger = 'on_demand') -- AI: on-demand only; read_only scope by trigger below
);

CREATE TABLE finding (
  id            TEXT PRIMARY KEY,
  fingerprint   TEXT NOT NULL UNIQUE,     -- BLAKE3(rule_id, asset_id, component key, location key): same issue across runs
  asset_id      TEXT NOT NULL REFERENCES asset(id),
  component_id  TEXT REFERENCES component(id),
  rule_id       TEXT NOT NULL,
  rule_version  TEXT NOT NULL,
  location      TEXT CHECK (location IS NULL OR json_valid(location)), -- file+line, URL, config key, port
  title         TEXT NOT NULL,
  severity      INTEGER NOT NULL CHECK (severity BETWEEN 0 AND 5),   -- OCSF severity_id 0..5
  confidence    INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 3), -- OCSF confidence_id 0..3
  cvss_vector   TEXT,
  cvss_score    REAL,
  cve           TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cve)),
  cwe           TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cwe)),
  impact        TEXT,
  remediation   TEXT,
  state         TEXT NOT NULL DEFAULT 'new' CHECK (state IN ('new','triaged','in_remediation',
                  'pending_verification','resolved','suppressed','archived')),
  suppression   TEXT CHECK (suppression IS NULL OR json_valid(suppression)), -- {reason: risk_accepted|false_positive, by, until}
  regressions   INTEGER NOT NULL DEFAULT 0, -- times it came back after 'resolved'
  first_run_id  TEXT NOT NULL REFERENCES audit_run(id),
  last_run_id   TEXT NOT NULL REFERENCES audit_run(id),
  first_seen    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL,
  resolved_at   INTEGER,
  verified_by_run_id TEXT REFERENCES audit_run(id), -- the run that proved the fix
  FOREIGN KEY (rule_id, rule_version) REFERENCES rule(id, version),
  CHECK (state <> 'suppressed' OR suppression IS NOT NULL),
  CHECK (state <> 'resolved' OR verified_by_run_id IS NOT NULL)  -- plus trigger: must be a verification run for this finding
);
CREATE INDEX finding_open ON finding(state, severity) WHERE state NOT IN ('resolved','archived');
CREATE INDEX finding_asset ON finding(asset_id);

CREATE TABLE finding_event (              -- append-only; never UPDATE or DELETE
  id          TEXT PRIMARY KEY,
  finding_id  TEXT NOT NULL REFERENCES finding(id),
  at          INTEGER NOT NULL,
  actor       TEXT NOT NULL,              -- 'human:<id>' | 'service:<id>' | 'ai:<id>'
  from_state  TEXT,
  to_state    TEXT NOT NULL,
  reason      TEXT,
  run_id      TEXT REFERENCES audit_run(id),
  action_request_id TEXT REFERENCES action_request(id),
  CHECK (actor NOT LIKE 'ai:%' OR to_state IN ('new','triaged')) -- AI never resolves, suppresses or archives
);
CREATE TRIGGER finding_event_no_update BEFORE UPDATE ON finding_event BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER finding_event_no_delete BEFORE DELETE ON finding_event BEGIN SELECT RAISE(ABORT, 'append-only'); END;

CREATE TABLE evidence (
  hash        TEXT PRIMARY KEY,           -- BLAKE3 of the blob; blob stored at blobs/<hash[0:2]>/<hash>
  asset_id    TEXT NOT NULL REFERENCES asset(id),
  run_id      TEXT REFERENCES audit_run(id), -- NULL for continuous telemetry
  media_type  TEXT NOT NULL,              -- 'application/json', 'text/plain', 'application/sarif+json', ...
  size        INTEGER NOT NULL,
  collector   TEXT NOT NULL,              -- 'agent:<id>@<ver>' | 'external:<tool>@<ver>' | 'securityd@<ver>'
  collected_at INTEGER NOT NULL,
  redacted    INTEGER NOT NULL DEFAULT 0 CHECK (redacted IN (0,1)), -- secrets replaced; raw in reveal store
  chain_seq   INTEGER NOT NULL,           -- per-asset sequence
  prev_hash   TEXT,                       -- previous evidence hash for this asset (NULL at seq 0)
  UNIQUE (asset_id, chain_seq)
);

CREATE TABLE chain_head (                 -- periodic signed checkpoint of each asset's evidence chain
  asset_id   TEXT NOT NULL REFERENCES asset(id),
  chain_seq  INTEGER NOT NULL,
  head_hash  TEXT NOT NULL,
  signed_at  INTEGER NOT NULL,
  signature  BLOB NOT NULL,
  PRIMARY KEY (asset_id, chain_seq)
);

CREATE TABLE finding_evidence (
  finding_id TEXT NOT NULL REFERENCES finding(id),
  evidence_hash TEXT NOT NULL REFERENCES evidence(hash),
  role       TEXT NOT NULL CHECK (role IN ('primary','supporting','verification')),
  PRIMARY KEY (finding_id, evidence_hash)
);

CREATE TABLE action_request (             -- ADR-0002
  id          TEXT PRIMARY KEY,
  finding_id  TEXT REFERENCES finding(id),
  template    TEXT NOT NULL,              -- allow-listed action template id@version
  params      TEXT NOT NULL CHECK (json_valid(params)),
  requested_by TEXT NOT NULL,
  request_hash TEXT NOT NULL,             -- hash of canonical (template, params, target, expiry)
  cedar_decision TEXT CHECK (cedar_decision IN ('allow','deny')),
  state       TEXT NOT NULL CHECK (state IN ('requested','approved','rejected','executing','succeeded',
                'failed','expired','cancelled')),
  expires_at  INTEGER NOT NULL
);

CREATE TABLE approval (
  id          TEXT PRIMARY KEY,
  request_id  TEXT NOT NULL REFERENCES action_request(id),
  approver    TEXT NOT NULL CHECK (approver LIKE 'human:%'), -- AI and services never approve
  decision    TEXT NOT NULL CHECK (decision IN ('approve','reject')),
  request_hash TEXT NOT NULL,             -- equal to action_request.request_hash (trigger below)
  assertion   BLOB NOT NULL,              -- WebAuthn assertion over request_hash (threat-model.md TB1)
  at          INTEGER NOT NULL
);

CREATE TABLE ai_annotation (              -- ADR-0006: always untrusted, always labelled
  id          TEXT PRIMARY KEY,
  finding_id  TEXT NOT NULL REFERENCES finding(id),
  kind        TEXT NOT NULL CHECK (kind IN ('explanation','triage_suggestion','proposed_remediation')),
  model       TEXT NOT NULL,              -- provider/model@version
  input_hash  TEXT NOT NULL,              -- hash of the redacted context sent
  text        TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);
-- Invariants that a CHECK cannot express (cross-row), as triggers.
-- Scopes, approvals, evidence and chain heads are immutable once written.
CREATE TRIGGER scope_immutable BEFORE UPDATE ON scope BEGIN SELECT RAISE(ABORT, 'immutable: create a new scope'); END;
CREATE TRIGGER scope_no_delete BEFORE DELETE ON scope BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER approval_no_update BEFORE UPDATE ON approval BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER approval_no_delete BEFORE DELETE ON approval BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER chain_head_no_update BEFORE UPDATE ON chain_head BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER chain_head_no_delete BEFORE DELETE ON chain_head BEGIN SELECT RAISE(ABORT, 'append-only'); END;

-- Evidence chain: seq 0 has no predecessor; seq n must point at the asset's seq n-1.
CREATE TRIGGER evidence_chain BEFORE INSERT ON evidence
WHEN (NEW.chain_seq = 0 AND NEW.prev_hash IS NOT NULL)
  OR (NEW.chain_seq > 0 AND NEW.prev_hash IS NOT
      (SELECT hash FROM evidence WHERE asset_id = NEW.asset_id AND chain_seq = NEW.chain_seq - 1))
BEGIN SELECT RAISE(ABORT, 'evidence chain broken'); END;

-- AI may only start runs on read_only scopes (threat-model.md P3).
CREATE TRIGGER audit_run_ai_read_only BEFORE INSERT ON audit_run
WHEN NEW.requested_by LIKE 'ai:%' AND (SELECT mode FROM scope WHERE id = NEW.scope_id) IS NOT 'read_only'
BEGIN SELECT RAISE(ABORT, 'AI runs need a read_only scope'); END;
CREATE TRIGGER audit_run_fixed BEFORE UPDATE OF scope_id, requested_by, trigger, verifies_finding_id ON audit_run
BEGIN SELECT RAISE(ABORT, 'run identity is immutable'); END;

-- Action requests cannot change after creation; approvals must match the request hash.
CREATE TRIGGER action_request_fixed BEFORE UPDATE OF template, params, requested_by, request_hash, expires_at, finding_id ON action_request
BEGIN SELECT RAISE(ABORT, 'request is immutable'); END;
CREATE TRIGGER approval_matches_request BEFORE INSERT ON approval
WHEN NEW.request_hash IS NOT (SELECT request_hash FROM action_request WHERE id = NEW.request_id)
BEGIN SELECT RAISE(ABORT, 'approval does not match request'); END;

-- Findings start as 'new'; every state change needs a matching finding_event written first;
-- 'resolved' needs a succeeded verification run that targets this finding.
CREATE TRIGGER finding_starts_new BEFORE INSERT ON finding WHEN NEW.state <> 'new'
BEGIN SELECT RAISE(ABORT, 'findings start as new'); END;
CREATE TRIGGER finding_state_has_event BEFORE UPDATE OF state ON finding
WHEN NEW.state IS NOT OLD.state AND NOT EXISTS (
  SELECT 1 FROM (SELECT from_state, to_state FROM finding_event WHERE finding_id = NEW.id ORDER BY rowid DESC LIMIT 1)
  WHERE from_state IS OLD.state AND to_state = NEW.state)
BEGIN SELECT RAISE(ABORT, 'state change without matching finding_event'); END;
CREATE TRIGGER finding_resolved_verified BEFORE UPDATE OF state, verified_by_run_id ON finding
WHEN NEW.state = 'resolved' AND NOT EXISTS (
  SELECT 1 FROM audit_run WHERE id = NEW.verified_by_run_id
    AND trigger = 'verification' AND verifies_finding_id = NEW.id AND status = 'succeeded')
BEGIN SELECT RAISE(ABORT, 'resolved needs a succeeded verification run for this finding'); END;
```

**What the schema enforces, and what it does not.** The `CHECK`s and triggers are a second line of defence behind Cedar and the executor (threat-model.md). [benchmarks/experiments/data_model_check.py](benchmarks/experiments/data_model_check.py) checks every invariant below with a statement that must be rejected, plus the legal path that must be accepted:
- AI principals cannot approve, cannot move a finding past `triaged`, and can only start `on_demand` runs on `read_only` scopes.
- `resolved` needs a succeeded `verification` run whose `verifies_finding_id` is this finding.
- Every finding state change needs a matching `finding_event` (same from and to state) written just before it; findings are created as `new`.
- Approvals must carry their request's hash; requests, scopes and run identities cannot be changed after creation.
- `finding_event`, `approval`, `evidence` and `chain_head` are append-only, and each evidence row must link to its asset's previous one.

Limits: the database cannot authenticate who wrote an `actor` or `approver` string; that comes from the authenticated session and Cedar. A process with write access to the database file can drop the triggers. So these rules catch application bugs and a partly compromised code path, not an attacker holding the `securityd` account; that case is covered by the signed chain heads exported off-host (ADR-0003) and the executor's own checks (ADR-0002). Retention deletes are out of scope of this sketch: they would need a separate, logged maintenance path. The insert cost of the triggers is not measured (E3 ran without them).

Telemetry events are **not** in this database's main tables. They go into an append-only `event` table (or Parquet partitions, ADR-0003) whose insert rate is benchmark E3; findings reference telemetry only through evidence blobs.

## Finding lifecycle

```
             new ──triage──▶ triaged ──request action──▶ in_remediation
              │                │  ▲                          │
              │                │  └──── rejected/failed ─────┤
              │                ▼                             ▼
              │          suppressed ◀──────────────  pending_verification ◀── "marked fixed" (human)
              │       (risk_accepted |                       │
              │        false_positive,                verification run:
              │        with expiry)                   not reproduced ──▶ resolved ──▶ archived (retention)
              │                │                      reproduced ──▶ triaged
              │      expiry ───┘──▶ triaged
              └── seen again after resolved ──▶ triaged (regressions + 1)
```

Rules:
1. Only a succeeded **verification audit run** for this finding moves it to `resolved` (enforced by trigger). A human or the executor can only move it to `pending_verification`.
2. A finding not seen in a later normal run is **not** resolved automatically; it stays open and is marked stale in the UI until a verification run confirms. Reason: an agent that stopped reporting must not look like a fix (threat model TB8).
3. Suppression always has a reason, an actor and an expiry.
4. Every transition is a `finding_event` row with the actor's principal type (enforced by trigger; the actor string itself is set by the application).

## Mapping to SARIF 2.1.0 and OCSF 1.10

SARIF export is for code, web and mobile artifact findings (CI and code hosts). OCSF export is for everything else, choosing the class from `rule.finding_class`: Vulnerability Finding (`class_uid` 2002, `uid` 2 in the schema file), Compliance Finding (3), Detection Finding (4), Application Security Posture Finding (7). Verified in the schema files.

| Internal | SARIF 2.1.0 | OCSF 1.10 | Note |
|---|---|---|---|
| `finding.id` / `fingerprint` | `result.guid` / `result.partialFingerprints` | `finding_info.uid` (required) | Fingerprint gives cross-run identity in both |
| `rule_id`, `rule.title`, `source_uri` | `result.ruleId`, `run.tool.driver.rules[]` (`id`, `name`, `helpUri`) | `finding_info.analytic` (`uid`, `name`, `version`), `finding_info.title` | |
| `rule.author` (DRL) | `rules[].properties.author` | `finding_info.desc` suffix "Rule author: X (DRL 1.1, <uri>)" plus `unmapped.rule_author` | OCSF `analytic` has no author field (Verified: its attributes are `algorithm, category, desc, name, related_analytics, sensor_info_list, state, state_id, type, type_id, uid, version`) |
| `severity` 0..5 | `result.level`: 5,4 → `error`; 3 → `warning`; 2,1 → `note`; 0 → `none`. Also `rules[].properties.security-severity` (GitHub convention, Claim, not re-read) | `severity_id` (0 Unknown … 5 Critical) | Same scale as OCSF by design |
| `confidence` 0..3 | `result.properties.confidence` (SARIF has no confidence field; Verified from the `result` property list) | `confidence_id` (0 Unknown, 1 Low, 2 Medium, 3 High) | |
| `state` | `baselineState` (`new`/`unchanged`/`updated`/`absent`) from run comparison; `suppressed` → `suppressions[{kind: external, status: accepted, justification}]` | `status_id`: new, triaged → 1 New; in_remediation, pending_verification → 2 In Progress; suppressed → 3 Suppressed; resolved → 4 Resolved; archived → 5 Archived. Our state name in `status_detail` | OCSF status enum Verified |
| compliance check result | `result.kind` `pass` / `fail` | `compliance.status_id` 1 Pass / 2 Warning / 3 Fail, `compliance.control`, `compliance.standards` | No CIS text, only our ids and bare refs ([licensing.md](licensing.md)) |
| `cve[]`, `cwe[]`, `cvss_*` | `result.taxa` (CWE taxonomy), `properties.cve` | `vulnerabilities[].cve`, `.cwe` (recommended) | |
| `asset` | `locations[].physicalLocation.artifactLocation.uri` for code; host assets in `properties.asset` | `resources[]` (recommended), `device` for hosts | SARIF has no host concept |
| `location` | `locations[].physicalLocation.region` | `resources[].data` or class-specific | |
| `evidence[]` | `result.attachments` with hash, or `properties.evidence` | `evidences[]` (Detection Finding), hashes in `file` | Blobs not inlined; hashes only |
| `remediation` | `rules[].help`; `result.fixes` only for real code patches | `remediation.desc` (required inside the object) | |
| `audit_run` | `run` (one SARIF run per audit run), `invocations[]` | `metadata` (product, version), `finding_info.data_sources` | |
| `verified_by_run_id`, `regressions` | `properties` | `unmapped` | No standard field in either |
| `ai_annotation` | **Not exported by default**; opt-in as `properties.ai[]` with `model` | Not exported by default; opt-in as `unmapped.ai[]` | Keeps AI text out of downstream systems unless asked |

Round-trip is lossy in both directions (ADR-0007), so exports are never re-imported as the source of truth.

## Retention and size (Hypothesis)
- Findings and their events: kept for the life of the asset plus a configured period; they are small.
- Evidence blobs dominate disk. Default retention per class with a disk budget; a blob referenced by an open finding is never deleted (never discard critical evidence, HANDOFF.md).
- Telemetry: ring retention by days and bytes, drops counted (ADR-0003).
