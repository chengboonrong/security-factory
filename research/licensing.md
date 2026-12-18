# Licence review (v0.5)

Builds on the linked-crate review in [sources.md](sources.md) and the licence column of [audit-feasibility.md](audit-feasibility.md). This file covers **rule and feed content**, the **Regorus manifest discrepancy** and the **GPL eBPF probe** question. It is a research summary, not legal advice. Where a question turns on interpretation, it is marked **Counsel** and no conclusion is given as fact.

Checked on 2026-12-18. Labels as in sources.md: **Verified** (read from the primary source at the pinned commit or on the dated page), **Claim** (stated by the project, not tested), **Hypothesis** (our inference).

## Summary

| Content | Licence (primary source) | May we ship it inside our Apache-2.0 release? | Runtime duty | Label |
|---|---|---|---|---|
| Semgrep registry rules (`semgrep/semgrep-rules`) | Semgrep Rules License v1.0 | **No.** Internal business use only; no distribution, no "as a service" | Do not mirror or re-serve | Verified |
| SigmaHQ rules (`SigmaHQ/sigma`) | Detection Rule License (DRL) 1.1 | Yes, as a separate rule pack with attribution | Every match message keeps the rule `author` | Verified |
| CIS Benchmark text (non-member PDFs) | CC BY-NC-SA 4.0 plus CIS terms of use | **No.** No derivative works, no posting; NC likely conflicts with commercial users | No "CIS compliant" claims | Verified (licence and terms text) / Hypothesis (NC conflict) / Counsel (ID-only mapping) |
| OSV data (osv.dev) | Per source: CC0, CC-BY 4.0, CC-BY-SA 4.0, MIT, Apache-2.0, BSD, and one CC-BY-NC-ND | No pre-built feed in the release. Fetch at runtime | Keep per-advisory source and licence; exclude NC sources by default | Verified |
| Trivy DB (`ghcr.io/aquasecurity/trivy-db`) | Code Apache-2.0; DB content aggregates upstream feeds with no single data licence stated | No. Trivy (user-installed) downloads it | Do not mirror the OCI artifact without review | Verified (code licence, no data licence found) / Counsel (mirroring) |
| YARA: Neo23x0/signature-base | DRL 1.1 | Yes, separate pack with attribution | As Sigma | Verified |
| YARA: reversinglabs-yara-rules | MIT | Yes, keep the notice | None beyond notice | Verified |
| YARA: elastic/protections-artifacts | Elastic License 2.0 | **No.** "may not provide the software to third parties as a hosted or managed service" | User-supplied only | Verified |
| YARA: Yara-Rules/rules | GPL-2.0 | **No** (GPL content kept out of our artifacts, as ADR-0008) | User-supplied only | Verified |
| YARA Forge packages | Tool GPL-3.0; packages aggregate 45+ repos, each under its own licence | No. Users import a pack | Per-rule licence travels with the rule | Verified |
| Regorus crate | `MIT AND Apache-2.0 AND BSD-3-Clause` is **correct** (see below) | Yes, if linked; all three permissive | NOTICE lists all three | Verified |
| Our eBPF probes | `GPL-2.0-only OR MIT`, licence string "Dual MIT/GPL" | Yes as a separate work in the same package (kernel docs view); **Counsel** on embedding | Ship probe source and licence texts | Verified (kernel docs) / Counsel |

**Pattern that falls out**: our release artifacts contain only our Apache-2.0 code plus permissively licensed or DRL-1.1 rule packs, each pack shipped as its own file with its own licence and attribution manifest. Everything else (Semgrep registry rules, Elastic rules, GPL rule sets, vulnerability feeds, CIS text) is **fetched or imported by the user** and never redistributed by us. This matches ADR-0008 for tools and extends it to content.

## Rule content

### Semgrep Rules License v1.0
- `semgrep/semgrep-rules@bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3` LICENSE reads "Semgrep Rules License v1.0. For more details, visit https://semgrep.dev/legal/rules-license". Verified.
- The page ([semgrep.dev/legal/rules-license](https://semgrep.dev/legal/rules-license), "Last updated: December 13th, 2024") says: "You may use the rules only for your own internal business purposes. This license does not allow you to distribute the rules, or to make them available to others as a service." Modified copies need "prominent notices stating that you have modified the rules". Verified.
- Consequences:
  - We cannot ship, mirror or re-host these rules. Semgrep CE stays an optional External tool (ADR-0008) run with rules the user obtains.
  - An SME running Security Factory on its own code is plausibly "internal business purposes" (Hypothesis). **Counsel**: an MSP running one Security Factory instance for several client companies may be "make them available to others as a service". Until answered, the MSP mode must not enable registry rules for third parties.
  - Our own source checks need our own rules (Apache-2.0). The Semgrep CE engine is a separate question (engine licence, see sources.md); the rules licence does not depend on it.

### SigmaHQ Detection Rule License 1.1
- `SigmaHQ/sigma@9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072` LICENSE: the Sigma specification and logo are public domain; "The rules contained in the SigmaHQ repository ... are released under the Detection Rule License (DRL) 1.1". Verified.
- DRL 1.1 text at `SigmaHQ/Detection-Rule-License@bcbdc605172d00390572cd774ba395ec9e975dfc` grants MIT-style rights ("use, copy, modify, merge, publish, distribute, sublicense, and/or sell") with two conditions. Verified:
  1. **When sharing** the rules (also modified): keep the author field, a URI to the rule or rule set where practicable, and the licence name plus text or URI.
  2. **When using** the rules on data: "messages based on matches with the Rules must retain" the author identification.
- Consequences:
  - Shipping SigmaHQ rules as a separate rule pack is allowed with attribution (Hypothesis based on the text; DRL is not OSI-approved, so **Counsel** should confirm nothing in it conflicts with distributing it next to Apache-2.0 code).
  - **Product requirement**: every finding or alert produced by a DRL rule carries the rule's `author` (and rule URI) through storage, UI, notifications and SARIF/OCSF exports. This is now a field in [data-model.md](data-model.md). Dropping it in an export would breach condition 2 (Hypothesis).

### CIS Benchmarks and Controls
- CIS "Terms of Use for Non-Member CIS Products" ([cisecurity.org](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products), read 2026-12-18). Verified:
  - Non-member Benchmark PDFs are under **CC BY-NC-SA 4.0**; CIS Controls under **CC BY-NC-ND 4.0**.
  - The terms forbid, among others: "(C) post any Non-Member CIS Product on any website ...", "(E) create any derivative work based directly on an Non-Member CIS Product", and "(G) represent or claim a particular level of compliance or consistency with any Non-Member CIS Product".
- CIS runs a "CIS SecureSuite Product Vendor" membership and a "CIS Benchmarks Certified" listing ([cisecurity.org/cis-securesuite/members/vendors](https://www.cisecurity.org/cis-securesuite/members/vendors)). Verified that the programme exists; its terms were not read.
- Consequences:
  - We do not copy Benchmark text (titles, rationale, audit or remediation prose) into checks, reports or the UI.
  - We do not say "CIS compliant" or show a CIS score.
  - Our checks are our own wording. **Counsel**: may a check carry a bare reference such as `cis: "Ubuntu 24.04 v1.0.0 5.2.4"` (recommendation number only, no text) so users can cross-reference? That is the only CIS content we would ship.
  - If CIS mapping becomes a selling point, the route is the vendor membership and certification. That is a business decision, recorded in [decisions-needed.md](decisions-needed.md).

## Feeds

### OSV
- `google/osv.dev@5625762225087d4a44bec8593b9c630e34fe2894` `docs/data.md` lists a licence per source. Verified. Examples: GitHub Advisory Database CC-BY 4.0, PyPA CC-BY 4.0, Go CC-BY 4.0, RustSec CC0 1.0, Ubuntu CC-BY-SA 4.0, Alpine (converted) CC-BY-SA 4.0, Debian and NVD conversions CC-BY 4.0 (osv.dev `vulnfeeds/DATA_LICENSE.md`), several MIT and Apache-2.0 sources, and **Chainguard/Wolfi: CC-BY-NC-ND 4.0 or the "Chainguard License for Commercial Scanners"**.
- The osv.dev repo code is Apache-2.0 (LICENSE at the same commit). That covers code, not data.
- Consequences:
  - No feed snapshot in our release artifacts. securityd fetches feeds at runtime (ADR-0008 "feed/API egress") and stores per advisory: source database, its licence and upstream URL.
  - CC-BY sources: attribution in reports and UI ("data from GitHub Advisory Database, CC-BY 4.0").
  - CC-BY-SA sources: share-alike applies to adapted data we redistribute. Serving cached advisories from securityd to the customer's own agents is probably not redistribution to third parties (Hypothesis). **Counsel** for the offline-bundle idea in ADR-0008, which would redistribute a derived database.
  - Chainguard/Wolfi: **excluded by default**; NC/ND conflicts with commercial SME use. A user can opt in under their own licence.

### Trivy DB
- `aquasecurity/trivy-db@a5cad78003bdae0b3dd36ec5f2878f161b27c9c5`: repo licence Apache-2.0 (GitHub licence API, file `LICENSE`). Verified. The README says the DB is published as an OCI artifact on GHCR (`ghcr.io/aquasecurity/trivy-db:2`). Verified.
- `aquasecurity/trivy@ec07ddd21cbee1b5f1b0ff8ce028669d79660ac4` `docs/guide/scanner/vulnerability.md` lists the upstream sources per OS and language (Alpine secdb, Debian tracker and OVAL, Ubuntu CVE tracker, Red Hat OVAL, Chainguard and Wolfi secdb, and others). Verified. That page states **no licence for the data**. Verified by search of the page for "licen"; nothing found.
- `aquasecurity/vuln-list` (the raw collected data) has no licence file according to the GitHub licence API (404). Verified.
- Consequences: the Apache-2.0 licence on trivy-db is for the build code; the data inherits upstream terms, which include the same NC Chainguard feed as OSV (Hypothesis). We let the user-installed Trivy download its own DB and do not mirror it. **Counsel** before any mirror or offline bundle.
- NVD terms of use (nvd.nist.gov/developers/terms-of-use) could not be read: the page returned a 2 KB bot-check response. Not verified; re-check by hand.

### YARA rule sets
Pinned and read 2026-12-18 (licence via GitHub licence API and licence file text). Verified:

| Repo @ commit | Licence file | Note |
|---|---|---|
| `Neo23x0/signature-base@a64d7083c604` | DRL 1.1 (GitHub shows NOASSERTION; file text is DRL 1.1) | Same duties as Sigma |
| `reversinglabs/reversinglabs-yara-rules@e0a0be54aa1e` | MIT | Last commit 2025-11-03 |
| `elastic/protections-artifacts@47ca9068f80a` | Elastic License 2.0 | "You may not provide the software to third parties as a hosted or managed service ..." |
| `Yara-Rules/rules@0f93570194a8` | GPL-2.0 | Last commit 2022-04-12, effectively unmaintained |
| `YARAHQ/yara-forge@c6f27c4c2f76` | GPL-3.0 (the generator) | Packages aggregate 45+ repos; `yara-forge-config.yml` writes `{repo_license}` into each package and **disables the Elastic repo "due to licensing concerns"** |

YARA Forge's exclusion of Elastic is an independent maintainer reaching the same reading as ours (Claim, theirs). Our rule-pack importer should read per-rule licence metadata and refuse or flag ELv2, NC and GPL content for redistribution, while still allowing local use.

## Regorus manifest discrepancy: resolved

v0.4 recorded "LICENSE file is MIT; Cargo.toml says `MIT AND Apache-2.0 AND BSD-3-Clause`". A full read shows **the manifest is right and v0.4's reading of the LICENSE file was incomplete**. Verified at `microsoft/regorus@a1885306baf0c163af3c587d3a88557c4661f58e` and in the published crate `regorus-0.15.0.crate` (sha256 `463ad781640cf7750bfc84b22cda8dffd529feb10d058d8796e2200e7209dfe7`, from static.crates.io):

- LICENSE begins with MIT (Microsoft), then states that `src/builtins/time/diff.rs` and `src/builtins/strings/go_is_print.rs` contain code derived from Go's standard library under BSD-3-Clause (text included), then "Some files are licensed Apache-2.0" followed by the full Apache-2.0 text.
- Source headers: 266 files in `src/` say "Licensed under the MIT License"; `src/builtins/time/diff.rs` says "Licensed under the MIT and Apache 2.0 License" and is "Adapted from the official Go implementation" in OPA's `topdown/time.go` (OPA is Apache-2.0).
- 12 files under `tests/kata/data/**/policy.rego` carry `SPDX-License-Identifier: Apache-2.0` (Kata Containers policies) and are included in the published crate (Cargo.toml has no `include`/`exclude`).
- Consequence: all three licences are permissive and compatible with an Apache-2.0 distribution. If Regorus is ever linked (ADR-0005 defers it), NOTICE must carry MIT, BSD-3-Clause (Go Authors) and Apache-2.0 attributions. `cargo-about` or `cargo-deny` would pick up the SPDX expression correctly. No blocker.

## GPL eBPF probes

### What the kernel enforces (Verified at `torvalds/linux@93204efc930bd7e1d6c4ac323e77b7d1bd856023`)
- `include/linux/license.h` accepts only "GPL", "GPL v2", "GPL and additional rights", "Dual BSD/GPL", "Dual MIT/GPL", "Dual MPL/GPL" as GPL-compatible (v0.4).
- `Documentation/bpf/bpf_licensing.rst`:
  - "BPF programs can be proprietary if they don't use 'GPL only' BPF helper functions."
  - "some BPF program types - Linux Security Modules (LSM) and TCP Congestion Control (struct_ops) ... are required to be GPL compatible even if they don't use 'GPL only' helper functions directly", and "The same restriction applies to BPF programs that call kernel functions directly via unstable interface also known as 'kfunc'."
  - "Generally, proprietary-licensed applications and GPL licensed BPF programs written for the Linux kernel in the same package can co-exist because they are separate executable processes."
- Our probes need `bpf_probe_read_kernel` and `bpf_perf_event_output` (both `gpl_only`, v0.4), and an LSM-based hook would be GPL-only by type. So the probes **must** declare a GPL-compatible licence string. Verified constraint.

### Prior art
- `aya-rs/aya-template@f55199d4a6f3883349a3c0e633be69b8e6c32fff` (the project generator Aya users start from): userspace "MIT or Apache-2.0", eBPF code "GPL-2.0 or MIT", licence section `b"Dual MIT/GPL\0"`, and the userspace binary **embeds** the compiled probe with `aya::include_bytes_aligned!`. Verified. That is exactly the ADR-0001 layout, and it is the default for every Aya project.
- Pulsar: Apache-2.0 userspace, GPL-2.0 probes (v0.4).
- Rustinel: probes declared Apache-2.0 with no `license` section; Aya then tells the kernel "GPL" by default. An inconsistency, not a model to copy ([rustinel-deep-dive.md](rustinel-deep-dive.md)).

### What we may ship (research position, not a legal conclusion)
| Item | Licence | Basis |
|---|---|---|
| Agent userspace (Rust, loads probes) | Apache-2.0 | Separate program from the probes per kernel docs. Verified statement of the kernel community's view |
| Probe sources (`agent/ebpf/`) | `GPL-2.0-only OR MIT`, string "Dual MIT/GPL" | Required for GPL-only helpers. Verified |
| Probe object embedded in the agent binary | The probe stays dual-licensed; we comply with GPL-2.0 by shipping its source next to the binary (same tag, same archive) | Aya template does this. Hypothesis that it suffices |
| LICENSE-GPL2 and LICENSE-MIT in release archives | Required text | GPL-2.0 §1 and MIT require the notice |

**Counsel** (the open questions, unchanged in substance since v0.4 but now narrowed):
1. Does embedding the probe object as bytes inside the Apache-2.0 ELF make a "work based on the Program" under GPL-2.0, or is it "mere aggregation"? The kernel docs speak of "the same package", not "the same file". If counsel prefers caution, the fallback costs little: ship the probe object as a separate file next to the agent and load it with `Ebpf::load_file`. Binary size is the same.
2. Because the probes are dual-licensed with MIT, a recipient may take them under MIT. Does that alone settle the question for redistribution, given that the kernel only sees the GPL side? (Hypothesis: it simplifies things, since our distribution of the probe can rely on MIT; needs confirmation.)
3. Contributor terms: probes need a DCO or CLA that grants both GPL-2.0 and MIT. Who signs off?

## Proposed review process (answers architecture.md open question 5)
- **Owner**: the project maintainer until counsel is engaged; counsel signs off the items marked **Counsel** above before the first public release.
- **Rule-pack manifest**: each pack ships `pack.toml` with SPDX licence (or `LicenseRef-*`), source URL, pinned commit, and an `allow_redistribution` flag. CI refuses a release pack whose licence is not on an allow-list (Apache-2.0, MIT, BSD-*, CC0-1.0, DRL-1.1).
- **Runtime**: imported content keeps its licence and attribution fields; exports keep them too ([data-model.md](data-model.md)).
- Re-run this review whenever a feed or rule source is added.
