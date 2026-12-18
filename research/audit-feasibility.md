# Full-stack audit feasibility (v0.4)

This file assigns every audit area in HANDOFF.md one of four options:

- **Native**: our own Rust code, plus small permissive crates.
- **Library**: a substantial Rust library that does the core work.
- **External**: we run a separate tool as a subprocess or call its API, then normalise its output. We never link it.
- **Deferred**: not in the MVP, and the gap is shown in the UI.

Tool facts, licences and SHAs come from [sources.md](sources.md), all checked 2026-12-18. All decisions here are preliminary.

## Decision rules used

1. **Read-only first.** Every MVP check reads local state, files or artifacts, or calls a read-only API with a scoped read-only credential (cloud, DB). Downloading vulnerability feeds is outbound but touches no target, so it counts as read-only (ADR-0008 "feed/API egress"). Anything that sends traffic to an audited target, such as DAST, Nuclei, SSLyze or an active API test, is **External**, sits behind an explicit scope and approval, and is never on by default.
2. **Licence.** Any licence may be used for a tool we run as a separate process (External). Only permissive licences (MIT, Apache-2.0, BSD, ISC, CC0, MPL-2.0 at file level) may be linked into our Apache-2.0 binaries. The GPL, AGPL, LGPL and RPL tools stay External. The Semgrep Rules License, SigmaHQ DRL 1.1 and any repo without a licence are bundling risks, and no such content is bundled until it has been reviewed.
3. **Constraints.** No External tool may become mandatory. A tool that needs Python, Java, Docker or a database (Prowler, ZAP, MobSF, Fleet, Wazuh) can only be optional.
4. **Endpoint budget** (≤30 MB RSS, ≤15 MB binary, a hypothesis). security-agent contains only Native code and permissive Rust Libraries (e.g. sysinfo, notify, Aya, ferrisetw, endpoint-sec, YARA-X), each counted against the budget. External tools never run inside the agent; heavy tools run on securityd or on a CI runner.

## Server

| Area | Decision | Mechanism | Reason | Licence risk | Label |
|---|---|---|---|---|---|
| Linux configuration (sysctl, services, permissions, users, sudo) | **Native** | Rust checks over `/proc`, `/etc` and systemd state, with rules ported from ComplianceAsCode (BSD-3-Clause). Lynis and OpenSCAP available as an optional External cross-check | Checks are file and command reads, cheap to do natively. Lynis is shell plus GPL-3.0, OpenSCAP is LGPL C. Run either one, don't link it | Low. Ported rules need BSD attribution | Hypothesis: ~100 core checks reach useful parity |
| Windows configuration | **Native**, scope limited | Registry, `secedit` export and WMI reads through the `windows` crate. Policies from CIS benchmark text, written by us | No good permissive Rust equivalent was found. OpenSCAP's README declares its Windows support "officially void" as of 2022-02-01 (Verified, README line 26 at `45c95d3`). Lynis targets Linux, BSD and macOS (Claim, README) | CIS benchmark text has its own terms, so we write rules ourselves and reference IDs only | Hypothesis |
| Patch level | **Native** for package inventory plus **External/data** for vulnerability matching | Read dpkg/rpm/apk databases, Windows Update history and macOS `softwareupdate`. Match against OSV data, which needs a format and licence check per feed | Inventory is easy. A good vulnerability database is the expensive part, so reuse OSV | OSV feed licences vary per ecosystem (not verified) | Hypothesis |
| SSH | **Native** | Parse `sshd_config` and `ssh_config`, `authorized_keys`, host key types, effective config through `sshd -T` | Small, well-defined checks | None | Hypothesis |
| TLS (own endpoints) | **Native** passive + **External** active | Passive: read cert files and server configs with x509-parser. Active handshake against *declared* in-scope endpoints only: rustls-based minimal probe (Native), or SSLyze as an opt-in External tool | SSLyze is AGPL-3.0 Python. A minimal rustls probe covers expiry, chain, protocol floor and key size. Full cipher enumeration needs SSLyze | SSLyze AGPL (External only) | Hypothesis on probe coverage |
| Network exposure | **Native** (local) + **Deferred** (external view) | Local listening sockets and owning processes (sysinfo or netlink), firewall rules (nftables/iptables, Windows Firewall) | No scanning of anything we haven't been told to look at. An outside-in view of a declared public IP is an active test, so it is scope-gated and deferred | None | Hypothesis |
| Backend/API authentication and authorisation | **Native** (static) + **External** (active, scoped) | Static: parse the OpenAPI spec for routes with no security requirement, and route code for missing guards (tree-sitter). Active: ZAP or Nuclei against a declared staging target, approved per run | Static checks are safe and give most of the signal. Active tests touch live systems, so they are always scoped | ZAP Apache-2.0, Nuclei MIT, both External | Hypothesis |
| Databases | **Native** (config + grants) | Read PostgreSQL/MySQL configs and, with a scoped read-only credential, list roles, grants, public schemas and TLS settings | Read-only queries with credentials the customer provides. No write | None | Hypothesis. Needs a credential-handling design (ADR-0004) |
| Containers | **External** (Trivy) + **Native** (runtime config) | Trivy for image CVEs, IaC misconfig and SBOM. Native reads of the Docker/Podman socket for privileged containers, host mounts and the like, opt-in | Trivy is Apache-2.0, a single Go binary and widely used. Rebuilding its vulnerability database pipeline is not worth it | Trivy DB licence/terms not checked | Claim (Trivy README) |
| Cloud IAM/storage | **External** (Prowler), optional | Run Prowler with a read-only role the customer supplies, ingest the JSON/OCSF output. A small native set (public buckets, root MFA, keys age) is **Deferred** | Prowler covers many clouds but is Python, so it can only be optional. Writing cloud SDK coverage ourselves is large | Apache-2.0 | Claim (Prowler README) |
| Dependencies (SCA) | **Library** + **External** | Rust: `rustsec` crate (Apache-2.0 OR MIT). Other ecosystems: parse lockfiles natively, match against OSV data. OSV-Scanner or Trivy optional | Lockfile parsing is simple. The advisory data is the value | advisory-db CC0. OSV per-feed terms to check | Hypothesis |
| Secrets | **Native** | Rust regex/entropy scanner over repos, configs and build outputs, with rules ported from Gitleaks (MIT) and attribution. Gitleaks External as a cross-check | MIT rules can be ported. A native scanner also serves the web-frontend and mobile rows | Low (MIT attribution) | Hypothesis |
| File integrity | **Library** | `notify` (CC0) for change events plus periodic BLAKE3/SHA-256 baselines stored in SQLite | Standard pattern. Notify misses events under load, so periodic rescans are needed | None | Hypothesis |
| Backups | **Native** (evidence of backups) / **Deferred** (restore test) | Check that a backup job exists, when it last succeeded and where it goes (cron/systemd timers, restic/rustic repo metadata). Restore verification is deferred | A restore test writes data and needs separate authorisation | Rustic Apache-2.0 OR MIT if ever linked | Hypothesis |
| AI infrastructure | **Native** | Inventory local model servers (Ollama, llama.cpp, vLLM ports and processes), check for unauthenticated listeners on non-loopback addresses and API keys in env/config files, MCP server configs (`.mcp.json`, client configs) | Mostly file and process reads. New area with few existing tools | None | Hypothesis |
| Supply chain (own and customer) | **Library** | SBOM via CycloneDX types, signature/provenance checks (e.g. Sigstore) **Deferred** | SBOM is cheap. Provenance verification is a later phase | Apache-2.0 | Hypothesis |

## Client endpoint (Windows / macOS / Linux)

| Area | Decision | Mechanism | Reason | Licence risk | Label |
|---|---|---|---|---|---|
| Posture baseline (OS version, firewall, screen lock, auto-update, AV state) | **Native** | Platform APIs per OS. On Windows, query Defender status without replacing it | Small fixed check list; must fit the endpoint budget | None | Hypothesis |
| Disk encryption | **Native** | BitLocker (WMI `Win32_EncryptableVolume`, needs admin), FileVault (`fdesetup status`), LUKS (`lsblk`/`cryptsetup` metadata) | Read-only status queries | None | Claim (OS docs, not re-checked) |
| Accounts | **Native** | Local admins, password policy, disabled guest, stale accounts | Read-only | None | Hypothesis |
| Installed software | **Native** | Windows uninstall registry keys and MSI, macOS `/Applications` bundle plists, Linux package DBs | sysinfo does not do software inventory. Small per-OS readers | None | Hypothesis |
| Processes | **Library** | `sysinfo` (MIT) for snapshots. Event stream: Aya/eBPF (Linux), ferrisetw (Windows), endpoint-sec (macOS). Evaluate Rustinel (Apache-2.0) as a base | Continuous telemetry is the monitoring engine. The audit engine only needs snapshots | Kunai/Chainsaw GPL: reference only | Claim (Rustinel README) / Hypothesis |
| Browsers | **Native** | Read extension manifests and policies from profile directories (Chrome/Edge/Firefox/Safari) and managed policies. No reading of history, cookies or passwords | Privacy: only security-relevant metadata. Safari data needs Full Disk Access on macOS | None | Hypothesis |
| Network settings | **Native** | DNS servers, proxy, Wi-Fi security type, VPN presence, listening ports | Read-only | None | Hypothesis |
| AI tools on endpoints | **Native** | Inventory AI desktop apps, browser AI extensions, local model runtimes, MCP client configs and the tools they expose, and API keys in dotfiles (secret scanner) | Fast-moving area with no existing tool. Rules as data so they can be updated | None | Hypothesis |

**Endpoint platform restrictions (stated explicitly)**
- **macOS**: real-time process and file events need Apple's Endpoint Security framework. That requires the `com.apple.developer.endpoint-security.client` entitlement, which Apple grants on request, plus user or MDM approval of Full Disk Access. Without the entitlement the agent can only poll. *Claim (Apple developer docs). The grant process and timelines are not verified, so this stays an **open question**.*
- **Windows**: many reads (BitLocker, security event log, some ETW providers) need admin or SYSTEM. The agent runs as a service, so it has that access, but this conflicts with least privilege. ADR-0002 splits the read-only agent from the executor, and the open question is which reads need SYSTEM. A signed binary is needed to avoid SmartScreen and AV friction. *Hypothesis.*
- **Linux**: eBPF needs a recent kernel (Pulsar: 5.5+ with BTF; Rustinel: 5.8+, Claim from the READMEs) and CAP_BPF/CAP_PERFMON or root. Older kernels fall back to polling `/proc`.

## Web frontend

| Area | Decision | Mechanism | Reason | Licence risk | Label |
|---|---|---|---|---|---|
| Source and build artifacts | **Library** | oxc (MIT) to parse JS/TS in source and built bundles; source maps found in public builds | Native parsing allows precise checks without Node | None | Hypothesis |
| XSS sinks | **Library** (static) + **External** (dynamic, scoped) | oxc AST rules: `innerHTML`, `dangerouslySetInnerHTML`, `eval`, `document.write`, framework bypass APIs. Dynamic confirmation through ZAP only in scope. Semgrep CE as an optional External | Static sink detection is high-recall but noisy, so findings carry a confidence field | Semgrep LGPL-2.1 (External); rules under Semgrep Rules License, not bundled | Hypothesis |
| CSP, CORS, security headers | **Native** | Parse server/CDN config and framework config statically. Fetch headers from a declared URL as a single GET, scope-gated | A single declared GET is low-impact but still outbound, so it is gated | None | Hypothesis |
| CSRF | **Native** (static heuristics) / **External** (confirm) | Detect state-changing routes without a CSRF token or SameSite cookie in the framework config | Hard to prove statically, so results are marked low confidence | None | Hypothesis |
| Token storage | **Library** | oxc rules for tokens in `localStorage`/`sessionStorage`, and non-HttpOnly cookies set from JS | Clear static pattern | None | Hypothesis |
| Third-party scripts | **Native** | List external `<script src>`s and missing SRI in built HTML; match against an allow-list | Simple and valuable | None | Hypothesis |
| Exposed secrets | **Native** | Same secret scanner as the server, run over bundles and source maps | Shared code | Gitleaks rules MIT | Hypothesis |

## Mobile (Android / iOS / Flutter)

| Area | Decision | Mechanism | Reason | Licence risk | Label |
|---|---|---|---|---|---|
| Artifact intake (APK/AAB/IPA) | **Native** | Unzip, parse the binary AndroidManifest (AXML) and `Info.plist`, list native libs (goblin) | No mature permissive Rust AXML parser was found (search 2026-12-18: only small or 0-star repos), so a small native AXML reader is needed (~few hundred lines, Hypothesis). MobSF is the External fallback | MobSF GPL-3.0 (External only) | Verified (search) / Hypothesis |
| Permissions | **Native** | Manifest permissions and iOS usage-description keys, mapped to OWASP MASVS | Data is in the manifest or plist | None | Hypothesis |
| Local storage | **External** (MobSF static) / **Deferred** (native) | Detecting insecure storage needs DEX/Swift code analysis. Native DEX analysis is deferred | Bytecode analysis is large. Reuse MobSF | GPL External | Hypothesis |
| TLS / network security | **Native** | Android `network_security_config.xml` (cleartext, user CAs, pinning), iOS ATS exceptions in `Info.plist` | Config files, easy | None | Hypothesis |
| Authentication | **Deferred** (native) / **External** | MobSF static rules for hardcoded credentials, weak biometric/keystore use and insecure token storage; the MVP covers config-level signals natively (deep links, ATS/network config, secrets in strings) | Whether auth is done correctly (token handling, session expiry, biometric fallback) lives in DEX/Swift code flow or only shows at runtime. Both need bytecode analysis or dynamic testing, which is large and deferred. Server-side session checks are covered under Cross-layer | MobSF GPL-3.0 (External only) | Hypothesis |
| Deep links | **Native** | Intent filters and `autoVerify`, iOS associated domains and URL schemes; cross-check the hosted `assetlinks.json` / `apple-app-site-association` (declared domains only) | Config-level and cross-layer friendly | None | Hypothesis |
| Privacy / SDKs | **Native** | Identify SDKs by package prefixes (DEX class names) and framework names; read the iOS privacy manifest (`PrivacyInfo.xcprivacy`) | Signature lists are data we maintain | Third-party SDK signature lists: check licence before importing | Hypothesis |
| Flutter | **Native** (partial) | Detect Flutter (`libflutter.so`, `App.framework`), scan `libapp.so` strings for secrets and URLs. Dart AOT decompilation is **Deferred** | Dart AOT snapshots are hard to analyse statically | — | Hypothesis |
| Dynamic analysis (runtime) | **Deferred**, External later | MobSF dynamic or Frida on a customer-owned test device or emulator only | Needs devices or emulators. Out of the MVP | Frida licence not checked | Hypothesis |

**Mobile platform restrictions (stated explicitly)**
- **We audit app artifacts and source, not phones.** An iOS app cannot inspect other apps, their storage or system processes, because the App Store sandbox forbids it. Device-level data on iOS comes only from MDM (managed-app inventory, OS version, passcode compliance), and only for supervised or enrolled devices. **No security-agent for iOS.** *Claim (Apple platform docs, not re-checked in this pass).*
- **Android**: since Android 11, apps see other installed packages only through declared queries or `QUERY_ALL_PACKAGES`, which Google Play restricts. Without root, no app can read another app's private storage. A device-posture agent on Android would need Android Enterprise / device-owner provisioning. **No security-agent for Android in the MVP.** *Claim (Android docs and Play policy, not re-checked).*
- **IPA analysis**: App Store IPAs are FairPlay-encrypted. Meaningful binary analysis needs the customer's own unencrypted build (CI artifact), and the audit mode is "pre-release / CI", not "downloaded from the store". *Claim, widely documented; not re-checked.*
- **Dynamic testing** needs a jailbroken or rooted device, or an emulator/simulator. Production-signed apps may block instrumentation. This stays Deferred and customer-supplied.

## Cross-layer

| Area | Decision | Mechanism | Reason | Licence risk | Label |
|---|---|---|---|---|---|
| Correlate client artifacts ↔ API specs | **Native** | Endpoints found in JS bundles or mobile strings, compared with the OpenAPI spec: undocumented endpoints, client calls to admin routes | A join over data we already extract. This is our differentiator, and no surveyed tool does it end to end (Hypothesis, not exhaustively checked) | None | Hypothesis |
| Backend policies ↔ routes | **Native** | Map route guards (static) to the OpenAPI security schemes to the policy files in use (Rego/Cedar/framework middleware) | Static and read-only | None | Hypothesis |
| Database permissions ↔ API data exposure | **Native** | The service's DB role grants compared with the tables reachable from routes that have no authorisation | Needs a read-only DB credential (ADR-0004) | None | Hypothesis |
| Runtime evidence | **Native** | Join audit findings with telemetry (processes, listeners, logs) in SQLite | Correlation engine | None | Hypothesis |
| Server-side authorisation tests (IDOR/BOLA), session lifecycle | **External/Native, active, Deferred past MVP** | Two test accounts the customer provides, a scoped target, a request budget and an approval per run. Built natively on our HTTP client or through ZAP scripts | Active testing changes state on live systems, so it is always explicit scope and separate authorisation | ZAP Apache-2.0 | Hypothesis |

## Summary counts

All four options are used. The MVP is mostly **Native** read-only checks (configs, manifests, inventory, secrets, cross-layer joins). It uses Rust **libraries** for parsing (oxc, goblin, x509-parser, rustsec, sysinfo, notify) and keeps **External** tools optional (Trivy, Prowler, ZAP, Nuclei, MobSF, Semgrep CE, SSLyze, Lynis, OpenSCAP, osquery). **Deferred**: native bytecode analysis, mobile dynamic testing, active authorisation tests, restore tests and network sensors (Suricata/Zeek).

## Open questions

1. Can we get the Apple Endpoint Security entitlement, and how long does Apple take? Without it, the macOS agent only polls.
2. Which licence terms apply to each OSV ecosystem feed and to the Trivy DB, for caching and redistribution?
3. Do we need Rego compatibility, or is Cedar alone enough? See ADR-0005.
4. Is a native AXML reader acceptable, or should mobile be MobSF-only in the MVP?
5. Can Rustinel meet the endpoint budget? Measure it before choosing fork, library or reference.
