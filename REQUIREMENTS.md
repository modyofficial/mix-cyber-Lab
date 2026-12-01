# Requirements & acceptance criteria

**Rule of thumb for "done":** a module is *Done* only when (1) its engine has unit tests that pass,
(2) its API enforces RBAC + tenant isolation with tests, (3) its UI page reads only from that API
(no hard-coded metrics), and (4) an e2e test exercises the path. Fixtures are labeled `demo-fixture`.

## Personas
SOC analyst (triage, hunt) · Incident responder (cases, automation) · Vulnerability manager (prioritize, track SLA) ·
Security admin (users, scope, integrations) · Auditor (read-only evidence) · Executive (risk & compliance view).

## Module acceptance criteria (summary)
| # | Module | Engine acceptance (testable) |
|---|---|---|
| 1 | Asset intelligence | CRUD + dedupe by canonical key; every asset bound to an org + verified authorization; import CSV/JSON with row-level error report |
| 2 | Network intelligence | Passive: ingest flow/ARP/DHCP/DNS logs into an asset-relationship graph; active discovery only through ScopeGuard, bounded range, rate/concurrency limits |
| 3 | DNS intelligence | Record snapshots + diff over time; SPF/DKIM/DMARC parse & grade; dangling-CNAME detection |
| 4 | Web security | Passive header/cookie/CSP/HSTS assessment with per-finding evidence and remediation text |
| 5 | TLS & certificates | Expiry/chain/key/sig-alg/SAN analysis; expiry alerts at 30/14/7 days |
| 6 | Vulnerability mgmt | **CVSS 3.x scoring (done)**; NVD ingest w/ provenance + freshness; finding lifecycle & SLA tracking |
| 7 | Threat intel / IOC | **IOC normalize/lifecycle/match (done)**; feed ingestion with license + rate-limit metadata |
| 8 | SIEM | **Normalization for sshd/nginx/JSON (done)**; bulk ingest idempotent by event id; OpenSearch search with org-scoped index |
| 9 | Detection & correlation | **match/threshold/sequence engine (done)**; rule CRUD, dry-run/backtest, alert dedupe |
| 10 | Incident response | Case state machine, evidence attachments (hash-verified), timeline from audit chain |
| 11 | Attack surface | Authorized-asset-only discovery; diff of exposed services; no internet-wide scanning (enforced) |
| 12 | Risk intelligence | **Explainable scoring (done)**; org-level aggregation with trend |
| 13 | SOC command center | Live views fed by WebSocket/SSE from real queries; 3D attack-surface graph from `/graph` API |
| 14 | Compliance | NIST CSF / ISO 27001 / CIS mappings as data; control status derived from evidence, not typed in |
| 15 | Reporting | PDF/JSON/CSV/HTML generated from the same query layer as the UI |
| 16 | IAM | **Password hashing, TOTP/recovery, RBAC (done)**; sessions, API keys (hashed, scoped), lockout |
| 17 | Automation | Playbooks with approval gates (**separation of duties done**), dry-run, full audit |
| 18 | Integration hub | Versioned REST + signed webhooks (HMAC), retry w/ dead-letter |

"(done)" = engine implemented and unit-tested in M1 — **not** the module as a whole.

## Non-functional
Bilingual AR/EN with RTL/LTR · WCAG 2.2 AA contrast & keyboard navigation · p95 API < 300 ms at 50 rps on seed data
(to be measured, not assumed) · graceful shutdown, health/readiness · structured JSON logs with correlation IDs ·
OpenTelemetry traces · secrets only via environment/secret store.
