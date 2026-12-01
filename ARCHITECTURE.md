# Architecture

## Layers (dependencies point inward; enforced by `tests/unit/test_architecture.py`)
```
interface (FastAPI routers, WebSocket)  ─┐
workers (collectors, scheduler, reporter)├─> application (use-cases, transactions) ─> domain (pure engines)
infrastructure (SQLAlchemy, Redis, OS)  ─┘                                              ▲ stdlib only
```
`app/domain` contains no framework imports. This is what lets every engine be executed and mutation-tested in isolation.

## Services
| Service | Responsibility | Stack | State |
|---|---|---|---|
| `api` | REST/SSE, authN/Z, tenant context, validation | FastAPI, Pydantic, SQLAlchemy | M2 |
| `worker-collect` | feed pulls (NVD, KEV, EPSS, TI), log intake | async workers, Redis | M3 |
| `worker-assess` | passive checks always; active checks only via `ScopeGuard` | Python | M3–M5 |
| `worker-detect` | stream events through detection engine, emit alerts | Python | M5 |
| `worker-report` | PDF/HTML/CSV/JSON generation | reportlab/Jinja2 | M9 |
| `web` | bilingual SOC UI + 3D graph | Next.js, TS, three.js | M2+ |
| data | PostgreSQL (truth), Redis (cache/queues), OpenSearch (events), object store (evidence) | — | M2+ |

## Tenant isolation (ADR-002)
Every table has `org_id NOT NULL`. Defense in depth: (1) application layer passes an org-scoped
context, (2) PostgreSQL Row-Level Security policies keyed on `SET LOCAL app.org_id`, (3) OpenSearch index-per-org
aliases, (4) object keys prefixed by org. Cross-tenant tests are mandatory for every endpoint.

## Core data model (PostgreSQL)
`organizations` · `users` · `memberships(user,org,role)` · `mfa_credentials` · `sessions` · `api_keys(hash,scopes)` ·
`authorizations(org, method, verified_at, expires_at, domains, cidrs, allow_active, allow_intrusive)` ·
`assets(org, type, canonical_key, criticality, exposure)` · `asset_relations` · `dns_snapshots` · `tls_observations` ·
`web_findings` · `vulnerabilities(cve, cvss_vector, kev, epss, source, fetched_at)` · `findings(asset, vuln, status, sla_due)` ·
`iocs(type,value,base_confidence,first_seen,last_seen,ttl_days,revoked)` · `ioc_sources` ·
`detection_rules(version, body, enabled)` · `alerts` · `incidents` · `incident_events` · `evidence(sha256, object_key)` ·
`playbooks` · `automation_runs(requested_by, approved_by)` · `compliance_controls` · `control_evidence` ·
`reports` · `webhooks` · `audit_log(seq, prev_hash, hash)` · `data_sources(license, rate_limit, freshness_sla)`.
Events/logs live in OpenSearch, not PostgreSQL.

## API plan (`/api/v1`, OpenAPI generated, versioned)
`/auth/*` (login, mfa, refresh, logout) · `/orgs` · `/assets` · `/authorizations` · `/scans` · `/dns` · `/tls` · `/web-findings` ·
`/vulnerabilities` · `/findings` · `/iocs` · `/events` (ingest, search) · `/rules` · `/alerts` · `/incidents` ·
`/risk` · `/graph` · `/compliance` · `/reports` · `/playbooks` · `/webhooks` · `/audit` · `/health` `/ready`.
Conventions: cursor pagination, RFC 7807 errors, `Idempotency-Key` on POST, `X-Correlation-ID` echoed.

## Repository structure
```
backend/app/{domain,application,api,infra,workers}   backend/tests/{unit,integration,security,e2e}
frontend/        infra/{docker,k8s,terraform}   docs/   .github/workflows
```
Present now: `backend/app/domain/*` and `backend/tests/unit/*` only.

## ADRs
- **001** Python/FastAPI for the platform; Go only after a measured bottleneck.
- **002** PostgreSQL RLS + app-level scoping for tenancy.
- **003** Queue/broker: start with Redis Streams (+ Postgres `SKIP LOCKED` for durable jobs). Re-decide Kafka vs RabbitMQ at
  M8 using the load-test numbers (events/s, retention, replay needs). Not decided by assumption.
- **004** Password hashing: stdlib scrypt now (N=2^15,r=8,p=1) with embedded params + `needs_rehash`; migrate to argon2id when
  `argon2-cffi` is installable. Hash format is versioned so both coexist.
- **005** Pure, stdlib-only domain layer, guarded by an architecture test.
- **006** 3D UI: three.js scene, lazy-loaded, GPU-instanced nodes, WebGL/reduced-motion fallback to 2D, plus an accessible table view.
