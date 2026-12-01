# Roadmap, completion matrix & changelog

## Milestones (each ends with: tests run, exact results, known limitations, updated matrix)
| M | Scope | Exit criteria |
|---|---|---|
| **M0** | Phase 0 inspection, docs, risk register | Environment report + architecture + threat model committed — **DONE** |
| **M1** | Domain engines for security core, vuln, risk, TI, SIEM, detection | Unit tests green; mutation checks catch injected bugs — **DONE** |
| M2 | Foundation: FastAPI app, Postgres+Alembic, auth/MFA/sessions, RBAC+RLS, audit persistence, Docker Compose, CI (lint, tests, Semgrep, Trivy, gitleaks) | `docker compose up` from clean checkout; cross-tenant tests pass |
| M3 | Assets, authorizations, DNS, TLS (uses `cryptography`), web-header assessment, passive collectors | Real data end-to-end for 5 modules |
| M4 | Vulnerability mgmt: NVD/KEV/EPSS ingestion (provenance, rate limits), findings + SLA, risk API | Ingest reproducible from recorded fixtures + live when network exists |
| M5 | SIEM ingest + OpenSearch, detection workers, alerts API | Ingest→alert latency measured |
| M6 | Incident response, evidence storage, attack-surface (authorized only) | Case lifecycle e2e |
| M7 | Web app foundation: AR/EN RTL/LTR, auth, tables, filters, org switching | Playwright e2e on real API |
| M8 | SOC Command Center + 3D attack-surface graph; broker decision from load-test data | 60 fps budget on reference GPU, 2D fallback tested |
| M9 | Compliance mappings, reporting (PDF/JSON/CSV/HTML) | Reports reproduce UI numbers exactly |
| M10 | Automation (approval gates), integration hub, webhooks | Signed webhook replay tests |
| M11 | Observability, k6/Locust performance, resilience, hardening, backup/restore drills | Performance report with real numbers |
| M12 | Clean-environment verification, deployment guide, release notes | Everything above reproduced from scratch |

## Completion matrix (honest)
Legend: ✅ implemented + tested here · ⬜ not started. "Engine" = pure domain logic only.

| # | Module | Engine | API | UI | Notes |
|---|---|---|---|---|---|
| 1 | Asset intelligence | ⬜ | ⬜ | ⬜ | scope/authorization model ✅ (`scope.py`) |
| 2 | Network intelligence | ⬜ | ⬜ | ⬜ | |
| 3 | DNS intelligence | ⬜ | ⬜ | ⬜ | |
| 4 | Web security | ⬜ | ⬜ | ⬜ | |
| 5 | TLS & certs | ⬜ | ⬜ | ⬜ | |
| 6 | Vulnerability mgmt | ✅ CVSS 3.0/3.1 | ⬜ | ⬜ | no NVD ingestion yet |
| 7 | Threat intel / IOC | ✅ | ⬜ | ⬜ | no feed ingestion yet |
| 8 | SIEM | ✅ normalize (sshd, nginx, JSON) | ⬜ | ⬜ | no storage/search yet |
| 9 | Detection | ✅ match/threshold/sequence | ⬜ | ⬜ | no rule persistence yet |
| 10 | Incident response | ⬜ | ⬜ | ⬜ | audit chain ✅ is its timeline foundation |
| 11 | Attack surface | ⬜ | ⬜ | ⬜ | guardrails ✅ |
| 12 | Risk intelligence | ✅ explainable score | ⬜ | ⬜ | |
| 13 | SOC command center | ⬜ | ⬜ | ⬜ | design in `DESIGN_SYSTEM.md` |
| 14 | Compliance | ⬜ | ⬜ | ⬜ | |
| 15 | Reporting | ⬜ | ⬜ | ⬜ | |
| 16 | IAM | ✅ passwords, TOTP, recovery, RBAC | ⬜ | ⬜ | no sessions/API keys/lockout yet |
| 17 | Automation | ⬜ | ⬜ | ⬜ | separation-of-duties rule ✅ |
| 18 | Integration hub | ⬜ | ⬜ | ⬜ | |

**Overall: 0 of 18 modules complete.** Seven engine cores are verified. No API, database, UI or 3D exists yet.

## Changelog
### M1 — 2026-12-01
Added `scope`, `audit`, `security/{passwords,totp,rbac}`, `vuln/cvss`, `risk`, `ti/ioc`, `siem/normalize`,
`detection/engine` (1,291 lines) with 75 unit tests (718 lines).

**Evidence (observed, this session):**
- `make test` → `Ran 75 tests … OK`.
- Reference checks: RFC 4226 HOTP (10 vectors), RFC 6238 TOTP (SHA1 ×6, SHA256, SHA512), CVSS 3.1 reference vectors (7).
- Mutation checks: 13 injected defects (label-boundary bypass, hard-deny removal, rebinding check removal, audit
  verify bypass, tenant check removal, self-approval, TOTP replay, CVSS scope formula, control cap, private-IP IOC,
  threshold off-by-one, no cooldown, invented timestamp) — **all 13 caused test failures**.
- Two defects found and fixed during the milestone: (a) RFC SHA512 fixture was hand-typed wrong (test bug; seeds are now derived
  from the RFC ASCII strings); (b) alert `first_seen` could reference an event outside the sliding window (engine bug).

**Known limitations (M1):** no persistence, network, API or UI; scrypt instead of argon2id; audit tail truncation is only
detectable with an externally stored head anchor; syslog parsing needs caller-supplied year/timezone; the detection
engine is single-process and assumes ordered input per batch; no performance numbers have been measured.
