# Risk register (initial)

| ID | Risk | L | I | Mitigation | Owner |
|---|---|---|---|---|---|
| R1 | Sandbox has no network/Docker → framework code unverifiable | H | H | Engines first; M2 gated on network or mirror; no unrun claims | Tech lead |
| R2 | Scope creep: 18 modules is a multi-year breadth | H | H | Vertical slices; completion matrix; "Done" definition requires API+UI+e2e | PM |
| R3 | Tooling misuse (scanner abused against third parties) | M | H | `ScopeGuard` mandatory; CI test forbids scanner code that bypasses it (M3) | AppSec |
| R4 | Cross-tenant leakage | M | H | RLS + app scoping + mandatory cross-tenant tests per endpoint | Architect |
| R5 | External data licensing/rate limits (NVD, TI feeds) | M | M | `data_sources` table with license/rate/freshness; backoff + caching | Backend |
| R6 | 3D UI hurts accessibility/performance | M | M | Instancing, LOD, 2D + table fallback, reduced-motion, perf budget in CI | Frontend |
| R7 | Broker choice made without data | M | M | ADR-003: decide at M8 from measured throughput | Architect |
| R8 | Demo data mistaken for live findings | M | H | Mandatory `provenance` field; UI badge "demo fixture"; test that fails on unlabeled seed rows | QA |
| R9 | Detection rule false positives / noisy alerts | H | M | Backtest + dry-run, cooldown, grouping, suppression, severity review | Cyber eng |
| R10 | scrypt weaker than argon2id under GPU attack | L | M | High cost params, embedded versioning, ADR-004 migration | AppSec |
