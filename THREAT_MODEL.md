# Threat model (STRIDE, abridged) — status is evidence-based

Trust boundaries: Internet↔web/API · API↔data stores · API↔workers · workers↔customer targets · platform↔third-party feeds.

| # | Threat | STRIDE | Mitigation | Status |
|---|---|---|---|---|
| T1 | Platform used to scan third parties / internet-wide | E | `ScopeGuard`: verified authorization, org allowlists, label-boundary domain match, CIDR size cap, mode gating | **Implemented + tested** |
| T2 | SSRF / DNS rebinding to metadata or internal hosts | E,I | Resolved IPs validated; loopback/link-local/metadata never targetable even if listed; IPv4-mapped IPv6 unwrapped | **Implemented + tested** |
| T3 | Runaway scanning | D | Token bucket per org, concurrency slots, global emergency stop | **Implemented + tested** |
| T4 | Intrusive checks enabled accidentally | E | Separate `allow_intrusive`, owner-only permission, default off | **Implemented + tested** |
| T5 | Credential stuffing / weak passwords | S | scrypt, length policy + blocklist, TOTP, single-use recovery codes; **rate limiting/lockout** | Hashing/TOTP **done**; lockout planned M2 |
| T6 | TOTP replay | S | `last_used_step` persisted | **Implemented + tested** |
| T7 | Cross-tenant data access | I,E | `authorize()` org check; RLS; mandatory cross-tenant tests | Domain check **done**; RLS planned M2 |
| T8 | Privilege escalation / self-approval of automation | E | Role matrix, separation of duties | **Implemented + tested** |
| T9 | Audit log tampering | T,R | HMAC hash chain, external head anchor | **Implemented + tested** (tail truncation needs anchor — documented) |
| T10 | Log injection / forged events | T | Strict parsers, no invented timestamps, deterministic ids, errors reported | **Implemented + tested** |
| T11 | Detection-state memory exhaustion | D | LRU-bounded group state | **Implemented + tested** |
| T12 | IOC poisoning / false-positive storms | T | Non-routable IPs rejected, allowlist, corroboration, TTL decay, revoke | **Implemented + tested** |
| T13 | Malicious uploads (evidence/imports) | T | Size/type limits, hash on ingest, no execution, isolated storage | Planned M6 |
| T14 | Supply-chain compromise | T | Pinned deps, Trivy/Semgrep/secret-scan in CI, SBOM | Planned M2 |
| T15 | XSS / CSRF / clickjacking | T | CSP, output encoding, SameSite cookies, CSRF tokens, secure headers | Planned M2 |
| T16 | Secrets leakage | I | Env/secret store only, `.env.example`, gitleaks | Planned M2 |
| T17 | Webhook spoofing / replay | S | HMAC signatures + timestamp tolerance | Planned M10 |

Residual risk accepted for M1: none of the network-facing controls (T5 lockout, T13–T17) exist yet; there is no network-facing code yet.
