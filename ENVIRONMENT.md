# Phase 0 — Environment report (2026-12-01)

| Item | Found | Consequence |
|---|---|---|
| OS / CPU | Linux x86_64 | — |
| Python | 3.12.3, full stdlib (`hashlib.scrypt`, `sqlite3`, `ipaddress`) | Domain engines are stdlib-only and fully testable here |
| Node / npm | 22.x / 10.9; global: react, typescript, tsx, playwright, three **not** present | Frontend cannot be built or run in this session |
| Docker | **absent** | `docker compose` path cannot be verified here |
| Network (pip/npm) | **disabled** (`pip download fastapi` fails) | FastAPI, SQLAlchemy, Alembic, pytest, Next.js, Tailwind **cannot be installed** |
| Installed Python libs of interest | `cryptography`, `PyJWT`, `reportlab`, `Jinja2`, `Flask` | `cryptography` usable for TLS analysis (M3); `reportlab` for PDF (M9) |
| Repository | empty (greenfield) | No existing behavior to preserve |

## Decisions forced by the environment
1. **Build the domain engines first** as framework-free, stdlib-only modules (ADR-005). They are the
   part of the platform with real security semantics, and they can be genuinely executed here.
2. **Do not write FastAPI/Next.js code that cannot be run.** The directive forbids claiming features
   without tested code paths; unexecuted framework code would be a claim without evidence. The API,
   workers, migrations and UI start in M2 once network access (or a pre-populated package mirror) exists.
3. Test runner is `unittest` (stdlib). Tests are pytest-compatible, so CI can switch runners without edits.

## To continue (what the person running this needs to provide)
Enable network access for the sandbox **or** run M2 on a machine with Docker, Python 3.12+, Node 22+.
