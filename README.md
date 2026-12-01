# MIX CYBER LAB — *MIX · The Digital Mind* · THINK BEYOND. BUILD DIFFERENT.

Defensive cybersecurity platform: asset intelligence, vulnerability management, threat intel, SIEM/detection, incident response.
All active assessment is restricted to explicitly authorized assets (see `backend/app/domain/scope.py`).

## Honest status (M1 of 12)
**Verified:** 9 framework-free engines — scope/authorization guard, tamper-evident audit chain, password hashing,
TOTP + recovery codes, RBAC with tenant isolation, CVSS 3.x, explainable risk scoring, IOC lifecycle, log
normalization, detection/correlation — **75 unit tests passing**, plus mutation checks (see `docs/ROADMAP.md`).
**Not built yet:** API, database/migrations, workers, web UI, 3D dashboard, Docker/CI, reports. The matrix in
`docs/ROADMAP.md` lists every module and its real state (currently **0 of 18 complete**).

## Run it from scratch (works today)
Requirements: Python ≥ 3.10, no packages, no network.
```bash
git clone <repo> mix-cyber-lab && cd mix-cyber-lab
make test            # or: cd backend && python3 -m unittest discover -s tests -t . -v
```
Expected: `Ran 75 tests … OK`.

Try the pipeline (synthetic log lines → detection alert):
```bash
cd backend && python3 - <<'PY'
from app.domain.siem.normalize import normalize_many
from app.domain.detection.engine import Engine
rule = {"id":"R1","name":"SSH brute force","severity":"high","type":"threshold","group_by":["source.ip"],
        "window_s":300,"count":5,"match":[{"field":"event.outcome","op":"eq","value":"failure"}]}
lines = [f"Dec  1 08:00:{i:02d} web01 sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2" for i in range(6)]
events, errors = normalize_many(lines, "sshd", year=2026)
for a in Engine.from_dicts([rule]).process_batch([e.to_dict() for e in events]): print(a.severity, a.rule_name, a.group, a.count)
PY
```

## Full platform startup (planned for M2 — not yet available)
`docker compose up` (Postgres, Redis, OpenSearch, API, worker, web) + `make seed`. Will be added with a clean-checkout
verification; until then this section is intentionally a plan, not a claim.

## Docs
`docs/ENVIRONMENT.md` · `REQUIREMENTS.md` · `ARCHITECTURE.md` (ADRs) · `THREAT_MODEL.md` · `RISK_REGISTER.md` ·
`DESIGN_SYSTEM.md` · `ROADMAP.md` (matrix + changelog).

## بالعربية (ملخص)
منصة دفاعية للأمن السيبراني. **الحالة الحالية:** تسعة محركات أساسية مُختبرة فعليًا (نطاق التفويض، سجل التدقيق، كلمات المرور،
MFA، الصلاحيات، CVSS، تقييم المخاطر، IOC، تطبيع السجلات، الكشف والارتباط) مع 75 اختبارًا ناجحًا. **لم يُبنَ بعد:** الـ API
وقاعدة البيانات والواجهة ثلاثية الأبعاد وDocker. التشغيل الآن: `make test`.
