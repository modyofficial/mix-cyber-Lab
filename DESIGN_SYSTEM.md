# Design system — "Dark SOC, one 3D centerpiece"

Brief: elegant, intimidating, 3D, every page bound to real backend data, bilingual AR/EN (RTL/LTR).

## Plan
**Color (named tokens)**
- `void` #05070D — page base (true near-black, no tinted card wash)
- `abyss` #0A1226 — panels, deep navy
- `current` #1F6BFF — electric blue: primary actions, selection, links
- `signal` #3DD6E8 — cyan, *restrained*: live-data pulse and focus ring only
- `breach` #FF3B4E — threat red: critical severity only, never decoration
- `bone` #E6ECF7 text · `ash` #8A97B2 secondary text (≥ 4.5:1 on `void`)

**Type** — one family for text, one for machine data, clearly distinct:
- *IBM Plex Sans Arabic* (Arabic + Latin, one design language for RTL/LTR) — UI and headings, self-hosted.
- *JetBrains Mono* — IPs, hashes, CVE IDs, timestamps (functional, not decorative). Scale 12/14/16/20/28/40.

**Layout (SOC Command Center)** — left-aligned in LTR, mirrored in RTL via logical properties (`margin-inline-start`, etc.).
```
┌ org ▾  global search ⌕          alerts ●  role ▾ ┐
│ nav │  ┌─────────── 3D ATTACK-SURFACE GRAPH ────┐ │
│ rail│  │ nodes=assets (size=risk, red=critical)  │ │
│     │  │ edges=relations, pulses=live alerts     │ │
│     │  └─────────────────────────────────────────┘ │
│     │  alert stream (table)   | top risks (table)  │
└─────┴──────────────────────────────────────────────┘
```

**Principles**
1. **One memorable thing:** the 3D graph. It is bound to `/api/v1/graph` — nodes are real assets; nothing is decorative.
2. Everything around it is quiet: dense tables, hairline separators that encode structure, no identical-card grid.
3. **Fear through restraint:** darkness, slow "breathing" on critical nodes, red appears only when something is actually critical.
4. **Honesty in UI:** every metric carries a source badge (`live` / `demo fixture` / `unavailable`). Unreachable integrations
   show an explicit degraded state, never a fabricated number.
5. Motion answers user action, plus one orchestrated load sequence. `prefers-reduced-motion` ⇒ static 2D graph.
6. Accessibility floor: keyboard-navigable graph, equivalent table view, visible focus, WCAG 2.2 AA, WebGL-unavailable fallback.
7. Performance budget: ≤ 2,000 instanced nodes at 60 fps on a mid-range GPU; degrade by LOD, then to 2D.

## Plan review against defaults (what changed and why)
- Dropped an acid-green/neon accent: the brief names electric blue + cyan, and a green "hacker" accent would read as cliché.
- Dropped all-caps tracked eyebrow labels; sections are named in plain sentence case.
- Avoided a KPI-card grid as the hero: the hero is the live graph; KPIs become a compact strip of sourced figures.
- Kept monospace only for machine data where alignment matters.
