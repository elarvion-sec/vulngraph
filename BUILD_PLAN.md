# GQLProbe 2.0 — Build Plan (from Phase 0 audit)

Goal: keep everything v1.2 demonstrably does (BASELINE: 217/217, lab scores 0/90/30, 19 probes, reports, menu/doctor/lab) while fixing detection semantics so verdicts mean the same thing on non-lab APIs. No phase probes any external/public endpoint; all verification is loopback labs + stub fixtures. Each phase ends with its tests green and scores/verdict changes documented — never silently.

## 1. Principles

1. **Observation ≠ finding.** Feature presence (GET, subscriptions, APQ, upload, batching within policy, public introspection on a public API) is recorded, not scored. Findings require evidence of policy violation: unauthenticated/private data, auth bypass, control bypass, or limit absence beyond a stated threshold.
2. **No answer ≠ safe.** Transport failure, auth wall, rate limiting, and missing schema produce `inconclusive/error/not_applicable`, never ENFORCED/DISABLED/CLEAN (D-01).
3. **Schema-driven, not lab-shaped.** Probes derive fields/args/selections from the discovered schema or operator input; hardcoded lab names survive only as fallback hints, labelled as such (D-08/D-09).
4. **Safe by default.** Default profile is read-only and budgeted; state-changing, upload, flood, and DoS probes are explicit opt-ins (R-01/R-02/R-07).
5. **One root cause, one finding**, with evidence items; context profiles (`lab|private|public`) set severity expectations (D-13).
6. **Compatibility is a feature:** GQ codes, CLI flags, report sections, and lab configs keep working; breaking changes (scores!) are versioned and changelogged with before/after tables.

## 2. Target model (decisions to lock in Phase 1)

- `ProbeResult`: status ∈ {pass, finding, observation, inconclusive, error, skipped, not_applicable}, evidence list, details, confidence, request count, state changes.
- Finding: code (GQ-xxx stable), title, severity (profile-adjusted), root-cause key for dedupe, evidence items, fix.
- Score: deductions only from findings, deduped by root cause; report shows deduction breakdown and scan completeness (% probes conclusive). Publish expected new lab scores before implementing (see Phase 3 gate).
- Transport: single owner of headers/cookies/token/proxy/pacing/budget/size caps (A-03). Decide: stdlib-only (drop requests) vs requests-required — recommendation: **stdlib-only core** (preserves zero-install story; removes R-08), with contract tests; revisit only if TLS/HTTP2 needs appear.
- Package layout: `gqlprobe/` package (`transport`, `schema`, `probes/`, `scoring`, `report`, `cli`, `lab/`), thin `gqlprobe.py` shim for one release, `pyproject.toml`, single version source (A-01/A-09).

## 3. Phases

### Phase 1 — Truthfulness core (P0: D-01, D-16, A-02/A-03 skeleton)
- Preflight (URL validation, benign GraphQL check, auth-wall detection) ⇒ exit 2, no score/findings on failure.
- Typed `ProbeResult`/status; transport object with header/cookie/token propagation to POST/GET/batch/multipart/WS (fixes D-11); response-size cap; same-origin redirect policy.
- CLI validation: probe-name choices, numeric ranges, malformed header error, zero-probe refusal.
- Mid-scan transport/429/5xx handling: inconclusive + incomplete marking; pacing/budget/backoff basics (R-07).
- **Gate:** BASELINE §5.1/§5.2 reproductions now exit 2 with zero findings; existing 217 checks adapted and green (verdict strings may change only where documented); header-requiring fixture consistent across probes.

### Phase 2 — Schema engine (A-04, enables D-08/D-09)
- Full schema model (wrappers, required args/defaults, inputs, enums, interfaces/unions, directives); minimal-valid-selection builder; argument synthesis; multi-hop cycle finder; snapshot v2 + type-level diff (read v1 snapshots).
- Second lab schema with different names/shapes (renamed roots, scalar roots, UUIDs, public/private mix) as anti-circularity fixture (A-07).
- **Gate:** selection builder produces valid queries for both lab schemas + stub schemas; diff detects return/arg-type changes; old snapshot still readable.

### Phase 3 — Detection semantics (P1: D-02–D-10, D-13–D-15)
- Feature-alone probes → observations with evidence-based finding conditions: GET (mutation-via-GET / cookie-auth private data), subscription (private event anon / invalid-token accepted; real graphql-ws handshake), APQ (control bypass / anon registration), upload (anon acceptance; schema-discovered mutation), batching (executed count + limit accounting), duplication (conflicting args / unmerged work), alias/directive (threshold discovery, validation observation), depth (refusal-cause classification, precise limit), rate limit (bounded claim, baseline, Retry-After, opt-in larger budget).
- Authz/IDOR/sensitive/injection/mutation generalised per D-08/D-09 (baselines compared, `--public-fields/--protected-fields`, `--token-b`, object references, existence checks, mutation severity by effect).
- Guessing: verified suggestions, honest recovered-surface reporting, budget/pacing (D-10). Fingerprint multi-signal + structured error codes (D-14). Timing median/spread or unscored (D-15). Scoring dedupe + profiles (D-13).
- **Gate (decision required from Ibrar before coding):** approve new expected lab scores. Indicative: vulnerable stays 0/F (real findings abound); hardened → 100/A (GET becomes observation) unless profile says otherwise; partial rises (one bypass root-cause finding + guessing; GET observation) — exact numbers computed from the approved model and asserted in tests, with a v1.2→2.0 score-mapping table in the changelog. Sample reports regenerated.

### Phase 4 — Orchestration and safety (D-12, R-01/R-02/R-06)
- Probe dependency graph; safe execution order (preflight → schema → observations → authz/IDOR → budgeted guessing → DoS opt-in → state-changing opt-in → rate-limit last); distress circuit breaker; per-run unique markers; state-change log + restore.
- Scope guard: non-loopback confirmation/`--yes`, `--profile safe|active`, `--dry-run`, request budget; token via env/file/getpass (R-03).
- Lab hardening: parser limits + clean errors, argument coercion, field merging/conflicts, block strings/descriptions, body caps, per-server state + reset, non-loopback bind guard (A-05/A-06/R-06) — deliberate config holes preserved exactly.
- **Gate:** default scan performs zero writes/flood on counting fixture; dependency/skip matrix tests; lab fuzz corpus ⇒ clean errors, server alive; three configs still reproduce their intended holes.

### Phase 5 — Reports, docs, packaging (A-08–A-10, R-05/R-09/R-10)
- Versioned JSON report schema; observations/inconclusive/completeness sections; redaction-by-default + URL sanitising; deduction breakdown.
- Docs rewrite: remove public-demo scan, fix stale counts, identity/version consistency per Ibrar's decision, score-mapping table, safe/active profile guide.
- Packaging: `pyproject.toml`, entry point, wordlist as package data, clean-venv install test; retire or slim `run.py` launchers.
- Test architecture: unit (stub transport) + integration (labs) + CLI layers, temp dirs, runtime budget, negative paths (A-08).
- **Gate:** canary-secret report test; docs grep gate (loopback-only examples); install-and-run from clean venv in another directory; full suite green within budget.

## 4. Compatibility and migration

- Keep: GQ-001–GQ-019 codes (new checks get new codes), CLI flags (deprecated ones warn), lab config names, menu/doctor, text report sections.
- Change deliberately: scores (Phase 3 gate), verdict vocabulary (mapped in changelog), JSON report (versioned; v1 shape available via `--report-version 1` for one release if needed), snapshot format v2 (v1 readable).
- Identity: canonical name/handle decided by Ibrar (R-10) before Phase 5; submitted-project PDFs are historical records, not edited.

## 5. Test matrix (minimum for 2.0 acceptance)

| Area | Fixtures/cases |
|---|---|
| Preflight | closed port, invalid/ftp URL, HTML 200, 500, timeout, auth wall 401, wrong path 404 |
| Feature-alone | GET-only, auth subscription, APQ allow-list, auth upload, capped batching ⇒ observations, no deduction |
| Feature-abused | GET mutation, private subscription anon, APQ control bypass, anon upload, batch bypassing rate limit ⇒ findings |
| Authz/IDOR | renamed schema, public profile, invalid token, low-priv vs admin, UUID objects, second token |
| DoS set | merging server, conflicting duplicates, batch-of-errors, alias limit 100, depth refusal by 429 |
| Guessing | scalar roots, public suggestion, budget/pacing, gated vs absent |
| Order/safety | skip/single-probe dependencies, WAF ban mid-scan, distress abort, default-profile zero writes, repeat-scan independence |
| Lab parser | nested/oversized/malformed fuzz, coercion, merging/conflicts, block strings; config holes intact |
| Reports/CLI | unknown probe, bad ranges/headers, canary redaction, score breakdown, completeness, exit codes 0/1/2 |
| Regression | adapted 217 step checks; lab scores per Phase 3 approved table; sample reports regenerated and matched |

## 6. Risks and open decisions for Ibrar

1. New lab scores (hardened 100? partial rescore?) — Phase 3 gate; affects project-report claims.
2. Canonical identity on tool/docs (Ibrar Ahmad/ELARVION vs submitted-record name) — Phase 5.
3. Stdlib-only vs requests — recommendation stdlib-only (Phase 1).
4. Default profile strictness: safe-by-default changes what a bare scan does; menu quick-probes can preset `active` for loopback labs only.
5. Whether `--report-version 1` compatibility is needed (any consumer of the JSON?).

## 7. Out of scope for 2.0

Probing any third-party/public API; exploitation beyond harmless proof (no data exfiltration, no credential attacks); non-GraphQL protocols; GUI; hosted service. New probe ideas (e.g. cost-analysis bypass, federation `_service` SDL, directive-based auth bypass) enter only as new GQ codes with fixtures, after Phase 3 semantics land.
