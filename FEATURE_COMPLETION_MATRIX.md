# Feature completion matrix

| Area | Status |
|---|---|
| Phase 0 Forensic audit | PASS — AUDIT/* + BUILD_PLAN.md; baseline 217/217, unreachable bug confirmed |
| Phase 1 Research & architecture | PASS — docs/RESEARCH.md verified URLs/corrections, comparison matrix, graphql-core 3.3.2 chosen |
| Phase 2 Core engine | PASS — transport scope/budget/TLS/no-redirect/redaction/preflight, TOML config, env profiles; tests pass |
| Phase 3 Schema intelligence | PASS — SDL+introspection JSON, summary/graph JSON/DOT/MD/HTML, diff, templates |
| Phase 4 Discovery/misconfig | PASS — introspection/bypass verified by data, suggestions, GraphiQL, fingerprint confidence |
| Phase 5 Authz engine | PASS — profiles, BOLA root/node/nested, BFLA, field-level, mass-assignment structural, matrix; lab differentiated |
| Phase 6 Resource/DoS controls | PASS — AST cost/depth, batch/alias/directive/pagination, timing, rate-limit LAST inconclusive |
| Phase 7 Transport/protocol | PARTIAL — GET mutation/CORS/CSRF/cache/APQ implemented; WS/SSE live protocol PARTIAL (HTTP subscription check only, no WS client) |
| Phase 8 Injection/upload | PASS — safe quote payload, raw error detection, inert multipart upload auth check |
| Phase 9 Federation | PARTIAL — _service/_entities lab fixture + auth consistency; no real gateway/subgraph fixture |
| Phase 10 Lab | PARTIAL — 5 configs synthetic multi-user/tenant via graphql-core; no Apollo/Strawberry multi-engine fixtures |
| Phase 11 Reporting | PASS — TXT/JSON/MD/HTML/SARIF/JUnit, secret scan, statuses, separated scoring; PDF not implemented (optional) |
| Phase 12 CLI/UX | PARTIAL — commands/profiles/doctor/interactive basic; Windows/macOS not verified on device |
| Phase 13 Scope safety | PASS — scope/budget/redirect/secret negative tests; external requires authorization |
| Phase 14 Testing/CI | PARTIAL — pytest 40 passed; ruff 23 style warnings remain, bandit low/medium documented, mypy core clean; CI workflow file, not run on GitHub |
| Phase 15 Final audit/release | PARTIAL — this audit + ZIP clean verification; partials listed honestly, not fake PASS |
