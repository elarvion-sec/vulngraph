# VulnGraph architecture
src/gqlprobe: cli, config (TOML/env profiles), transport (scope/budget/TLS/no-redirect/
redaction/preflight), graphql (graphql-core AST cost/depth), schema (SDL/introspection,
graph export, diff, templates), probes (GQ-001..030 registry+engine, rate-limit last),
authorization (matrix, mass-assignment), fingerprint, reporting (6 formats+secret scan),
lab (graphql-core execution, 5 configs, synthetic multi-user/tenant). Deterministic core, no AI verdicts.
Dependency: graphql-core ~=3.3 (proper parser). Optional extras: dev, ws.
