# GQLProbe 2.0 Final Audit
Phase table: see FEATURE_COMPLETION_MATRIX.md and PHASE_REPORTS/phase-0..15.md.
Original v1.2 preserved untouched in original-v1.2/. GQ-001..019 preserved, semantics corrected,
GQ-020..030 added. Detection: feature support alone != vulnerability; rate-limit small sample
inconclusive; sensitive names heuristic until data returns.
v1.2 vs 2.0: monolith 2629 lines -> modular package; regex/mini-parser -> graphql-core AST;
single token -> env profiles + matrix; txt/json -> 6 formats; 3 lab configs -> 5;
unreachable false findings -> preflight exit 3; no scope -> scope/budget/redaction.
Tests: FINAL_TEST_RESULTS.md. Limitations: KNOWN_LIMITATIONS.md (honest PARTIALs).
Verdict: genuinely working local lab-verified 2.0 CLI; WS/SSE, multi-engine fixtures,
Windows/mac verification remain partial — not claimed complete.
