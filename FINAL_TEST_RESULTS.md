# Final test results
- pytest: 41 passed (unit/integration/cli/security)
- Lab scans: vulnerable score 0/F 16 confirmed+5 likely; hardened 100/A 0 confirmed/likely;
  partial 90/A 1 confirmed (suggestions); authorization 0/F 8 confirmed; federation 50/F 3 confirmed
- Unreachable target: EndpointError, no findings, CLI exit 3 (v1.2 bug fixed)
- Reports: 6 formats generated for 3 configs in reports/, JSON/SARIF parse in tests, secret scan enforced
- ruff: 23 remaining style warnings; bandit 4 low/1 medium documented; mypy core+transport clean
- Original v1.2 baseline: 217/217 (audit)
