# VulnGraph — GraphQL Security Intelligence CLI

*Formerly GQLProbe (2.0). The internal Python package and `gqlprobe` command keep their original names for compatibility; `vulngraph` is available as an alias command.*

Evidence-driven GraphQL security assessment for authorized testing and local labs.
Preserves GQ-001..GQ-019 from v1.2 with corrected semantics (GET/subscription/APQ/upload/
batching support alone = informational; small rate-limit sample = inconclusive), plus
GQ-020..GQ-030 (BFLA, field-level, mass-assignment structural, CORS, CSRF, cache,
debug, fingerprint, federation, pagination, tenant).

> AUTHORIZED USE ONLY. Only test APIs you own or have written permission to test.
> External targets require `--authorized` and scope config. Default scope is localhost.

## Install (Kali/Linux)
```bash
git clone https://github.com/elarvion-sec/vulngraph.git && cd vulngraph
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
gqlprobe doctor
```
Windows: `py -m venv .venv`, `.venv\Scripts\activate`, `pip install -e .`

## Lab + scan
```bash
gqlprobe lab start vulnerable --port 4000   # terminal 1
gqlprobe scan http://127.0.0.1:4000/graphql --lab-profile alice --format json -o reports/vuln.json
gqlprobe lab start hardened --port 4001
gqlprobe scan http://127.0.0.1:4001/graphql --lab-profile alice
gqlprobe probes list
gqlprobe schema discover http://127.0.0.1:4000/graphql --output baseline.json
gqlprobe analyze complexity '{ me { id friends { id } } }'
python -m pytest -q
```
Exit codes: 0 clean, 1 confirmed/likely findings, 2 usage/scope, 3 endpoint failure, 4 internal.
Unreachable target = exit 3 with no false findings (v1.2 bug fixed).

Profiles via TOML + env vars (secrets never in reports): see `policies/example.toml`.
Docs: docs/USER_GUIDE.md, docs/CLI_REFERENCE.md, docs/PROBE_REFERENCE.md,
docs/ARCHITECTURE.md, docs/RESEARCH.md, FINAL_AUDIT.md, KNOWN_LIMITATIONS.md.

## About / disclosure
Built by ELARVION, a cybersecurity learner and emerging technical builder, with
AI assistance for implementation, testing and documentation. Lab-verified only
(localhost); not a claim of professional penetration-testing certification.
Known limitations: see `KNOWN_LIMITATIONS.md`. PDF guide and assessment:
`docs/pdf/`.
