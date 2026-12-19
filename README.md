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

## Practical demo — Terminal 1 and Terminal 2

**Terminal 1 = target lab only.** Start the practice GraphQL API and leave it running.
Do not type scan commands here.

```bash
cd vulngraph
source .venv/bin/activate
vulngraph lab start vulnerable --port 4000
```

**Terminal 2 = VulnGraph scan and results.** Open a new terminal window/tab:

```bash
cd vulngraph
source .venv/bin/activate
vulngraph scan http://127.0.0.1:4000/graphql --lab-profile alice --format json -o reports/vuln.json
```

### How to see findings

The scan result prints directly in **Terminal 2**: score/grade, confirmed, likely,
potential and informational findings, severity, evidence and fix recommendations.
The same result is saved as a report file. View it any time with:

```bash
cat reports/vuln.json
ls reports/
```

### Compare with the hardened lab

In Terminal 1, stop the vulnerable lab with `Ctrl+C`, then start the hardened lab:

```bash
vulngraph lab start hardened --port 4001
```

In Terminal 2, scan it:

```bash
vulngraph scan http://127.0.0.1:4001/graphql --lab-profile alice
```

Expected demo difference: vulnerable lab scores low (0/100 F in the verified demo)
and hardened lab scores high (100/100 A), proving the checks detect a real
security difference. Full screenshots and explanation:
`docs/pdf/VulnGraph-Practical-Demo-Report.pdf`.

### More commands

```bash
vulngraph probes list
vulngraph schema discover http://127.0.0.1:4000/graphql --output baseline.json
vulngraph analyze complexity '{ me { id friends { id } } }'
python3 -m pytest -q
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
