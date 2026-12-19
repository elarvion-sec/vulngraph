# VulnGraph Practical Demo Report

**Date:** 19 December 2026  
**Run by:** AYESHA terminal demo for Ibrar Ahmad (ELARVION)  
**Tool:** VulnGraph 2.0.0 (formerly GQLProbe 2.0; internal package/command `gqlprobe`, `vulngraph` alias)  
**Source used:** local staging `~/workspace/github-gqlprobe-staging` (GitHub repo `elarvion-sec/vulngraph` created; file upload still pending app selection — this demo used the local staging copy, nothing was uploaded)  
**Environment:** Linux, Python 3.12.3, fresh venv in `/tmp`, graphql-core 3.3.2  
**Targets:** only `127.0.0.1` labs on this machine — vulnerable lab port 4000, hardened lab port 4001. No external website was scanned. Both labs were stopped after the demo.

> Screenshots are clean terminal renders of the real captured command output from this run (not typed/fake results). Raw scan reports from this run are kept with the screenshots folder.

---

## Result in one line

Vulnerable lab: **0/100, grade F** — 16 confirmed, 5 likely, 4 potential, 7 informational, 2 inconclusive (30 probes, 53 requests, exit code 1).  
Hardened lab: **100/100, grade A** — 0 confirmed, 0 likely, 1 potential, 9 informational, 1 inconclusive (28 probes, 51 requests, exit code 0).  
Tests: **41 passed**.

Say in interview: *"Same tool, same checks. The intentionally weak lab fails badly, the hardened lab passes clean. That difference is the proof the checks detect real weaknesses, not just print warnings."*

---

## Step 1 — Install in a fresh venv

```bash
python3 -m venv /tmp/vulngraph-demo/venv
source /tmp/vulngraph-demo/venv/bin/activate
pip install -e .
```

Actual result: `Successfully installed graphql-core-3.3.2 vulngraph-2.0.0`, exit 0. On Kali the same steps are used after `git clone https://github.com/elarvion-sec/vulngraph.git && cd vulngraph`, with `.venv` inside the project folder.

Say: *"I install it in a Python virtual environment so it does not disturb system packages. On Kali I always use python3 with a venv, never sudo pip."*

![Install](vulngraph-demo-screenshots/01-install.png)

## Step 2 — Doctor, labs and probes

```bash
vulngraph doctor
vulngraph lab list
vulngraph probes list
```

Actual result: doctor OK — Python 3.12.3, graphql-core 3.3.2, built-in lab OK, TLS verification on by default, reports txt/json/md/html/sarif/junit, exit 0. Labs available: vulnerable, hardened, partial, authorization, federation. Probes GQ-001 to GQ-030.

Honest note: the doctor banner still prints "GQLProbe 2.0.0 doctor" — internal branding kept for compatibility after the rename to VulnGraph. If asked, say exactly that; do not pretend otherwise.

Say: *"Doctor checks Python, libraries and the lab before I scan anything. If doctor fails, I fix the setup first instead of trusting a broken scan."*

![Doctor, labs, probes](vulngraph-demo-screenshots/02-doctor-labs-probes.png)

## Step 3 — Start the vulnerable lab and scan it

Terminal 1 (kept running; in this automated demo it ran in the background):

```bash
vulngraph lab start vulnerable --port 4000
```

Terminal 2:

```bash
vulngraph scan http://127.0.0.1:4000/graphql --lab-profile alice --format json -o reports/vuln.json
```

A quick `curl` check `{ __typename }` returned `{"data": {"__typename": "Query"}}`, proving the lab API was live before scanning.

Actual result: **Score 0/100 F, confirmed=16, likely=5, potential=4, info=7, inconclusive=2**, exit code 1 (1 = confirmed/likely findings). The `alice` lab profile is a low-privilege test user (id=1), so access-control checks compare what Alice can reach versus what she should be denied.

Say: *"This is my own practice GraphQL API on my laptop only, 127.0.0.1. No real website. The scan is safe and bounded: it maps the schema, checks access control, sensitive fields and abuse limits, and every finding needs evidence. Capability alone is not a vulnerability."*

![Vulnerable lab and scan](vulngraph-demo-screenshots/03-vulnerable-lab-scan.png)

## Step 4 — Read the vulnerable findings

Key confirmed findings from this run (full list in the summary screenshot and raw report):

| ID | Severity | Finding | Evidence from this run | Fix |
|---|---|---|---|---|
| GQ-001 | Critical | Introspection exposure | Anonymous introspection returned `__schema` with 19 types | Disable introspection in production or require strong authorization |
| GQ-008 | Critical | Unauthorized field access | Anonymous data returned for `users` | Authorize every resolver/field |
| GQ-013 | Critical | Sensitive-field exposure | `passwordHash` returned anonymously (value redacted in evidence) | Remove/authorize sensitive fields |
| GQ-009 | High | BOLA / IDOR (×3 paths) | Alice (id=1) received Bob's (id=2) data via root `user`, `node`, and nested `friends` | Object-level authorization on every path |
| GQ-020 | High | BFLA | Low-privilege profile received `adminUsers` list including the admin account | Function-level authorization |
| GQ-021 | High | Field-level authorization | `passwordHash` + `internalNotes` of another user returned | Field-level checks |
| GQ-011 | High | Mutation authorization | Allow-listed harmless `ping` mutation executed anonymously | Authorize mutations; never auto-retry mutations |
| GQ-014 | High | GET transport | Mutation executed over GET | Reject mutations over GET |
| GQ-023 | High | CORS | `Access-Control-Allow-Origin: *` with credentials=true | Strict origin allowlist |
| GQ-015 | High | Error leakage | Safe quote payload leaked raw SQL error with file path | Parameterize; generic errors |
| GQ-019 | High | File-upload security | Inert file upload accepted anonymously | Auth, size/type validation, safe storage |
| GQ-028 | High | Federation entity authorization | `_entities` returned another user via entity path | Authorize entity resolution equally |
| GQ-010 | Medium | Field guessing | Suggestions leaked `user` | Disable suggestions in production |
| GQ-026 | Medium | Debug/GraphiQL exposure | GraphQL IDE exposed at `/graphiql` | Disable debug/IDE in production |

Likely findings: query depth 20 accepted (GQ-003), batch of 20 executed (GQ-004), 50 aliases executed (GQ-005), CSRF posture from GET mutation + cookies (GQ-024), authenticated response publicly cacheable (GQ-025).

Authorization matrix: root user, node, nested friends, adminUsers, field-level — **all FAIL** (expected Deny, observed Allow).

Say: *"I do not just show a score. Each finding has severity, evidence from the actual response, and a fix. For IDOR/BOLA, Alice is user 1 but she received Bob's data, user 2 — that is the ownership check failing, proven three different ways."*

![Vulnerable findings](vulngraph-demo-screenshots/04-vulnerable-findings.png)

## Step 5 — Hardened lab: same scan, clean result

```bash
vulngraph lab start hardened --port 4001
vulngraph scan http://127.0.0.1:4001/graphql --lab-profile alice --format txt -o reports/hardened.txt
```

Actual result: **Score 100/100 A, confirmed=0, likely=0, potential=1, info=9, inconclusive=1**, exit code 0 (0 = clean).

Say: *"Now the same tool against the hardened version of the same API. If the tool always reported problems, it would be useless. Here it reports clean, because the protections are actually on."*

![Hardened lab and scan](vulngraph-demo-screenshots/05-hardened-lab-scan.png)

## Step 6 — Why hardened passes

From this run: introspection returned no schema anonymously or authenticated; no field suggestions; no GraphiQL; depth refused after 2; 50 aliases refused ("Alias count 50 exceeds maximum 10"); anonymous replay returned no protected data; BOLA paths (root/node/nested), `adminUsers` and field-level access all **denied**; anonymous mutation denied; GET mutation rejected with 405. Authorization matrix: **all 5 PASS** (expected Deny, observed Deny).

Honest detail: 100/A does not mean "perfect forever". There is still 1 potential and 1 inconclusive item (for example, a small rate-limit sample cannot prove rate limiting is absent, so it stays inconclusive instead of becoming a false finding).

Say: *"Notice what the tool refuses to claim. A small sample is marked inconclusive, not turned into a fake vulnerability. That honesty is a feature."*

![Hardened findings](vulngraph-demo-screenshots/06-hardened-findings.png)

## Step 7 — Test suite

```bash
pip install pytest   # test dependency; not installed by `pip install -e .`
python3 -m pytest -q
```

Actual result: **41 passed in 16.19s**, exit 0. Note for honesty: the first attempt in the fresh venv failed with "No module named pytest" because pytest is a test-only dependency; after installing it, all 41 tests passed. If an interviewer runs only `pip install -e .` and then pytest, tell them to install pytest first.

Say: *"41 automated tests cover the probes, scoring, exit codes and safety behaviour, so a change that breaks a check is caught before I trust a scan."*

![Pytest](vulngraph-demo-screenshots/07-pytest.png)

## Step 8 — Side-by-side summary

![Summary comparison](vulngraph-demo-screenshots/08-summary-comparison.png)

|  | Vulnerable (4000) | Hardened (4001) |
|---|---|---|
| Score / grade | 0/100 F | 100/100 A |
| Confirmed | 16 | 0 |
| Likely | 5 | 0 |
| Potential | 4 | 1 |
| Informational | 7 | 9 |
| Inconclusive | 2 | 1 |
| Probes / requests | 30 / 53 | 28 / 51 |
| Authorization matrix | 5 FAIL | 5 PASS |
| Exit code | 1 (findings) | 0 (clean) |

---

## Safety rules to state out loud

- *"I only test my own lab, or a system where I have written permission and an agreed scope: exact target, in/out of scope, allowed methods, rate limits, test accounts, time period and reporting channel."*
- *"An API target is the endpoint address. An API key/token is a secret credential. I never put secrets in reports or screenshots."*
- *"Default scans are safe and bounded. I do not run destructive mutations, credential stuffing, mass extraction or denial-of-service."*
- *"The tool recommends fixes; it does not fix the API itself. The owner fixes, then we re-scan to verify."*

## Honest limits (say these before they ask)

- Lab-verified only on localhost so far; not yet proven against a real company's API, and not a professional penetration-testing certification claim. Built by a cybersecurity learner with AI assistance — stated in the README.
- Live WebSocket/SSE subscription testing is not implemented; subscription check is HTTP-level informational.
- Federation is lab `_service`/`_entities` only, no real gateway. No real Apollo/Strawberry/Hot Chocolate fixtures; lab uses graphql-core.
- Windows/macOS not device-verified. No CVSS scoring; context severity + confidence is used.
- Internal package, command and report headers still say GQLProbe (compatibility); VulnGraph is the public name and alias command.
- GitHub: repo `elarvion-sec/vulngraph` exists with README/description; full file upload was still pending Muse GitHub App repository selection at demo time, so this run used the identical local staging copy.

## If they ask you to run it live — 60-second order

1. `vulngraph doctor` — "setup is healthy."
2. Terminal 1: `vulngraph lab start vulnerable --port 4000` — "my own weak practice API."
3. Terminal 2: scan with `--lab-profile alice` — show 0/F and one IDOR evidence line.
4. Start hardened on 4001, scan again — show 100/A and matrix PASS.
5. `python3 -m pytest -q` — "41 tests pass."
6. Close with the safety line: permission + scope, never random websites.

## Files from this run

- Screenshots: `vulngraph-demo-screenshots/01-install.png` … `08-summary-comparison.png`
- Raw reports: `vulngraph-demo-screenshots/reports/vuln.json`, `vuln.txt`, `hardened.json`, `hardened.txt`
- This report: `VulnGraph-Practical-Demo-Report.md` / `.pdf`
