# GQLProbe 2.0 — Phase 0 Baseline

Date: 2026-12-18 (Asia/Karachi). Scope: forensic, read-only audit. No source file was modified and no external/public endpoint was probed. The ZIP was extracted only to `/tmp/gqlprobe-audit/`; all execution was against loopback lab servers started by the included tests/doctor, a closed loopback port, or in-process lab objects.

## 1. Inputs and provenance

| Input | SHA-256 / size | Notes |
|---|---|---|
| `~/workspace/user/files/GQLProbe-Full-Tool_1__1_equy.zip` | `172b1e24d48c989c8c7793e6190c7602b1c6131ed95c910ed6c2f172f5d27aa5`, 99,881 bytes | 18 entries under `gqlprobe/` (17 files + directory) |
| `~/workspace/user/files/GQLProbe_Full_Project_Report_2_y4w6.pdf` | `96afda380785b90bbf7016c373ea84e005d0171beb3affcf485806f5b20b7c0b`, 23 pages | Tool v1.2 project report |
| `~/workspace/user/files/GQLProbe_How_It_Works_3_kqvu.pdf` | `5fccc1bfacc032b49af524d5bded52cbc554196fd24e78460dd3b1d1ba60867d`, 5 pages | Step guide; some stale counts (see §6) |
| `~/workspace/your_files/gqlprobe-test-report-2026-12-18.md` | prior report | 15/16 pass; unreachable-target bug; 217/217; vulnerable 0/100 with 19 findings, hardened 90/100 with 1, partial 30/100 with 5 |

ZIP inventory (lines): `gqlprobe.py` 2,629; `lab_api.py` 1,510; `test_gqlprobe.py` 566; `run.py` 121; `wordlist.txt` 1,398 lines (1,373 names + comments/blanks); README/DEMO/step/research docs; vulnerable+hardened sample reports (TXT+JSON); `run.sh`, `run.bat`, `requirements.txt` (unpinned optional `requests`).

Identity note (from prior report, confirmed in source/docs): tool/PDFs say an older name/handle; current identity is ELARVION. `gqlprobe.py:106`, `lab_api.py:75`. This is a release/documentation correction, not a detection issue; do not silently rewrite submitted-project provenance without Ibrar's decision.

## 2. Commands actually run in this audit

Environment: Linux, Python 3.12.3, system `requests` 2.31.0. No venv was created and nothing was installed (the prior report already verified venv install with requests 2.34.2).

```bash
# extract read-only copy (path-traversal checked) to /tmp/gqlprobe-audit
python3 gqlprobe.py --help          # exit 0
python3 gqlprobe.py --version       # GQLProbe 1.2, exit 0
python3 gqlprobe.py --list-probes   # GQ-001..GQ-019
python3 gqlprobe.py --check --no-color   # doctor: all good, exit 0 (starts vulnerable lab on loopback)
timeout 300 python3 test_gqlprobe.py     # 217/217 checks passed, exit 0, ~26 s
```

Plus targeted in-process/loopback experiments (§5). The full three-config scores were re-verified through the included suite, which asserts them exactly (`test_gqlprobe.py:512-519`), rather than by three extra manual CLI scans.

## 3. Baseline results (reproduced)

| Check | Result | Evidence |
|---|---|---|
| CLI help/version/list-probes | PASS | 19 probes GQ-001–GQ-019 listed with severities |
| Doctor | PASS | Python, requests, lab/wordlist present, free port, lab starts |
| Included suite | **217/217 PASS**, exit 0 | Steps 1–9 against vulnerable/hardened/partial labs on free loopback ports |
| Vulnerable lab | **0/100 F, 19 findings** | 4 critical / 10 high / 4 medium / 1 low per prior report + sample JSON. Note: 19 findings ≠ 19 codes — GQ-008 fires ×4 and GQ-011 ×2, while GQ-002/GQ-010/GQ-012/GQ-015 do not fire (15 distinct codes). The coincidence invites misreading. |
| Hardened lab | **90/100 A, 1 finding** | Sole finding GQ-014 (GET queries work) — see DETECTION_ISSUES D-02: the “hardened” baseline is penalised for a feature alone |
| Partial lab | **30/100 F, 5 findings** | 3× GQ-002 (__type/GET/newline bypasses) + GQ-010 + GQ-014 |
| Sample reports | Consistent | Sample JSON finding-code multisets match the asserted rerun scores |

Conclusion: v1.2 does what its lab/tests claim. The Phase 0 problem is not “does it run” but detection semantics outside the three lab configs it was co-designed with: several probes treat feature presence as vulnerability, several hardcode the lab schema, and failure modes (unreachable, rate-limited, custom headers, unknown probe) produce confident wrong verdicts.

## 4. Prior-report reconciliation

- **Confirmed:** 217/217, three lab scores, token absent from reports, mutation allow-list refusal, snapshot/diff, single-probe mode.
- **Confirmed and widened:** unreachable bug (§5.1) — it is not one verdict but a family: most probes map “no answer” to a safe verdict (DISABLED/BLOCKED/ENFORCED/CLEAN) and timing maps it to a finding.
- **Confirmed:** stale step-guide counts (schema “10 types”, 3 mutation fields; actual 12 types, 4 mutations incl. `uploadFile`); `--json -o report.txt` writes JSON into a `.txt` name.
- **New in this audit:** unknown `--probe` name exits 0 with 100/100 A and zero probes (§5.2); feature-alone severities (GET/subscription/APQ/upload); field-duplication vs GraphQL field merging; extra-header dropping in batch/APQ/upload/GET paths; lab parser/executor crash and recursion limits; execution-order/state-pollution issues. Details in DETECTION_ISSUES.md, ARCHITECTURE_REVIEW.md, SECURITY_RISK_REGISTER.md.

## 5. Targeted experiments (loopback / in-process only)

### 5.1 Unreachable target — false safe verdicts + false finding

`Scan('http://127.0.0.1:<closed-port>/graphql', token=..., timeout=1).run()`:

- Score **95/100**, one finding: GQ-016 “No rate limiting observed: 20 identical queries in a row all answered (no 429…)” — nothing answered; all 20 were connection failures (status 0, ignored at `gqlprobe.py:1497-1512`).
- False safe verdicts: introspection `DISABLED`, bypass `BLOCKED`, batching `DISABLED`, authz `ENFORCED`, mutation `AUTH ENFORCED`, guessing `NOT RECOVERABLE`, get `BLOCKED`, injection `CLEAN`, sensitive `CLEAN (NO SCHEMA)`.
- Honest verdicts: depth `SKIPPED`, alias/duplication/directive `INCONCLUSIVE`, idor `INCONCLUSIVE`, persisted/upload `INCONCLUSIVE`. Subscription `INCONCLUSIVE` but with wrong evidence (“no usable URL” — the URL was usable; the connection was refused and `_ws_upgrade_status` collapses every exception to `None`, `gqlprobe.py:1792-1860`).
- `not-a-url` behaves the same way. CLI exit is 1 (finding) instead of documented 2 (error). Location: no preflight anywhere; `do_scan` (`gqlprobe.py:2308-2359`) only returns 2 on exception/report-write failure, and `http_request` deliberately converts network failure to status 0 (`gqlprobe.py:378-420`), which probes then ignore.
- **Correction:** preflight (URL parse + one benign GraphQL request + response-shape check) before any probe; unreachable/invalid/non-GraphQL ⇒ clear error, exit 2, no findings, no score. Mid-scan transport failure ⇒ probe `ERROR/INCONCLUSIVE`, never a safe verdict. **Tests:** closed port, invalid URL, non-GraphQL HTTP 200 HTML, HTTP 500, timeout, TLS failure — all exit 2 with zero findings; server dies mid-scan ⇒ affected probes inconclusive, scan marked incomplete.

### 5.2 Unknown probe name — silent 100/100

`gqlprobe.py http://127.0.0.1:44999/graphql --probe nosuchprobe` ⇒ exit **0**, report “Score: 100/100 (grade A), Probes (0)”. Location: `--probe/--skip-probe` are free strings (`gqlprobe.py:2555-2558`); `Scan.wanted()` (`gqlprobe.py:800-804`) simply matches nothing; `do_scan` scores an empty finding list as 100. Impact: a typo in CI (`--probe introspectoin`) passes the gate having tested nothing — worse than the unreachable bug because it looks like success. **Correction:** `choices=PROBE_NAMES` (or explicit validation) + refuse zero-probe scans + report must state probes run/skipped/errored. **Tests:** unknown probe/skip names exit 2; `--skip-probe` everything exit 2; valid single probe still works.

### 5.3 Lab parser/executor probes (in-process)

- Depth-2,000 nested selection set and depth-2,000 nested list value ⇒ `RecursionError` (parser `lab_api.py:389-586`, `query_depth:591`, shape check `:616`, executor recursion). Only guard is `MAX_DEPTH_CAP=60` checked *after* parsing (`lab_api.py:808-810`), so parsing itself is unprotected. Over HTTP this kills the handler thread/connection instead of returning a GraphQL error.
- Type-confused arguments crash the executor with non-`GraphQLError` exceptions: `search(q:1)` ⇒ `AttributeError`; `user(id:{})` / variable `id:[]` ⇒ `TypeError: unhashable`. `execute()` catches only `GraphQLError` (`lab_api.py:774-847`).
- Validation gaps (accepted silently): unknown arguments, missing required `id`, wrong-typed `id`, multiple operations with no `operationName` (first wins), conflicting duplicate fields `user(id:"1"){id} user(id:"2"){id}` (last wins — spec requires a validation error), unknown directives, scalar field with sub-selection (`admin { x }` returns the scalar), empty selection set `{ }` ⇒ `data: {}`.
- Unsupported valid GraphQL: block strings `"""..."""`, descriptions before operations, fragment-definition directives, variable-definition directives, SDL (`schema { ... }`).
- Introspection model errors: `uploadFile` return type kind is `SCALAR` (not OBJECT) because `_type_from_str` only knows Query/Mutation/User/Post (`lab_api.py:229-237`); `file` argument is typed `String`, not an `Upload` scalar; `inputFields`/`interfaces`/`enumValues`/`possibleTypes` are returned raw, ignoring the requested sub-selection (`lab_api.py:960-1050` approx.).

### 5.4 Scoring arithmetic

`SEVERITY_SCORE = critical 25 / high 15 / medium 10 / low 5`, floored at 0 (`gqlprobe.py:261-262,367-372`). Feature-alone deductions: GET medium ⇒ 90, subscription high ⇒ 85, APQ medium ⇒ 90, upload high ⇒ 85 — before any evidence of auth bypass or harm. Duplicate root causes stack (partial: 3× GQ-002 = −45 for one naive guard). `query_cost()` (`gqlprobe.py:635-648`) returns 2 for the 50× duplication query and 2 for the directive query (regex only counts names followed by `({:}`), 305 for alias-101 — the reported “cost” is not meaningful for two of the three DoS probes.

## 6. Documentation drift found

| Location | Claim | Reality |
|---|---|---|
| `STEP_BY_STEP_GUIDE.md`, `DEMO.md:45`, How-It-Works PDF | schema 10 types; 3 mutation fields | 12 types; 4 mutations (`uploadFile` added in v1.2) |
| `DEMO.md:134-193`, `README.md:180` | full run against public demo `countries.trevorblades.com`, score 25/100 | Conflicts with the tool's own “lab only / written permission” rule; a named exception in docs teaches users to probe third parties. 2.0 docs must remove or reframe (see SECURITY_RISK_REGISTER R-09) |
| `gqlprobe.py` docstring / README | exit 2 = error | Unreachable/invalid/unknown-probe paths exit 1/1/0 (§5.1–5.2) |
| Lab vs tool version | — | `gqlprobe.py` VERSION 1.2, `lab_api.py` VERSION 1.1, Server header `GQLProbe-Lab/1.1` |

## 7. What was NOT verified

No external endpoint, no real GraphQL server (Apollo/Yoga/Hasura/etc.), no TLS endpoint, no cookie-auth API, no websocket server that actually upgrades (101 path untested — lab never returns 101), no Windows/macOS run, no `urllib`-fallback run in this audit (requests was present; prior report used requests too). Detection claims about real engines are therefore code-reading inferences, labelled as such in DETECTION_ISSUES.md. Phase 1+ must add fixture servers/stub transports rather than probing public APIs.
