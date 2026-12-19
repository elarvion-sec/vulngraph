# GQLProbe 2.0 — Security Risk Register

Risks of the tool itself: to the operator, to the target, and from the lab fixture. The tool is dual-use by design; the register assumes authorized lab/own-API use and asks where v1.2 makes misuse, accidents, or self-harm easier than necessary. Each item: **Location / Impact / Correction / Tests**. Likelihood/impact are qualitative for the intended use (student/lab + authorized testing).

## R-01 — No scope guard: any URL is probed immediately, including state-changing and flood probes [High]

- **Location:** `main:2571-2625`, `menu_loop:2432-2450`; disclaimer is print-only. A full scan sends depth-50, batch-100, alias-101, ≤1,373 guessing requests, 20-request flood, mutations, APQ registration, and a file upload.
- **Impact:** One typo'd URL (prod instead of staging) receives a DoS-shaped, state-changing scan. No confirmation, no allow-list, no dry-run, no request budget. Legal exposure the disclaimer mentions (e.g. PECA 2016) is not reduced by any technical control.
- **Correction:** Preflight + target summary + explicit confirmation for non-loopback targets (`--yes` for automation, recorded in report); profiles: `safe` (default: no mutations/upload/flood/DoS set), `active` (opt-in per category); global request budget + pacing; `--dry-run` listing probes/request counts. Loopback lab targets stay frictionless.
- **Tests:** non-loopback without confirmation ⇒ refuses; safe profile sends zero state-changing requests (fixture counts); budget cap aborts cleanly with partial report.

## R-02 — State-changing probes run by default, without undo [High]

- **Location:** `probe_mutation:1415` (`updateProfile` writes bio with token, then attempts anon; on vulnerable lab the anon write lands on user 1), `probe_upload:1933` (real file upload), `probe_persisted:1862` (registers hash).
- **Impact:** Authorized scans alter target data; repeated scans compound; uploaded content may be stored/served by real systems; evidence doesn't record exactly what was changed or how to revert.
- **Correction:** Opt-in flags (`--allow-mutations`, `--allow-upload`), unique marker values, before/after capture and restore attempt, report section listing every state change made.
- **Tests:** default scan ⇒ no writes on write-counting fixture; opt-in scan ⇒ marker written and restored; report lists changes.

## R-03 — Token and header secrets exposed via argv and environment inheritance [Medium]

- **Location:** `--token/--header` CLI args (`:2528-2531`); menu token input echoed (`input()`, `:2438`); proxy env honoured by requests and manually by WS code (`:1813-1845`).
- **Impact:** Tokens visible in shell history and process lists; a stray `http_proxy` can route target traffic (with Authorization header) through an unintended proxy; NO_PROXY parsing is exact-match only.
- **Correction:** `--token-env VAR` / token file / hidden prompt (`getpass`); warn when token passed via argv; explicit `--proxy/--no-proxy` with env inheritance documented and shown in scan config; never send credentials to a different origin on redirect (R-04).
- **Tests:** token via env works and stays out of argv/report; proxy shown in config; redirect cross-origin strips Authorization.

## R-04 — Redirect, TLS, and response-size handling [Medium]

- **Location:** `http_request/http_raw:378-456` (requests/urllib defaults: redirects followed, TLS verified, body read fully into memory before 500-char truncation); no `--ca-bundle/--insecure` option; WS path uses `http.client` with default TLS.
- **Impact:** A target (or MITM on http) can redirect probes — including Authorization — to another origin; a hostile/broken target can exhaust memory with an unbounded response; internal PKI endpoints can't be scanned correctly, tempting users to disable verification elsewhere.
- **Correction:** Same-origin redirect policy (or none) with credential stripping; streaming read with size cap; `--ca-bundle` support and a loudly-warned `--insecure` if offered at all; record final URL in evidence.
- **Tests:** cross-origin redirect fixture; 100 MB response fixture capped; self-signed fixture with CA bundle passes, without fails cleanly (exit 2).

## R-05 — Report/evidence leakage of secrets and personal data [Medium]

- **Location:** `redact:492-511` (short strings verbatim), JSON report probe details + `schema_raw` (`:2125-2150`), endpoint verbatim, error messages quoted in evidence/fingerprint, authz evidence shape, IDOR user ids.
- **Impact:** Reports are meant to be shared (project submission, GitHub); a short secret/PIN, schema descriptions/defaults, internal hostnames in URLs, or error-embedded data can leak. Prior report verified the *token* specifically — broader canaries were not tested.
- **Correction:** Redact all values to type/length by default; strip URL userinfo/query; cap and sanitise quoted errors; `--detailed-evidence` opt-in with warning; report schema version.
- **Tests:** canary secret in field/error/URL/schema-description never appears in default TXT/JSON; detailed mode includes it only with flag.

## R-06 — Lab fixture can be exposed and is deliberately vulnerable [Medium]

- **Location:** `lab_api.py main:1487-1510` (`--host` overridable, no warning), print_config lists lab tokens, global mutable data, parser crashes (ARCHITECTURE A-05), unbounded body read (`:1465`), ThreadingHTTPServer without timeouts.
- **Impact:** `--host 0.0.0.0` on a shared network publishes an unauthenticated, mutable, crashable API with known tokens; even on loopback, other local users/processes can reach it. Fake data limits harm, but the pattern teaches unsafe defaults.
- **Correction:** Warn loudly on non-loopback bind and require `--expose-lab` acknowledgement; body-size/timeout limits; crash-proof handler (A-05); per-server state + reset; document that lab tokens are public fixtures.
- **Tests:** non-loopback bind without flag refuses; oversized/malformed bodies ⇒ clean 4xx, server alive; reset works.

## R-07 — Scan traffic volume and target distress have no circuit breaker [Medium]

- **Location:** `Scan.run:1997-2020`; guessing ≤1,373 requests, DoS set, flood; per-request timeout only (`--timeout`), no total budget/pacing/backoff; 429/5xx don't pause the scan (except GET verdict).
- **Impact:** Against a fragile authorized target the scan can cause or prolong an outage, get the operator IP-banned mid-assessment, and then misreport the ban as hardened behaviour (D-01/D-12).
- **Correction:** Pacing (`--delay`), total request/time budget, backoff on 429 (honour Retry-After), abort threshold on 5xx/transport errors with partial report marked incomplete.
- **Tests:** distress fixture (500 after N) ⇒ scan pauses/aborts, report incomplete, later probes inconclusive not safe.

## R-08 — Supply-chain and install safety [Low]

- **Location:** `run.py setup:64-75` (`pip install -q requests`, unpinned), `requirements.txt`, launchers.
- **Impact:** Unpinned dependency fetched at setup time; venv created inside source tree; no hashes. Low for a student tool, but 2.0 packaging should not regress it.
- **Correction:** Pin compatible range in `pyproject.toml`; document stdlib-only mode; avoid network installs in `doctor`/menu paths.
- **Tests:** clean install from lock/range; offline stdlib-only run passes doctor + lab scan.

## R-09 — Documentation encourages probing a third-party public API [Medium]

- **Location:** `DEMO.md:134-193`, `README.md:180` (full scan of `countries.trevorblades.com`, score 25/100, “named exception because it exists to be queried”).
- **Impact:** Contradicts the tool's own authorization rule and normalises scanning services without written permission; readers will imitate with less benign targets/probes (mutations/upload/flood against a public demo).
- **Correction:** Remove the public-target run from 2.0 docs; replace with local fixture results; state plainly that public demos are not authorization for active probing. Keep historical note only in changelog if needed, without instructions.
- **Tests:** docs grep gate — no third-party target instructions; examples all loopback/own-API.

## R-10 — Identity/provenance inconsistency in release artefacts [Low]

- **Location:** AUTHOR/banner/docs/PDFs (older name/handle) vs current identity (ELARVION); lab/tool version drift (1.2 vs 1.1).
- **Impact:** Submission/portfolio confusion; possible academic-integrity questions if names differ across artefacts without explanation.
- **Correction:** Ibrar decides canonical name/handle per artefact (submitted project record may need to stay as submitted); single version source; changelog entry explaining any rename.
- **Tests:** release checklist greps name/version consistency across tool, lab, docs, sample reports.

## Accepted risks (explicit)

- Introspection/guessing/suggestion probes inherently enumerate schema — intended function, gated by R-01 scope controls.
- Fingerprinting sends one malformed field query — negligible.
- Lab fake credentials are public by design — mitigated by loopback default + R-06.
