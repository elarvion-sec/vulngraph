# GQLProbe 2.0 — Architecture Review

Theme: v1.2 is a well-organised single file that has outgrown being a single file. The lab, probe, tests, and docs are co-designed around the same hardcoded schema, so the suite proves self-consistency more than detection accuracy. Each item: **Location / Impact / Correction / Tests**.

## A-01 — Monolith: UI, transport, schema, probes, reports, lab control, CLI in one 2,629-line module

- **Location:** `gqlprobe.py` — colours/banner/menu/doctor (`:119-256,2365-2518`), HTTP (`:378-512`), schema (`:547-648`), builders (`:654-744`), `Scan` with 19 probes (`:756-2034`), reports (`:2040-2198`), lab subprocess control (`:2204-2246`), CLI (`:2520-2629`). Global mutable state: `QUIET`, colour class `C` mutated by `C.disable()` (`:141-166`).
- **Impact:** Any probe change risks UI/report/CLI behaviour; unit testing a probe requires importing the whole tool (tests do exactly this); library use (`import gqlprobe; Scan(...)`) drags in menu/doctor/lab code; colour/quiet globals make concurrent or repeated in-process scans interfere.
- **Correction:** Package split preserving CLI behaviour: `transport`, `schema`, `probes/*`, `scoring`, `report`, `cli`, `lab` (fixture), with `gqlprobe.py` as a thin compatibility shim for one release. No globals; config object passed explicitly.
- **Tests:** import each module without side effects; two scans in one process with different colour/quiet settings; CLI golden-output comparison pre/post split.

## A-02 — `Scan` god class; string verdicts; dict findings/probes

- **Location:** `Scan.__init__:760-798` (15 params), probe methods sharing `self.schema/findings/probes/timings/engine`; verdicts as free strings compared by substring (`"EXPOSED" in verdict`, `"ENABLED" in verdict`); `record()`/`add_finding()` dicts (`:806-815`); report colour logic re-parses verdict strings (`print_results:2271-2306`, with a comment admitting substring tests lie).
- **Impact:** Dependencies between probes are implicit reads of other probes' verdict strings/schema (DETECTION D-12); a verdict rename silently breaks bypass/guessing/field-map; no typed result means reports, scoring, and tests all string-match; partial/incomplete scans cannot be represented.
- **Correction:** Typed results (`ProbeResult{status: pass|finding|observation|inconclusive|error|skipped|not_applicable, evidence[], details, confidence}`), declared probe metadata (dependencies, auth needs, state-changing, request budget), orchestrator that resolves dependencies and records completeness.
- **Tests:** verdict/status enum exhaustiveness in reports; dependency-resolution unit tests; rename-safety (no string comparisons outside presentation).

## A-03 — Transport is not an abstraction; duplicated HTTP paths

- **Location:** `http_request:378` and `http_raw:421` duplicate requests/urllib logic; probes bypass `Scan.post` with direct `http_request/http_raw` calls (batching, guessing, timing, APQ, upload); `gql_get` lacks extra headers; WS upgrade hand-rolled with manual proxy handling (`:1792-1860`).
- **Impact:** Header/auth/cookie context dropped per-path (DETECTION D-11); no single place for timeouts, retries, pacing, request counting/budget, response-size caps, redirect policy, TLS options, or traffic logging for evidence; requests-vs-urllib behavioural differences (redirects, proxy env, error types) leak into verdicts.
- **Correction:** One `Transport` owning base URL, headers, cookies, token, timeout, pacing/budget, size caps; methods `graphql_post/get/batch/multipart/ws_handshake` returning a typed `Response{status, headers, json, raw_excerpt, elapsed, transport_error}`. Decide requests-required vs stdlib-only explicitly (see BUILD_PLAN); if both remain, contract-test both.
- **Tests:** transport contract suite run against both backends; header/cookie propagation asserted on every method; budget/pacing enforcement; oversized-response cap.

## A-04 — Schema model too lossy for schema-driven probing

- **Location:** `parse_schema:557-611`, `_unwrap_type:547-554`, `find_cycle:613-633`, snapshot/diff `:2162-2198`.
- **Impact:** Wrappers (NON_NULL/LIST), required args, defaults, input objects, enums, interfaces/unions, descriptions/deprecation are discarded, forcing probes to hardcode lab shapes (authz/IDOR/sensitive/injection/upload) and guess argument values (`id:"1"`, `q:"lab"`). Depth builder assumes an `id` leaf and a direct self-cycle. Snapshot diff misses return-type and arg-type changes.
- **Correction:** Full schema model (types, fields, args with type refs + required/default, input fields, enums, interfaces, unions, directives); minimal-valid-selection builder and argument-value synthesis from types; multi-hop cycle finder; snapshot v2 with type-level diff (versioned format).
- **Tests:** schema fixtures with unions/interfaces/input objects/required args; selection builder validity against lab + stub schemas; diff detects return-type change.

## A-05 — Lab parser: no resource limits, incomplete GraphQL, crashes instead of errors

- **Location:** `lab_api.py` lexer `:319-386`, parser `:389-586`, `query_depth:591-614`, `query_shape_violation:616-683`, executor `:721-1238`, handler `:1312-1474`. Reproduced in BASELINE §5.3.
- **Impact:** RecursionError on deeply nested documents/values (depth cap checked only after parse, `:808`); executor crashes (`AttributeError/TypeError`) on type-confused args, killing handler threads; unbounded `Content-Length` read (`:1465-1467`, `int()` unguarded); no token/document/body size limits; missing block strings/descriptions/fragment-definition directives/SDL; validation gaps (unknown/missing/wrong-typed args, conflicting duplicates last-wins, scalar sub-selections, multi-operation without name). The lab therefore teaches some wrong GraphQL semantics and cannot serve as a robustness fixture.
- **Correction:** Iterative or depth-capped parsing with explicit limits (document bytes, tokens, nesting, selection count) returning GraphQL errors; argument coercion/validation per schema; field-merging + conflict detection; catch-all handler error mapping to 400/500 JSON without thread death; body-size cap; support block strings/descriptions. Keep deliberate vulnerabilities config-gated, never accidental.
- **Tests:** parser fuzz corpus (nested/oversized/malformed) ⇒ clean errors, server stays up; spec-semantics cases (merging, conflicts, coercion); each config's deliberate holes still reproduce exactly.

## A-06 — Lab state and config coupling

- **Location:** module-global `USERS/POSTS/TOKENS` (`lab_api.py:84-107`), mutated by `updateProfile/grantAdmin`; `CONFIGS:110-145` booleans; `LabState` flood guard `:1240-1261` (identical-query key, unbounded `seen` dict growth); duplicated constants between lab and probe (`PROTECTED_FIELDS`, `MUTATION_ALLOWLIST` in both files); version drift (tool 1.2 / lab 1.1).
- **Impact:** Scans pollute each other and the fixture (bio changed, role granted, APQ hash registered); parallel test labs share nothing (separate processes — good) but sequential scans against one lab are not independent; adding a lab behaviour means editing config + executor + probe + tests + docs in lockstep; `seen` grows with every distinct query (guessing = 1,373 keys).
- **Correction:** Per-server state object with reset; config as composable feature flags shared by lab and test expectations; single source for shared constants (or explicit contract test); bounded flood-guard storage; aligned versioning.
- **Tests:** reset restores pristine data; two sequential scans identical; config-flag matrix test; flood-guard memory bound.

## A-07 — Probe/lab/test/docs co-design (circular validation)

- **Location:** hardcoded field names/shapes across `gqlprobe.py` probes, `lab_api.py` schema, `test_gqlprobe.py` assertions, README/DEMO/step guide; fingerprint shapes match lab error text; rate-limit probe matches lab identical-query guard; duplication probe matches lab non-merging executor.
- **Impact:** 217/217 proves the three artefacts agree, not that detection generalises. Every accuracy issue in DETECTION_ISSUES.md is invisible to the suite because the fixture embodies the probe's assumptions.
- **Correction:** Independent fixtures: stub transports with recorded response shapes (auth-walled, merging server, public API, renamed schema, cost-based limiter, APQ allow-list, auth-required upload/subscription); at least one second lab schema with different names/shapes; property tests for scoring/report invariants.
- **Tests:** fixture matrix in BUILD_PLAN §5; mutation testing spot-checks (break a probe, a test must fail).

## A-08 — Test architecture

- **Location:** `test_gqlprobe.py` custom counter (`:29-38`), Steps 1–9, full-scan-per-step (many redundant 19-probe runs incl. 1,373-word guessing), exact score assertions, timing tolerance hack (`:512-516`), writes report files into the source tree (`:248-329`), imports tool internals.
- **Impact:** ~26 s suite discourages running it; no unit isolation (a guessing change can fail Step 2/8/9); no negative-path coverage (D-01/D-16 would have been caught); file-writing in tree breaks read-only installs/parallel runs.
- **Correction:** pytest (or unittest) with unit (stub transport) + integration (lab configs) + CLI layers; temp dirs; deterministic timing fixtures; coverage of error paths; keep step tests as a named acceptance suite for project-report continuity.
- **Tests:** suite runtime budget; negative-path tests listed in DETECTION_ISSUES; parallel-safe (no shared files/ports).

## A-09 — Packaging and launchers

- **Location:** `run.py` (venv creation + unpinned `pip install requests`, `:42-75`), `run.sh/run.bat`, `requirements.txt` (comment + bare `requests`), no `pyproject.toml`/package metadata, wordlist located relative to `__file__` (`gqlprobe.py:777-781`).
- **Impact:** Unpinned dependency; `setup` mutates the source tree with `venv/`; installed-as-package use breaks wordlist/lab discovery; version/identity strings scattered (banner, AUTHOR, lab, docs, PDFs).
- **Correction:** `pyproject.toml`, pinned/compatible dependency range or stdlib-only decision, package data for wordlist, single version source, `python -m gqlprobe` entry point; keep `run.py` as a documented convenience or retire it.
- **Tests:** clean-venv install + run from another directory; wordlist found; version consistent everywhere.

## A-10 — Reporting as string building; evidence hygiene

- **Location:** `build_report_text:2046`, `build_report_json:2125` (embeds probe details incl. introspection bodies + `schema_raw`), `redact:492-511`, endpoint printed verbatim.
- **Impact:** JSON report can carry full schema, error messages, and short-string values (redact prints strings ≤12 chars without `@` verbatim — PINs/short secrets); endpoint URL credentials/query tokens would be printed; no report schema version, so consumers can't evolve; min-severity inconsistency (D-13).
- **Correction:** Versioned report schema; redaction by default for all values (type/length only) with opt-in detail; URL credential stripping; findings/observations/inconclusive sections; completeness + config/profile recorded.
- **Tests:** report schema validation; secret-canary strings never appear; URL with userinfo/query token redacted.
