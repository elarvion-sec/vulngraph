# GQLProbe 2.0 — Existing Features (v1.2 as audited)

Inventory of what exists today, so 2.0 preserves working behaviour deliberately instead of by accident. Locations are in the extracted ZIP (`gqlprobe/gqlprobe.py` unless stated). “Auth” = token sent by the probe: **A** = scan token, **N** = none/anonymous, **A+N** = both compared (or intended to be).

## 1. Probe catalogue (19 probes, GQ-001–GQ-019)

Execution order is `Scan.run()` (`gqlprobe.py:1997-2020`), which differs from report order `PROBE_NAMES` (`gqlprobe.py:750-753`): timing runs last but is reported 12th; the authz field map is built after timing.

| Code | Probe name | Method (as implemented) | Auth | Finding trigger today | Lab: vuln / hard / partial |
|---|---|---|---|---|---|
| GQ-001 critical (high if auth-only) | `introspection` `:831` | Full standard introspection query, auth then anon; exposed if `__schema.types` non-empty; schema parsed and kept for later probes | A+N | Schema returned anon (critical) or with token only (high) | EXPOSED / DISABLED / DISABLED |
| GQ-002 high ×N | `bypass` `:890` | Only if introspection not exposed: `__type(name:"Query")`, GET `__schema`, newline-after-`__schema`, fragment-wrapped `__schema` | N | One finding **per working bypass** | NOT NEEDED / BLOCKED / BYPASSED ×3 |
| GQ-003 high | `depth` `:949` | Ladder 1,2,3,5,8,10,15,20,30,50 (capped by `--max-depth`); schema cycle (`user→friends`) or 5 hardcoded fallback shapes; stops at first error | A | Deepest answered ≥20 | NO LIMIT (50) / LIMITED 5 / LIMITED 5 |
| GQ-004 high | `batching` `:1041` | Array batches of 10/50/100 `{__typename}`; counts response-list length | A | ≥10 responses returned | ENABLED 100 / DISABLED / DISABLED |
| GQ-005 high | `alias` `:1081` | One query, 101 aliases of `__typename` (`--max-alias`); checks last alias present | A | Last alias has data | NO LIMIT / LIMITED / LIMITED |
| GQ-006 medium | `duplication` `:1114` | `{ __typename ×50 }`; success = data and no errors | A | Accepted | NO LIMIT / LIMITED / LIMITED |
| GQ-007 medium | `directive` `:1145` | `{ __typename @aa×10 }` (unknown directive) | A | Accepted cleanly, **or** ≥10 errors returned | NO LIMIT / LIMITED / LIMITED |
| GQ-008 high ×N | `authz` `:1187` + field map `:1221` | Hardcoded `{me{id name email} admin user(id:"1"){…} users{id}}` auth (result unused) then anon; later per-field anon replay `{field{__typename}}` for schema/guessed fields | A+N | One finding per hardcoded field returning anon data | LEAKING ×4 / ENFORCED / ENFORCED |
| GQ-009 critical | `idor` `:1264` | `{me{id}}` with token, then `user(id:1..3)` for other ids; leak if returned `id` matches | A | Another id returned | LEAKING / CLOSED / CLOSED |
| GQ-010 high ×≤2 | `guessing` `:1312` | Only if introspection not exposed: 1,373-word list as `{word{__typename}}` anon (batched ×10 if batching enabled), + 6 hardcoded typos mined for “Did you mean …?” | N | Suggestions leaked; and/or protected field (`me/admin/user/users`) confirmed | NOT NEEDED / NOT RECOVERABLE / RECOVERABLE |
| GQ-011 critical ×N | `mutation` `:1415` | Allow-list only (`ping`, `updateProfile`); **both** always run with and without token; `--mutation` only validates the name | A+N | Mutation returns data without token (per mutation) | EXECUTES ×2 / AUTH ENFORCED / AUTH ENFORCED |
| GQ-012 medium | `timing` `:1455` (part) | Mean of 3: shallow `{__typename}` vs depth-5 (schema only); batch-100 timed but unused for verdict | A | Deep > 5× shallow | usually silent (may fire under load — test tolerates 19 or 20 findings) |
| GQ-016 low | `timing` `:1455` (part) | 20 rapid identical anon `{__typename}` with random comment tag; any HTTP 429 = limit present | N | No 429 in 20 | NO RATE LIMIT / PRESENT (429 at 11/20) / PRESENT |
| — (no code) | `fingerprint` `:1532` | Server/X-Powered-By headers + error shape for `{usr{id}}` + `extensions.code`; explicitly “best guess only” | N | Never a finding; sets report Engine line | Apollo-like — lab build |
| GQ-014 medium | `get` `:1602` | GET `{__typename}` anon; 429 ⇒ inconclusive | N | Query executes over GET | WORKS / WORKS / WORKS |
| GQ-015 high | `injection` `:1635` | Hardcoded `search(q:…)` with `lab'test` and `" OR "1"="1`; keyword scan (`sql`, `sqlite`, `traceback`, …) of first 500 raw chars | A | DB/stack keyword in response | CLEAN / CLEAN / CLEAN |
| GQ-013 high | `sensitive` `:1665` | Schema substring flagging (password/secret/token/key/ssn/creditcard/internal/admin; role mutations) + hardcoded anon `{user(id:"1"){passwordHash}}` spot-check, value redacted to type/length | N (+schema) | `passwordHash` returned anon. Flagged-only = verdict, no finding | EXPOSED / CLEAN (NO SCHEMA) / CLEAN (NO SCHEMA) |
| GQ-017 high | `subscription` `:1721` | HTTP `subscription{field{__typename}}` anon (schema fields or 5 hardcoded names) + raw websocket Upgrade handshake (graphql-ws), 101 = live | N | Either transport answers | SUPPORTED (HTTP) / NOT SUPPORTED / NOT SUPPORTED |
| GQ-018 medium | `persisted` `:1862` | APQ: hash-only request; if `PersistedQueryNotFound`, hash+query registration request | A | PersistedQueryNotFound seen (registration success only changes evidence text) | SUPPORTED / NOT SUPPORTED / NOT SUPPORTED |
| GQ-019 high | `upload` `:1933` | graphql-multipart-request-spec upload of 25-byte `lab-test.txt` to hardcoded `uploadFile(file:)` mutation | A | `uploadFile` returns object | ACCEPTED / NOT SUPPORTED / NOT SUPPORTED |

Cross-cutting probe behaviour worth preserving: per-probe verdict + evidence + details dict; timings per probe; token never printed (`mask_token:485`, verified in reports); sensitive values redacted by type/length (`redact:492`, with the short-string caveat in SECURITY_RISK_REGISTER R-05); mutation allow-list refusal; fingerprint honesty labelling; GET-probe 429 handling (the one place rate-limit confusion is handled); depth-probe auth-refusal handling at rung 1.

## 2. Schema handling

- `parse_schema()` (`:557-611`): query/mutation/subscription root fields with argument names and **base** return type (wrappers unwrapped, `:547-554`); all types with fields; directive names; sensitive-field and role-mutation substring flags. Loses: NON_NULL/LIST wrapping, required-vs-optional args, defaults, descriptions, deprecation, input-object fields, enums, interfaces/unions/possible types.
- `find_cycle()` (`:613-633`): direct self-reference only (root type has a field returning itself), prefers roots taking `id`.
- Snapshot/diff (`:2162-2198`): query/mutation field→sorted arg names + type names; added/removed/changed-args diff. No type/return-type changes detected.
- `--schema-out` writes raw introspection JSON; JSON report embeds `schema_raw` too.

## 3. CLI and interfaces

`build_parser()` (`:2520-2569`), `main()` (`:2571-2625`):

- Positional URL; `--token`, repeatable `--header "Name: Value"`, `-o/--output`, `--json`, `--schema-out`, `--snapshot`, `--diff`, `--wordlist`, `--mutation`, `--max-depth/--max-batch/--max-alias`, `--timeout`, `--min-severity`, `--fail-on` (incl. `none`), repeatable `--probe/--skip-probe`, `--list-probes`, `--list-fields`, `--check` (doctor), `--skip-check` (accepted, unused), `-q/--quiet`, `--batch`, `-i/--menu`, `--version`, `--no-color`.
- No URL + no `--batch` ⇒ interactive numbered menu (`menu_loop:2405-2518`): probe endpoint, quick-probe each lab config, list probes, show schema fields, run tests, doctor, start lab.
- Doctor (`:2365-2403`): Python/requests/lab/wordlist/free-port/lab-starts.
- Exit codes (intended): 0 clean / below fail-on, 1 findings at/above `--fail-on`, 2 error. Actual gaps: BASELINE §5.
- `run.py` launcher: `setup` (venv + pip install requests), `probe`, `test`, `doctor`, `lab [config]`, `menu`; `run.sh`/`run.bat` wrap it. Probe itself needs no install: `requests` if present, else `urllib` (`:99-109,378-456`).

## 4. Reports and scoring

- Text report (`:2046-2123`): disclaimer, endpoint, time, masked token, engine, score/grade/counts, findings (evidence+fix), per-probe verdicts, schema summary, field-level auth map, timings.
- JSON report (`:2125-2150`): same plus `engine_evidence`, full probe details (including introspection response bodies), `schema_raw`.
- Score: 100 − (25/15/10/5 per finding), floored 0; grades A≥90 B≥80 C≥70 D≥60 F<60 (`:261-372`). `--min-severity` filters the findings list in reports but **not** the header score/counts.
- Sample reports for vulnerable/hardened ship in the ZIP and match reruns.

## 5. Lab API (`lab_api.py`, stdlib only)

- Hand-written lexer/parser/executor (`:319-1238`): fields, aliases, arguments, variables+defaults, named/inline fragments, `@skip/@include`, `__schema/__type/__typename`, partial data + errors, suggestion errors (difflib).
- Schema: Query `me user users post posts search admin`; Mutation `ping updateProfile grantAdmin uploadFile`; Subscription `postAdded`; User (circular `friends`, `passwordHash`), Post, UploadResult, UpdateProfileInput; 3 fake users, 3 posts, 3 lab tokens (alice/bob/admin).
- Three configs (`:110-145`): **vulnerable** (everything open), **hardened** (introspection off, depth 5, batching off, suggestions off, identical-query flood guard >10 in 2 s ⇒ 429, auth+IDOR enforced, alias/dup/directive caps 10/2/2, subscription/APQ/upload refused), **partial** (hardened + suggestions on + naive introspection guard: `__type`, GET and newline bypasses work).
- HTTP layer (`:1240-1510`): POST JSON, GET `?query=`, array batching, APQ hash registration (vulnerable), multipart upload (vulnerable), `Server: GQLProbe-Lab/1.1` header for fingerprinting. Binds `127.0.0.1:4000` by default (`--host/--port` overridable).
- Mutable global state: `USERS/POSTS/TOKENS` module-level; `updateProfile` and `grantAdmin` mutate them for the life of the process; no reset endpoint.

## 6. Tests

`test_gqlprobe.py`: custom `check()` counter (not pytest/unittest), Steps 1–9 (`:68-531`), starts all three labs on free ports, mixes in-process `Scan` runs and CLI subprocess runs, asserts exact verdicts/finding counts/scores (0/90/30), token absence, snapshot/diff, `--probe persisted`. 217 checks, ~26 s. No unit tests for individual probe logic against stub transports, no negative tests (unreachable, invalid URL, unknown probe, malformed JSON, 429 mid-scan), no parser fuzz/property tests. See ARCHITECTURE_REVIEW A-08.
