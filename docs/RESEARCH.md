# VulnGraph (formerly GQLProbe 2.0) — Phase 1 Research

Verified: 18 Dec 2026 (Asia/Karachi) via web search + page fetch only.
**No endpoint was scanned, probed, or contacted as a target.** URLs below are
copied verbatim from search results / fetched pages. Maintenance dates are
labelled by evidence type (primary page vs secondary index); where evidence
conflicts or is stale, that is stated instead of guessed.

## Key corrections / naming traps (read first)

1. **Clairvoyance owner is `nikitastupin`**, not Escape Technologies or
   Doyensec: https://github.com/nikitastupin/clairvoyance
2. **`gqlmap` ≠ a maintained tool of that name.** The real, well-known tool is
   **GraphQLmap** by `swisskyrepo`:
   https://github.com/swisskyrepo/GraphQLmap . Secondary sources warn the
   PyPI name `gqlmap` is a third-party placeholder and an old
   `nicola-inchingolo/gqlmap` reference is a dead repo — do **not**
   `pip install gqlmap` (supply-chain risk). Same caution was reported for
   PyPI `graphw00f` / `graphql-cop` names: install those from source.
3. **BatchQL (security) is `assetnote/batchql`**, not the unrelated npm
   `batchql` query-optimizer by matthiasak.
4. **WebSocket naming trap:** the maintained `graphql-ws` *library* speaks
   subprotocol **`graphql-transport-ws`**; the deprecated
   `subscriptions-transport-ws` *library* speaks subprotocol **`graphql-ws`**.
   They are wire-incompatible; client and server must match.
5. **InQL is no longer the old Python/Jython extension.** Current InQL is a
   Kotlin Burp extension (Montoya API, Java 17+), v6.1.2 line.
6. **GraphQL over HTTP now has a dated edition** (September 2026) with
   `application/graphql-response+json` and status-code rules; subscriptions,
   request batching, and persisted documents are **not** settled in that
   edition (planned later), so GQLProbe must not treat batching/persisted
   behaviour as spec-mandated.
7. **graphql-core current stable is 3.3.2** (not 3.2.x); pin `~=3.3.0`
   because minor releases may break API (it does not follow SemVer like
   GraphQL.js).

---

## 1. Standards & guidance

### 1.1 OWASP GraphQL Cheat Sheet
- URL: https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html
- Maintenance evidence: live OWASP Cheat Sheet Series page fetched
  2026-12-18; fetched text shows no explicit "last updated" date — do not
  cite a revision date from this fetch.
- Key controls relevant to GQLProbe checks:
  - Input validation (allowlist, specific scalars/enums, mutation input
    schemas); injection prevention via parameterized/safe APIs (SQL/NoSQL,
    OS command, SSRF, CRLF/request smuggling listed as attack classes).
  - DoS: depth limiting, amount limiting, pagination, app+infra timeouts,
    query cost analysis, per-IP/per-user rate limiting, server-side
    batching/caching (DataLoader), OS/container resource limits.
  - Access control: authorize view **and** mutate per requester (RBAC etc.),
    checks on both edges and nodes, field-level checks, mutation access
    control; prevents IDOR/BOLA/BFLA. Watch `node`/`nodes` global-ID fields.
  - Batching attacks (JSON array **and** aliases): object-request rate
    limiting in code, prevent batching for sensitive objects
    (password/OTP/token), limit concurrent/batched operations. Note HTTP
    request-count limits (e.g. nginx) do not see inside one batched request.
  - Secure config: no excessive errors/stack traces/debug; disable or
    restrict introspection + GraphiQL in production/public; disable field
    suggestions ("Did you mean…?") when introspection is off, since schema
    can still be guessed/brute-forced.

### 1.2 GraphQL.org — Security
- URL: https://graphql.org/learn/security/
- Maintenance evidence: primary page states "Last updated on
  December 18, 2026" (fetched same day).
- Key controls:
  - Transport security first (HTTPS, timeouts, private/no caching of
    sensitive data); HTTP for query/mutation, WebSocket/SSE for subscriptions.
  - Demand control: **trusted documents** (allowlist by document ID/hash;
    first-party only, not usable for public APIs), paginated list fields,
    depth limiting (+ separate smaller list-nesting limit), breadth/batch
    limiting (top-level fields, aliases, batch size), rate limiting
    preferably in business-logic layer (not just request counts), query
    complexity analysis with per-request max cost / budget deduction.
  - Validate/sanitize argument values in business logic (types check shape,
    not safety); custom scalars can express this in schema.
  - Introspection: may forbid outside dev for first-party APIs, but
    disabling it is obscurity, **not** sufficient alone; pair with trusted
    documents + authorization. Hide detailed errors/suggestions in prod —
    otherwise schema can be inferred from wrong-field errors.
- Implication: GQLProbe findings must grade introspection/suggestions as
  information-disclosure *enablers*, not standalone criticals, and must
  separately test authorization + demand controls.

### 1.3 GraphQL over HTTP specification
- URL: https://http-spec.graphql.org/September2026/
- Maintenance evidence: "September 2026 Edition" on the spec page;
  secondary reporting says the GraphQL TSC published this first edition
  12 Nov 2026. Earlier secondary guidance described it as Stage 2/Draft —
  treat the dated edition as current, but expect implementation variance.
- Key points relevant to checks:
  - Transport mapping only; does not override the GraphQL spec.
    **Subscriptions are out of scope** in this edition.
  - Request params: `query` (required), `operationName`, `variables`,
    `extensions`. Server MUST accept POST JSON; GET optional.
  - **Mutations over GET must be refused (4xx, 405 recommended)** and not
    executed — a concrete, testable CSRF-relevant rule.
  - Response media type `application/graphql-response+json` MUST be
    supported by conforming servers (legacy = `application/json` only);
    clients send it in `Accept` (fallback `application/json;q=0.9`).
  - Status codes: data+no errors → 200 (2xx); data+errors → 294 Partial
    Success SHOULD (spec-defined, not IANA-registered; secondary source
    notes a worked example still says 200 — expect variance, don't fail a
    target solely on 200-vs-294); no `data` (request error) → 4xx/5xx
    (e.g. invalid JSON 400, validation 422 recommended).
  - CSRF note: `multipart/form-data` / `application/x-www-form-urlencoded`
    can create "simple" browser requests skipping preflight — servers
    should require JSON content type / custom header for mutations.
  - Future work named: HTTP `QUERY` method, persisted documents, request
    batching. Therefore batching support is implementation-defined today.

### 1.4 Federation 1 vs Federation 2 (Apollo)
- URLs: https://www.apollographql.com/docs/graphos/schema-design/federated-schemas/reference/backward-compatibility
  and https://www.apollographql.com/docs/graphos/platform/security/overview
  and https://www.apollographql.com/blog/securing-apollo-federation-subgraphs-context-and-best-practices
- Maintenance evidence: Apollo docs state `@apollo/gateway` v0.x
  (Federation 1 era) was deprecated 15 Nov 2022 and reached end-of-life
  22 Sep 2023; gateway v2.x / GraphOS Router + Federation 2 is the
  supported line. Fed 2 composition auto-converts Fed 1 subgraphs;
  a supergraph may mix Fed 1 + Fed 2 subgraphs. Fed 2 subgraphs are
  identified by an `@link` directive importing federation directives;
  Fed 1 subgraphs have no `@link`.
- Differences that matter: Fed 2 adds `@link`, `@inaccessible`,
  `@override`, `@shareable`, `@composeDirective`, stricter composition
  validation (invalid `@key`/`@requires`/`@provides` that Fed 1 wrongly
  allowed now error), improved shared-ownership/type merging.
- Security controls (both versions, sharper in Fed 2):
  - **Subgraphs are internal only** — only the router/gateway may query
    them; network isolation + router-to-subgraph authentication. Direct
    subgraph access exposes `Query._service { sdl }` (full subgraph SDL),
    `Query._entities` (entity resolution by `@key`), `@inaccessible`
    fields, and bypasses router auth/demand control/safelisting.
  - Router as enforcement point: JWT/auth, field/type authorization
    directives, persisted-query safelisting, request limits, demand
    control/cost analysis, CORS/CSRF protection, timeouts, batch limits,
    introspection off in prod, subgraph error masking.
  - Query-planner DoS is a real class (complex/fragment-heavy operations);
    keep gateway/router/query-planner patched — version fingerprinting
    matters, but GQLProbe must not claim a CVE from fingerprint alone.

### 1.5 Subscriptions transports

#### graphql-transport-ws (via graphql-ws library) — current
- URL: https://github.com/enisdenjo/graphql-ws
- Maintenance evidence: public, not archived, 922 commits / 128 releases
  at fetch (2026-12-18); Apollo docs recommend it as the maintained
  successor. Protocol doc is `PROTOCOL.md` in that repo.
- Wire: subprotocol `graphql-transport-ws`; JSON messages
  `connection_init` → `connection_ack`, `subscribe` (unique `id`),
  `next` / `error` / `complete`, bidirectional `ping`/`pong`.
  Supports query, mutation, and subscription over one socket.
- Security checks: auth in `connection_init` payload must be validated
  before ack (close 4403 on reject, 4408 on init timeout per protocol
  guidance); per-operation authorization (connection auth goes stale);
  limits on concurrent operations per socket, message size, idle/keepalive;
  Origin checking for browser clients (CSWSH); do not accept operations
  before ack.

#### subscriptions-transport-ws — deprecated
- URL: https://github.com/apollographql/subscriptions-transport-ws
- Maintenance evidence: **archived, public archive**; README title
  "subscriptions-transport-ws is no longer maintained" (created 2016,
  largely unmaintained after 2018); directs users to `graphql-ws` and
  warns protocols are distinct — migrate all clients + servers together.
- Wire: subprotocol `graphql-ws` (legacy); `connection_init`/`connection_ack`,
  `start` → `data`/`error`/`complete`, server-pushed `ka` keepalive.
- Security stance for GQLProbe: flag presence as unmaintained-dependency /
  migration finding (severity by exposure), test it separately — a server
  may accept **both** subprotocols during migration, doubling surface.

#### GraphQL over SSE (graphql-sse)
- URL: https://github.com/enisdenjo/graphql-sse
- Maintenance evidence: public, not archived, 277 commits / 40 releases at
  fetch; same author as graphql-ws; described as reference implementation
  of the GraphQL over SSE protocol, aiming toward GraphQL-over-HTTP
  standardisation (i.e. not yet the HTTP spec itself).
- Modes: **Distinct Connections** (one SSE stream per operation; best
  HTTP/2+, `Accept: text/event-stream`, `next`/`complete` events) and
  **Single Connection** (reserve stream token via PUT, GET stream with
  token, POST operations against it; works around HTTP/1 browser
  ~6-connection limit).
- Security checks: plain-HTTP advantages (proxies, reconnect) but —
  native `EventSource` is GET-only and cannot set `Authorization` headers
  (fetch-based client needed; token-in-URL leakage risk in single-connection
  mode + logs); CSRF/CORS on the POST-to-stream and reservation endpoints;
  stream-token entropy, binding to auth identity, expiry, and single-use;
  per-stream operation limits, keepalive/idle timeout, authorization
  re-check on reconnect/`Last-Event-ID` resume; mutations must still be
  POST-only. SSE is server→client only: cancellation is a separate request.

### 1.6 graphql-core (Python dependency candidate)
- URLs: https://github.com/graphql-python/graphql-core and
  https://pypi.org/project/graphql-core/3.3.1/ (versioned page found in
  search; release list on PyPI shows newer 3.3.2)
- Maintenance evidence: **current stable 3.3.2**, released 6 Nov 2026,
  up-to-date with GraphQL.js 17.1.0, Python 3.10–3.15; 3.2.14 (same date)
  for GraphQL.js 16 / Python 3.7–3.9. Repo not archived, MIT, maintained
  by Christoph Zwerschke / GraphQL-Python community. Snyk secondary rating:
  maintenance "Healthy".
- Versioning trap: minor bump = GraphQL.js major, may break API; only
  patch releases are fully backward compatible. Pin `~=3.3.0`.
- Relevance: use for parsing/validation/AST analysis (depth, breadth,
  aliases, directives, tokens, cost inputs) instead of regex; note
  validation itself must be resource-bounded (error-count limits,
  document-size/token caps before parse) so the scanner is not DoS-able
  by a hostile schema/document. graphql-core is a library, not a server —
  it provides no auth/demand-control policy by itself.

---

## 2. Offensive / audit tools (prior art)

### 2.1 graphql-cop
- URL: https://github.com/dolevf/graphql-cop
  (search-result full-URL list rendered this with a stray `@`; the repo
  path above is verbatim from the result body/README links)
- Maintenance evidence: created 2022-02-06; secondary index
  (Ecosyste.ms) last pushed 2025-02-18. Treat as maintained-but-slow;
  verify at pin time. MIT, Python 3 + requests, CI/CD-oriented, JSON
  output + cURL reproduction per finding.
- Detections: alias overloading, batch queries, GET queries (CSRF),
  urlencoded POST (CSRF), tracing/debug mode, field duplication, field
  suggestions, GraphiQL/Playground exposure, introspection, directive
  overloading, circular query via introspection, mutation over GET.
- Gap vs GQLProbe scope: checklist-style, no authorization/BOLA testing,
  no federation/subscription-transport coverage, no cost-model depth.

### 2.2 Clairvoyance
- URL: https://github.com/nikitastupin/clairvoyance  ← correct owner
- Maintenance evidence: created 2020-10-23; secondary index last pushed
  2025-12-05; Apache-2.0, Python, pip + Docker (`nikitastupin/clairvoyance`).
- Capability: recover schema when introspection is disabled, by
  wordlist-driven probing of validation errors / field suggestions;
  outputs JSON schema for GraphQL Voyager, InQL, graphql-path-enum.
  Wordlists: Escape Technologies graphql-wordlist, general English, or
  target-specific names extracted from traffic/app files
  (name regex `[_A-Za-z][_0-9A-Za-z]*`).
- Control it tests: disabling introspection **without** disabling field
  suggestions / verbose validation errors is ineffective. Recovered
  schema is inferred, not ground truth — GQLProbe must label confidence.
  High request volume: rate-limit / authorization-scope guardrails required.

### 2.3 graphw00f
- URL: https://github.com/dolevf/graphw00f
- Maintenance evidence: created 2021-08-25; secondary index (Oct 2026 sync)
  reported commits ~158 days prior — active-ish but not fast-moving;
  no archived flag in evidence gathered. Python 3 + requests, clone-to-run.
- Capability: GraphQL engine fingerprinting (detect mode `-d` finds
  endpoint, fingerprint mode `-f` sends benign + malformed queries;
  GET and POST), then maps engine to GraphQL Threat Matrix default
  defences. Dozens of engines (Apollo, Hasura, graphql-java, Graphene,
  Ariadne, Yoga, WPGraphQL, AppSync, …).
- Limits: fingerprint = inference, not version proof or CVE confirmation;
  does not test authorization/injection. GQLProbe should report engine +
  confidence + which default controls to verify next.

### 2.4 InQL
- URL: https://github.com/doyensec/inql
- Maintenance evidence: actively maintained; latest release v6.1.2
  (2026-02-16) per secondary indexes, commits continuing after; Apache-2.0,
  Kotlin, Burp Suite (Pro + Community, most recent Burp only), Montoya
  API, Java 17+. Maintainer named in README (Bartłomiej Górkiewicz).
- Capability: Burp-integrated Scanner (endpoint or local introspection
  file → generated queries/mutations/subscriptions, points-of-interest,
  circular-reference detection), Batch Queries tab, Engine Fingerprinting
  tab, Attack Vector Scanner, schema bruteforcer when introspection is
  off, GraphiQL/Voyager servers, GraphQL message-editor tab in Burp.
- Gap: Burp-bound interactive workflow; not a headless CI scanner.
  GQLProbe differentiation = automatable, evidence-graded, transport- and
  federation-aware checks with reproducible requests.

### 2.5 GraphQLmap (task name "gqlmap")
- URL: https://github.com/swisskyrepo/GraphQLmap
- Maintenance evidence: created 2019-06-21; last pushed 2024-03-11
  (secondary indexes agree) — **stale/slow**, MIT, Python interactive REPL
  (no batch mode), examples from HIP2019 CTFs. Version banner 1.0/1.1
  depending on source.
- Capability: schema dump via introspection/fragment, arbitrary queries,
  field fuzzing, batching, blind SQLi (MySQL/PostgreSQL/MSSQL) and NoSQLi
  helpers; proxy + custom headers + GET/POST.
- Caution: interactive exploitation shell, TLS verification disabled in
  its requester per code summaries — reference for payload ideas only;
  do not embed/depend on it, and never `pip install gqlmap`.

### 2.6 BatchQL
- URL: https://github.com/assetnote/batchql
- Maintenance evidence: **stale** — last commit 2022-12-24 (multiple
  secondary indexes agree), 11 commits, Python script (`batch.py`).
- Capability: detects introspection, schema suggestions, potential CSRF,
  query-name (alias) batching and JSON-list batching; attack mode sends
  JSON-list batches with wordlist substitution (e.g. PIN/password/OTP
  brute force in one request). Query-name batching attack not supported.
- Control it tests: per-operation (not per-HTTP-request) rate limiting /
  lockout on sensitive mutations; batch size caps. Reference only.

### 2.7 GraphQL Armor (defensive middleware — control catalogue)
- URLs: https://github.com/Escape-Technologies/graphql-armor and
  https://escape.tech/graphql-armor/docs/getting-started
- Maintenance evidence: **conflicting secondary evidence** — an old index
  sync shows last pushed 2024-10-29, while an Oct 2026 index claims recent
  commits. Do not assert activity either way; verify latest release
  before recommending as a dependency. MIT, TypeScript,
  `@escape.tech/graphql-armor`, Apollo Server + GraphQL Yoga directly,
  others via Envelop.
- Controls (per-plugin, defaults from docs): max depth (6), max aliases
  (15), max directives (50), max tokens (1000), character limit (15000),
  cost limit (maxCost 5000, object/scalar/depth factors, introspection
  ignored by default), block field suggestion, stacktrace blocking
  (Apollo), batched-query control (Apollo).
- Use in GQLProbe: ready-made threshold vocabulary for demand-control
  findings and remediation text. Note Armor does **not** do authorization,
  input validation, or introspection disabling by itself — absence/presence
  of Armor-style limits ≠ secure/insecure verdict.

---

## 3. Comparison matrix

### 3.1 Tools

| Tool | Correct URL | Type | Maintenance evidence | Core strength | Key limitation |
|---|---|---|---|---|---|
| graphql-cop | https://github.com/dolevf/graphql-cop | Headless CLI auditor (Python) | Last pushed 2025-02-18 (secondary) | CI checklist: introspection, suggestions, alias/batch/directive overload, GET/urlencoded CSRF, tracing, GraphiQL; JSON + cURL repro | No authz/BOLA, federation, or subscription testing |
| Clairvoyance | https://github.com/nikitastupin/clairvoyance | Schema recovery CLI (Python) | Last pushed 2025-12-05 (secondary) | Schema inference with introspection off via suggestions/validation errors; JSON for Voyager/InQL | Inferred schema, high request volume, wordlist-dependent |
| graphw00f | https://github.com/dolevf/graphw00f | Engine fingerprinting CLI (Python) | Commits ~mid-2026 (secondary, Oct 2026 sync) | Endpoint detection + engine ID + Threat Matrix defaults | Inference only; no vuln/authz testing |
| InQL | https://github.com/doyensec/inql | Burp extension (Kotlin, Java 17+) | v6.1.2 2026-02-16, commits after | Scanner + batch + fingerprint + attack vectors + schema bruteforce inside Burp | Interactive/Burp-bound, not headless CI |
| GraphQLmap ("gqlmap") | https://github.com/swisskyrepo/GraphQLmap | Interactive pentest REPL (Python) | Last pushed 2024-03-11 — stale | Schema dump, fuzzing, blind SQLi/NoSQLi helpers | No batch mode, old, `pip install gqlmap` is a placeholder trap |
| BatchQL | https://github.com/assetnote/batchql | Batching audit script (Python) | Last commit 2022-12-24 — stale | JSON-list + alias batching detection, wordlist batch attacks | Unmaintained; no alias-batch attack mode |
| GraphQL Armor | https://github.com/Escape-Technologies/graphql-armor | Defensive middleware (TS) | Conflicting secondary evidence — verify release | Depth/alias/directive/token/character/cost limits, block suggestions, stacktrace/batching controls | Apollo/Yoga/Envelop only; no authz/input-validation/introspection policy |

### 3.2 Guidance / transports / platform

| Item | Correct URL | Status | Security controls GQLProbe should verify |
|---|---|---|---|
| OWASP Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html | Live; no date in fetched text | Input validation, depth/amount/pagination/timeout/cost/rate limits, edge+node authz, batching limits, introspection/GraphiQL/suggestions/errors off |
| GraphQL.org Security | https://graphql.org/learn/security/ | Updated 2026-12-18 (page) | Trusted documents, pagination, depth/list-depth, breadth/batch, business-layer rate limit, complexity, arg sanitization, introspection+error obscurity limits |
| GraphQL over HTTP | https://http-spec.graphql.org/September2026/ | September 2026 edition; subscriptions/batching/persisted docs future work | POST JSON, GET-mutation refusal (405), `application/graphql-response+json`, status codes (200/294/4xx), simple-request CSRF avoidance |
| Federation 1 | https://www.apollographql.com/docs/graphos/schema-design/federated-schemas/reference/backward-compatibility | Gateway v0.x EOL 2023-09-22 | Migrate; mixed supergraphs possible; no `@link` in subgraph SDL |
| Federation 2 | https://www.apollographql.com/docs/graphos/platform/security/overview | Current supported line | Subgraphs internal-only, `_service`/`_entities` not public, router auth/demand/safelist, `@inaccessible` respected, error masking |
| graphql-transport-ws | https://github.com/enisdenjo/graphql-ws | Maintained, not archived | Auth before ack, per-op authz, concurrent-op/message limits, Origin check, ping/pong idle handling |
| subscriptions-transport-ws | https://github.com/apollographql/subscriptions-transport-ws | **Archived / unmaintained** | Flag + migration; check dual-protocol acceptance |
| GraphQL over SSE | https://github.com/enisdenjo/graphql-sse | Maintained, not archived; pre-standard | Token entropy/binding/expiry, header-auth limits, CSRF on reservation/POST, reconnect re-authz, stream limits |
| graphql-core | https://github.com/graphql-python/graphql-core | **3.3.2** (2026-11-06), Python 3.10–3.15, GraphQL.js 17.1.0 | Pin `~=3.3.0`; bound parse/validation resources; library only — no policy built in |

---

## 4. Implications for GQLProbe 2.0 design

1. **Check taxonomy** should map 1:1 to OWASP + graphql.org controls:
   transport/CSRF (GET mutation, urlencoded/multipart simple requests,
   content-type enforcement), discovery (introspection, GraphiQL/Playground,
   field suggestions, tracing/debug, verbose errors), demand control
   (depth, list-depth, breadth/aliases, directives, tokens/characters,
   batch size both JSON-list and alias forms, pagination caps, cost,
   timeout, per-operation rate limit on sensitive mutations),
   authorization (object/field/mutation, edges+nodes, `node`/`nodes`,
   two-account differential where authorized), input validation/injection
   surface (only with explicit authorization + safe payloads), federation
   (direct subgraph reachability, `_service`/`_entities`, Fed1 vs Fed2
   markers), subscriptions (which subprotocol(s), auth-before-ack,
   per-op authz, SSE token handling), trusted-documents/persisted-query
   enforcement where claimed.
2. **Evidence grading:** fingerprint (graphw00f-style) and inferred schema
   (Clairvoyance-style) are *inference*, never proof of version/CVE/schema.
   Every finding needs a reproducible request (graphql-cop's cURL/JSON
   pattern) with secrets redacted.
3. **Safety defaults:** authorized targets only; bounded request counts and
   payload sizes (schema-recovery and batching probes are inherently
   high-volume); no brute-force wordlist attacks by default; stop on
   rate-limit signals. This research phase performed no scanning.
4. **Dependencies:** graphql-core `~=3.3.0` for AST work; do not depend on
   stale tools (BatchQL, GraphQLmap) or placeholder PyPI names
   (`gqlmap`, and verify `graphw00f`/`graphql-cop` install source).
   Re-verify GraphQL Armor release activity before citing it as maintained.
5. **Spec honesty:** do not fail targets for 200-vs-294, absence of
   batching/persisted-documents standardisation, or SSE being
   pre-standard; report observed behaviour against the September 2026
   HTTP edition and label legacy (`application/json`-only) servers as such.
