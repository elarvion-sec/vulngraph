GQLProbe 2.0 report — http://127.0.0.1:38391/graphql
Score 0/100 F confirmed=16 likely=5 potential=4 info=7 inconclusive=2

[GQ-001] Introspection exposure — Critical / CONFIRMED (confidence 0.9)
  Evidence: anonymous introspection returned __schema with 19 types
  Fix: Disable introspection in production or require strong authorization.
[GQ-002] Introspection bypass — Informational / SKIPPED (confidence 0.9)
  Evidence: anonymous introspection already open; bypass not applicable
  Fix: Enforce introspection policy consistently across methods and entry points.
[GQ-010] Schema recovery / field guessing — Medium / CONFIRMED (confidence 0.9)
  Evidence: field suggestions leaked: ['user']
  Fix: Disable suggestions in production.
[GQ-026] Debug / GraphiQL exposure — Medium / CONFIRMED (confidence 0.9)
  Evidence: GraphQL IDE exposed at /graphiql
  Fix: Disable debug/IDE in production.
[GQ-027] Engine fingerprint — Informational / INFORMATIONAL (confidence 0.85)
  Evidence: fingerprint: {'engine': 'graphql-core (Python)', 'confidence': 0.85, 'evidence': 'X-GraphQL-Engine header', 'alternatives': [], 'note': 'family only; no exact version/CVE claim'}
  Fix: Minimize version disclosure.
[GQ-013] Sensitive-field exposure — Informational / POTENTIAL (confidence 0.5)
  Evidence: sensitive-named schema fields (heuristic, not proof): ['Project.tenantId', 'Query.adminUsers', 'UpdateProfileInput.role', 'UpdateProfileInput.isAdmin', 'UpdateProfileInput.tenantId', 'User.role', 'User.tenantId', 'User.passwordHash', 'User.internalNotes']
  Fix: Remove/authorize sensitive fields.
[GQ-022] Mass assignment (structural) — Medium / POTENTIAL (confidence 0.6)
  Evidence: sensitive mutation input fields (structural only, no dynamic role change attempted): ['UpdateProfileInput.role', 'UpdateProfileInput.isAdmin', 'UpdateProfileInput.tenantId']
  Fix: Allowlist input fields server-side.
[GQ-029] Pagination limits — Informational / POTENTIAL (confidence 0.5)
  Evidence: list fields without pagination args (heuristic): ['Organization.members', 'Query.adminUsers', 'Query._entities', 'User.friends']
  Fix: Cap page sizes.
[GQ-003] Query depth controls — Medium / LIKELY (confidence 0.9)
  Evidence: depth 20 accepted in bounded ladder; no refusal observed up to probe cap
  Fix: Enforce max depth server-side.
[GQ-004] Array batching controls — Medium / LIKELY (confidence 0.9)
  Evidence: batch of 20 executed; quota counting not evidenced
  Fix: Cap batch size and count operations against quotas.
[GQ-005] Alias overloading — Medium / LIKELY (confidence 0.9)
  Evidence: 50 aliases executed without refusal
  Fix: Cap aliases / complexity.
[GQ-006] Field duplication — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: 30 duplicate fields response data=True; GraphQL field merging may prevent repeated resolver execution, so not a vulnerability by itself
  Fix: Use complexity limits; do not rely on duplication counts alone.
[GQ-007] Directive overloading — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: unknown directives rejected: Unknown directive '@unknown0'. Unknown directive '@unknown1'. Unknown directive '@unknown2'. Unknown directive '@unknown3'. Unknown directive '@unknown4'.
  Fix: Validate directives and cap count.
[GQ-029] Pagination limits — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: users(first:1000) returned 3 records (bounded lab evidence; cap inferred only from count)
  Fix: Cap page sizes.
[GQ-008] Unauthorized field access — Critical / CONFIRMED (confidence 0.9)
  Evidence: anonymous data returned for ['users']
  Fix: Authorize every resolver/field.
[GQ-009] BOLA / IDOR — High / CONFIRMED (confidence 0.9)
  Evidence: root user: lower-privileged profile lab (id=1) received data: {"user": {"id": "2", "name": "Bob Lab", "email": "bob@lab.invalid", "tenantId": "org-b"}}
  Fix: Object-level authorization on every path.
[GQ-009] BOLA / IDOR — High / CONFIRMED (confidence 0.9)
  Evidence: node: lower-privileged profile lab (id=1) received data: {"node": {"id": "2", "email": "bob@lab.invalid"}}
  Fix: Object-level authorization on every path.
[GQ-009] BOLA / IDOR — High / CONFIRMED (confidence 0.9)
  Evidence: nested friends: lower-privileged profile lab (id=1) received data: {"me": {"friends": [{"id": "2", "email": "bob@lab.invalid", "tenantId": "org-b"}]}}
  Fix: Object-level authorization on every path.
[GQ-020] BFLA — High / CONFIRMED (confidence 0.9)
  Evidence: adminUsers: lower-privileged profile lab (id=1) received data: {"adminUsers": [{"id": "1", "email": "alice@lab.invalid", "role": "user"}, {"id": "2", "email": "bob@lab.invalid", "role": "user"}, {"id": "3", "email": "admin@lab.invalid", "role": "admin"}]}
  Fix: Function-level authorization.
[GQ-021] Field-level authorization — High / CONFIRMED (confidence 0.9)
  Evidence: field-level: lower-privileged profile lab (id=1) received data: {"user": {"id": "2", "passwordHash": "lab-hash-bob", "internalNotes": "bob private"}}
  Fix: Field-level checks.
[GQ-011] Mutation authorization — High / CONFIRMED (confidence 0.9)
  Evidence: allow-listed harmless mutation ping executed anonymously
  Fix: Authorize mutations; never auto-retry mutations.
[GQ-013] Sensitive-field exposure — Critical / CONFIRMED (confidence 0.9)
  Evidence: passwordHash returned anonymously (value redacted in evidence)
  Fix: Remove/authorize sensitive fields.
[GQ-014] GET transport — High / CONFIRMED (confidence 0.9)
  Evidence: mutation executed over GET
  Fix: Reject mutations over GET.
[GQ-024] CSRF / cookie posture — High / LIKELY (confidence 0.9)
  Evidence: GET mutation + cookie posture creates CSRF exposure
  Fix: SameSite, CSRF tokens, reject GET mutations.
[GQ-023] CORS — High / CONFIRMED (confidence 0.9)
  Evidence: CORS ACAO=* with credentials=true
  Fix: Strict origin allowlist.
[GQ-025] Cache separation — Medium / LIKELY (confidence 0.9)
  Evidence: authenticated response Cache-Control=public, max-age=60
  Fix: Cache-Control private/no-store, Vary Authorization.
[GQ-024] CSRF / cookie posture — Medium / POTENTIAL (confidence 0.9)
  Evidence: session cookie without SameSite (potential, needs browser CSRF proof)
  Fix: SameSite, CSRF tokens, reject GET mutations.
[GQ-017] Subscription security — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: subscription support not proven vulnerable; HTTP subscription returned no event data (WS auth requires lab WS fixture)
  Fix: Auth at connect and subscribe; isolation.
[GQ-018] Persisted queries — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: APQ registration+execution observed (normal APQ is not a vulnerability; trusted-doc deployments must be tested against unknown operations)
  Fix: Trusted documents allowlist where intended.
[GQ-015] Argument injection / error leakage — High / CONFIRMED (confidence 0.9)
  Evidence: safe quote payload leaked raw error: SQL syntax error near 'x'' at /srv/app/db.py:42
  Fix: Parameterize; generic errors.
[GQ-019] File-upload security — High / CONFIRMED (confidence 0.9)
  Evidence: inert file upload accepted anonymously
  Fix: Auth, size/type validation, safe storage.
[GQ-028] Federation entity authorization — High / CONFIRMED (confidence 0.9)
  Evidence: _entities returned other user via entity path; _service exposed=True
  Fix: Authorize entity resolution equally.
[GQ-030] Tenant isolation — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: tenant isolation assessed via BOLA/matrix rows (cross-tenant user id check in GQ-009)
  Fix: Tenant scoping every resolver.
[GQ-012] Expensive query / timing — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: baseline median=0.0032s mean=0.0031s; nested heuristic cost={'fields': 6, 'aliases': 0, 'directives': 0, 'max_depth': 6, 'cost': 6, 'operations': 1, 'operation_types': ['query'], 'fragments': 0, 'cost_note': 'heuristic estimate, not measured backend cost'} (estimate, not backend measurement)
  Fix: Complexity/timeout controls.
[GQ-016] Rate-limit observation — Informational / INCONCLUSIVE (confidence 0.3)
  Evidence: no 429 in 10 bounded requests [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; this does NOT prove rate limiting is absent
  Fix: Per-identity/operation/cost rate limits.

Authorization matrix:
  lab -> root user: expected Deny, observed Allow [FAIL]
  lab -> node: expected Deny, observed Allow [FAIL]
  lab -> nested friends: expected Deny, observed Allow [FAIL]
  lab -> adminUsers: expected Deny, observed Allow [FAIL]
  lab -> field-level: expected Deny, observed Allow [FAIL]