GQLProbe 2.0 report — http://127.0.0.1:39835/graphql
Score 100/100 A confirmed=0 likely=0 potential=1 info=9 inconclusive=1

[GQ-001] Introspection exposure — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: introspection did not return schema anonymously or authenticated
  Fix: Disable introspection in production or require strong authorization.
[GQ-002] Introspection bypass — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: __type/GET/fragment variants returned no schema
  Fix: Enforce introspection policy consistently across methods and entry points.
[GQ-010] Schema recovery / field guessing — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: no field suggestions in validation error (bounded check)
  Fix: Disable suggestions in production.
[GQ-026] Debug / GraphiQL exposure — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: no GraphiQL/Playground at common paths
  Fix: Disable debug/IDE in production.
[GQ-027] Engine fingerprint — Informational / INFORMATIONAL (confidence 0.85)
  Evidence: fingerprint: {'engine': 'graphql-core (Python)', 'confidence': 0.85, 'evidence': 'X-GraphQL-Engine header', 'alternatives': [], 'note': 'family only; no exact version/CVE claim'}
  Fix: Minimize version disclosure.
[GQ-003] Query depth controls — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: max depth accepted 2; refusal=yes
  Fix: Enforce max depth server-side.
[GQ-004] Array batching controls — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: batching support/limit observed at <= 5 (support alone is not a vulnerability)
  Fix: Cap batch size and count operations against quotas.
[GQ-005] Alias overloading — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: 50 aliases refused/limited: Alias count 50 exceeds maximum 10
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
[GQ-008] Unauthorized field access — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: anonymous replay returned no protected data
  Fix: Authorize every resolver/field.
[GQ-009] BOLA / IDOR — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: root user: denied/no data for lab (Forbidden)
  Fix: Object-level authorization on every path.
[GQ-009] BOLA / IDOR — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: node: denied/no data for lab (Forbidden)
  Fix: Object-level authorization on every path.
[GQ-009] BOLA / IDOR — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: nested friends: denied/no data for lab ()
  Fix: Object-level authorization on every path.
[GQ-020] BFLA — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: adminUsers: denied/no data for lab (Forbidden)
  Fix: Function-level authorization.
[GQ-021] Field-level authorization — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: field-level: denied/no data for lab (Forbidden)
  Fix: Field-level checks.
[GQ-011] Mutation authorization — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: anonymous ping mutation denied
  Fix: Authorize mutations; never auto-retry mutations.
[GQ-014] GET transport — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: GET query supported=True (not a vulnerability alone); GET mutation rejected status=405
  Fix: Reject mutations over GET.
[GQ-023] CORS — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: CORS ACAO=none credentials=none
  Fix: Strict origin allowlist.
[GQ-025] Cache separation — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: Cache-Control=private, no-store
  Fix: Cache-Control private/no-store, Vary Authorization.
[GQ-024] CSRF / cookie posture — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: cookie SameSite present
  Fix: SameSite, CSRF tokens, reject GET mutations.
[GQ-017] Subscription security — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: subscription support not proven vulnerable; HTTP subscription returned no event data (WS auth requires lab WS fixture)
  Fix: Auth at connect and subscribe; isolation.
[GQ-018] Persisted queries — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: APQ hash-only execution not observed
  Fix: Trusted documents allowlist where intended.
[GQ-015] Argument injection / error leakage — Informational / NOT OBSERVED (confidence 0.9)
  Evidence: safe injection payload produced no raw DB/stack error
  Fix: Parameterize; generic errors.
[GQ-019] File-upload security — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: upload not accepted anonymously (support alone would not be a vulnerability)
  Fix: Auth, size/type validation, safe storage.
[GQ-028] Federation entity authorization — Medium / POTENTIAL (confidence 0.9)
  Evidence: _service SDL exposed anonymously; entity auth held in this check
  Fix: Authorize entity resolution equally.
[GQ-030] Tenant isolation — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: tenant isolation assessed via BOLA/matrix rows (cross-tenant user id check in GQ-009)
  Fix: Tenant scoping every resolver.
[GQ-012] Expensive query / timing — Informational / INFORMATIONAL (confidence 0.9)
  Evidence: baseline median=0.0039s mean=0.0065s; nested heuristic cost={'fields': 6, 'aliases': 0, 'directives': 0, 'max_depth': 6, 'cost': 6, 'operations': 1, 'operation_types': ['query'], 'fragments': 0, 'cost_note': 'heuristic estimate, not measured backend cost'} (estimate, not backend measurement)
  Fix: Complexity/timeout controls.
[GQ-016] Rate-limit observation — Informational / INCONCLUSIVE (confidence 0.3)
  Evidence: no 429 in 10 bounded requests [200, 200, 200, 200, 200, 200, 200, 200, 200, 200]; this does NOT prove rate limiting is absent
  Fix: Per-identity/operation/cost rate limits.

Authorization matrix:
  lab -> root user: expected Deny, observed Deny [PASS]
  lab -> node: expected Deny, observed Deny [PASS]
  lab -> nested friends: expected Deny, observed Deny [PASS]
  lab -> adminUsers: expected Deny, observed Deny [PASS]
  lab -> field-level: expected Deny, observed Deny [PASS]