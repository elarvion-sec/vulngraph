# VulnGraph probe reference

## GQ-001 Introspection exposure
Category discovery, safety safe-active. Anonymous/authenticated introspection verified by returned schema data.
Fix: Disable introspection in production or require strong authorization.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-200

## GQ-002 Introspection bypass
Category discovery, safety safe-active. __type/fragment/GET variants returning schema when __schema blocked.
Fix: Enforce introspection policy consistently across methods and entry points.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-003 Query depth controls
Category dos, safety safe-active. Bounded depth ladder; refusal distinguished from auth error.
Fix: Enforce max depth server-side.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-400

## GQ-004 Array batching controls
Category dos, safety safe-active. Batch support is informational; finding only if large batch executes without quota evidence.
Fix: Cap batch size and count operations against quotas.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-400

## GQ-005 Alias overloading
Category dos, safety safe-active. Alias count limits with execution evidence.
Fix: Cap aliases / complexity.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-400

## GQ-006 Field duplication
Category dos, safety safe-active. Repeated fields; note GraphQL field merging may prevent repeated resolver work.
Fix: Use complexity limits; do not rely on duplication counts alone.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-400

## GQ-007 Directive overloading
Category dos, safety safe-active. Unknown/excessive directive validation.
Fix: Validate directives and cap count.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-20

## GQ-008 Unauthorized field access
Category authorization, safety safe-active. Replay data fields anonymously vs authenticated.
Fix: Authorize every resolver/field.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-009 BOLA / IDOR
Category authorization, safety safe-active. Cross-user object access via root/nested/node paths with approved test records.
Fix: Object-level authorization on every path.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-639

## GQ-010 Schema recovery / field guessing
Category discovery, safety safe-active. Suggestion mining + bounded wordlist; confidence-scored.
Fix: Disable suggestions in production.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-200

## GQ-011 Mutation authorization
Category authorization, safety safe-active. Allow-listed harmless mutations only.
Fix: Authorize mutations; never auto-retry mutations.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-012 Expensive query / timing
Category dos, safety safe-active. Latency statistics; heuristic cost separated from measured time.
Fix: Complexity/timeout controls.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-400

## GQ-013 Sensitive-field exposure
Category authorization, safety safe-active. Sensitive names are heuristic; verified only when data returns.
Fix: Remove/authorize sensitive fields.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-359

## GQ-014 GET transport
Category transport, safety safe-active. GET query alone informational; GET mutation execution is a finding.
Fix: Reject mutations over GET.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-352

## GQ-015 Argument injection / error leakage
Category injection, safety safe-active. Safe bounded payloads; raw DB/stack errors only.
Fix: Parameterize; generic errors.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-89

## GQ-016 Rate-limit observation
Category dos, safety safe-active. Runs LAST. Small sample cannot prove absence.
Fix: Per-identity/operation/cost rate limits.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-770

## GQ-017 Subscription security
Category subscriptions, safety safe-active. Support alone informational; unauthenticated private event access is finding.
Fix: Auth at connect and subscribe; isolation.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-018 Persisted queries
Category transport, safety safe-active. APQ alone informational; arbitrary registration/trusted-doc bypass is finding.
Fix: Trusted documents allowlist where intended.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-019 File-upload security
Category uploads, safety safe-active. Upload alone informational; unauthenticated/weak validation is finding.
Fix: Auth, size/type validation, safe storage.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-434

## GQ-020 BFLA
Category authorization, safety safe-active. Lower role accessing admin functions.
Fix: Function-level authorization.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-021 Field-level authorization
Category authorization, safety safe-active. Object access vs property access.
Fix: Field-level checks.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-022 Mass assignment (structural)
Category authorization, safety safe-active. Sensitive input fields in mutation inputs.
Fix: Allowlist input fields server-side.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-915

## GQ-023 CORS
Category transport, safety safe-active. Wildcard+credentials / reflected origin with credentials.
Fix: Strict origin allowlist.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-942

## GQ-024 CSRF / cookie posture
Category transport, safety safe-active. Cookie SameSite + GET mutation + content-type evidence.
Fix: SameSite, CSRF tokens, reject GET mutations.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-352

## GQ-025 Cache separation
Category transport, safety safe-active. Private response cache headers.
Fix: Cache-Control private/no-store, Vary Authorization.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-525

## GQ-026 Debug / GraphiQL exposure
Category misconfiguration, safety safe-active. Confirmed debug UI/stack disclosure.
Fix: Disable debug/IDE in production.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-489

## GQ-027 Engine fingerprint
Category discovery, safety safe-active. Evidence-based family + confidence, never exact CVE claim.
Fix: Minimize version disclosure.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-200

## GQ-028 Federation entity authorization
Category federation, safety safe-active. _service/_entities vs root authorization consistency.
Fix: Authorize entity resolution equally.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-862

## GQ-029 Pagination limits
Category dos, safety safe-active. Unbounded list / excessive page size evidence.
Fix: Cap page sizes.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-400

## GQ-030 Tenant isolation
Category authorization, safety safe-active. Cross-tenant approved test records.
Fix: Tenant scoping every resolver.
Refs: OWASP GraphQL Cheat Sheet, https://graphql.org/learn/security/ CWE-639
