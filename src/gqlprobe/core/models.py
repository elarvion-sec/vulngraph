from __future__ import annotations

import enum
import hashlib
import time
from dataclasses import asdict, dataclass, field


class Status(str, enum.Enum):
    CONFIRMED="CONFIRMED"; LIKELY="LIKELY"; POTENTIAL="POTENTIAL"; INFORMATIONAL="INFORMATIONAL"
    NOT_OBSERVED="NOT OBSERVED"; INCONCLUSIVE="INCONCLUSIVE"; SKIPPED="SKIPPED"; ERROR="ERROR"
class Severity(str, enum.Enum):
    CRITICAL="Critical"; HIGH="High"; MEDIUM="Medium"; LOW="Low"; INFO="Informational"
    @property
    def weight(self): return {"Critical":25,"High":15,"Medium":10,"Low":5,"Informational":0}[self.value]

@dataclass
class Finding:
    id: str; title: str; category: str; severity: Severity; status: Status
    confidence: float = 0.8; endpoint: str = ""; operation: str = ""; field_path: str = ""
    auth_profile: str = "anonymous"; description: str = ""; impact: str = ""
    evidence: str = ""; request: str = ""; response_excerpt: str = ""
    reproduction: str = ""; remediation: str = ""; references: list = field(default_factory=list)
    cwe: str = ""; owasp: str = ""; timestamp: float = field(default_factory=time.time)
    probe_version: str = "2.0.0"
    def to_dict(self):
        d=asdict(self); d["severity"]=self.severity.value; d["status"]=self.status.value; return d

@dataclass(frozen=True)
class ProbeSpec:
    id: str; name: str; category: str; description: str; safety: str = "safe-active"
    remediation: str = ""; references: tuple = (); cwe: str = ""
PROBES: dict[str, ProbeSpec] = {}
def _p(id,name,cat,desc,rem="",cwe=""):
    PROBES[id]=ProbeSpec(id,name,cat,desc,remediation=rem,cwe=cwe,
        references=("OWASP GraphQL Cheat Sheet","https://graphql.org/learn/security/"))
_p("GQ-001","Introspection exposure","discovery","Anonymous/authenticated introspection verified by returned schema data.","Disable introspection in production or require strong authorization.","CWE-200")
_p("GQ-002","Introspection bypass","discovery","__type/fragment/GET variants returning schema when __schema blocked.","Enforce introspection policy consistently across methods and entry points.","CWE-862")
_p("GQ-003","Query depth controls","dos","Bounded depth ladder; refusal distinguished from auth error.","Enforce max depth server-side.","CWE-400")
_p("GQ-004","Array batching controls","dos","Batch support is informational; finding only if large batch executes without quota evidence.","Cap batch size and count operations against quotas.","CWE-400")
_p("GQ-005","Alias overloading","dos","Alias count limits with execution evidence.","Cap aliases / complexity.","CWE-400")
_p("GQ-006","Field duplication","dos","Repeated fields; note GraphQL field merging may prevent repeated resolver work.","Use complexity limits; do not rely on duplication counts alone.","CWE-400")
_p("GQ-007","Directive overloading","dos","Unknown/excessive directive validation.","Validate directives and cap count.","CWE-20")
_p("GQ-008","Unauthorized field access","authorization","Replay data fields anonymously vs authenticated.","Authorize every resolver/field.","CWE-862")
_p("GQ-009","BOLA / IDOR","authorization","Cross-user object access via root/nested/node paths with approved test records.","Object-level authorization on every path.","CWE-639")
_p("GQ-010","Schema recovery / field guessing","discovery","Suggestion mining + bounded wordlist; confidence-scored.","Disable suggestions in production.","CWE-200")
_p("GQ-011","Mutation authorization","authorization","Allow-listed harmless mutations only.","Authorize mutations; never auto-retry mutations.","CWE-862")
_p("GQ-012","Expensive query / timing","dos","Latency statistics; heuristic cost separated from measured time.","Complexity/timeout controls.","CWE-400")
_p("GQ-013","Sensitive-field exposure","authorization","Sensitive names are heuristic; verified only when data returns.","Remove/authorize sensitive fields.","CWE-359")
_p("GQ-014","GET transport","transport","GET query alone informational; GET mutation execution is a finding.","Reject mutations over GET.","CWE-352")
_p("GQ-015","Argument injection / error leakage","injection","Safe bounded payloads; raw DB/stack errors only.","Parameterize; generic errors.","CWE-89")
_p("GQ-016","Rate-limit observation","dos","Runs LAST. Small sample cannot prove absence.","Per-identity/operation/cost rate limits.","CWE-770")
_p("GQ-017","Subscription security","subscriptions","Support alone informational; unauthenticated private event access is finding.","Auth at connect and subscribe; isolation.","CWE-862")
_p("GQ-018","Persisted queries","transport","APQ alone informational; arbitrary registration/trusted-doc bypass is finding.","Trusted documents allowlist where intended.","CWE-862")
_p("GQ-019","File-upload security","uploads","Upload alone informational; unauthenticated/weak validation is finding.","Auth, size/type validation, safe storage.","CWE-434")
_p("GQ-020","BFLA","authorization","Lower role accessing admin functions.","Function-level authorization.","CWE-862")
_p("GQ-021","Field-level authorization","authorization","Object access vs property access.","Field-level checks.","CWE-862")
_p("GQ-022","Mass assignment (structural)","authorization","Sensitive input fields in mutation inputs.","Allowlist input fields server-side.","CWE-915")
_p("GQ-023","CORS","transport","Wildcard+credentials / reflected origin with credentials.","Strict origin allowlist.","CWE-942")
_p("GQ-024","CSRF / cookie posture","transport","Cookie SameSite + GET mutation + content-type evidence.","SameSite, CSRF tokens, reject GET mutations.","CWE-352")
_p("GQ-025","Cache separation","transport","Private response cache headers.","Cache-Control private/no-store, Vary Authorization.","CWE-525")
_p("GQ-026","Debug / GraphiQL exposure","misconfiguration","Confirmed debug UI/stack disclosure.","Disable debug/IDE in production.","CWE-489")
_p("GQ-027","Engine fingerprint","discovery","Evidence-based family + confidence, never exact CVE claim.","Minimize version disclosure.","CWE-200")
_p("GQ-028","Federation entity authorization","federation","_service/_entities vs root authorization consistency.","Authorize entity resolution equally.","CWE-862")
_p("GQ-029","Pagination limits","dos","Unbounded list / excessive page size evidence.","Cap page sizes.","CWE-400")
_p("GQ-030","Tenant isolation","authorization","Cross-tenant approved test records.","Tenant scoping every resolver.","CWE-639")

def score(findings):
    """Separate verified risk from hardening/info. Only CONFIRMED/LIKELY deduct."""
    deduct=sum(f.severity.weight for f in findings if f.status in (Status.CONFIRMED, Status.LIKELY))
    s=max(0,100-deduct)
    grade="A" if s>=90 else "B" if s>=80 else "C" if s>=70 else "D" if s>=60 else "F"
    return {"score":s,"grade":grade,
      "confirmed":sum(1 for f in findings if f.status==Status.CONFIRMED),
      "likely":sum(1 for f in findings if f.status==Status.LIKELY),
      "potential":sum(1 for f in findings if f.status==Status.POTENTIAL),
      "informational":sum(1 for f in findings if f.status==Status.INFORMATIONAL),
      "inconclusive":sum(1 for f in findings if f.status in (Status.INCONCLUSIVE,Status.ERROR,Status.SKIPPED)),
      "coverage_probes":len({f.id for f in findings})}
def query_hash(q): return hashlib.sha256(q.encode()).hexdigest()[:16]
