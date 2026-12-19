from __future__ import annotations

import hashlib
import json
import re
import statistics

from ..authorization.matrix import build_matrix, mass_assignment_candidates
from ..core.models import PROBES, Finding, Severity, Status
from ..core.redaction import redact
from ..fingerprint.engine import fingerprint
from ..graphql.astutil import analyze_operation
from ..schema.intelligence import INTROSPECTION_QUERY, load_schema, summarize


def F(pid,severity,status,evidence,endpoint="",profile="anonymous",op="",field="",confidence=0.9,resp=""):
    spec=PROBES[pid]
    return Finding(id=pid,title=spec.name,category=spec.category,severity=severity,status=status,
      confidence=confidence,endpoint=endpoint,auth_profile=profile,operation=op,field_path=field,
      description=spec.description,evidence=redact(evidence),response_excerpt=redact(resp)[:600],
      remediation=spec.remediation,references=list(spec.references),cwe=spec.cwe,
      owasp="OWASP GraphQL Cheat Sheet",reproduction=f"Run probe {pid} against authorized endpoint; see evidence.")
def data_of(resp):
    j=resp.json
    return j.get("data") if isinstance(j,dict) else None
def errors_of(resp):
    j=resp.json
    return j.get("errors",[]) if isinstance(j,dict) else []
def err_text(resp): return " ".join(str(e.get("message","")) for e in errors_of(resp))

class Scanner:
    def __init__(self,transport,settings,url,profile_name="anonymous",auth_profile=None,selected=None,skip=None,profile_mode="standard"):
        self.t=transport; self.s=settings; self.url=url
        self.anon=settings.profile("anonymous")
        self.auth=auth_profile or settings.profile(profile_name)
        self.selected=set(selected) if selected else None; self.skip=set(skip or [])
        self.mode=profile_mode; self.findings=[]; self.schema=None; self.summary=None; self.matrix=[]
        self.timings=[]
    def want(self,pid): return (self.selected is None or pid in self.selected) and pid not in self.skip
    def add(self,f):
        if self.want(f.id): self.findings.append(f)
    def gql(self,q,profile=None,pid="",method="POST",**kw):
        r=self.t.graphql(self.url,q,profile=profile or self.anon,probe_id=pid,method=method,**kw)
        self.timings.append(r.duration); return r
    def run(self):
        self.t.preflight(self.url,profile=self.auth)  # raises EndpointError -> exit 2, no false findings
        self._introspection(); self._bypass(); self._discovery_extras()
        self._resource(); self._authz(); self._transport(); self._injection_upload()
        self._federation(); self._timing()
        self._rate_limit_last()  # deliberately last
        return self.findings
    # --- discovery
    def _introspection(self):
        for label,prof in (("anonymous",self.anon),("authenticated",self.auth)):
            r=self.gql(INTROSPECTION_QUERY,profile=prof,pid="GQ-001")
            d=data_of(r)
            if d and d.get("__schema"):
                sev=Severity.CRITICAL if label=="anonymous" else Severity.HIGH
                self.add(F("GQ-001",sev,Status.CONFIRMED,f"{label} introspection returned __schema with {len(d['__schema'].get('types',[]))} types",self.url,label,resp=r.body))
                if self.schema is None:
                    try:
                        self.schema=load_schema(introspection=r.json); self.summary=summarize(self.schema)
                    except Exception as e:
                        self.add(F("GQ-001",Severity.INFO,Status.INCONCLUSIVE,f"schema parse failed: {e}",self.url,label))
                break
        else:
            self.add(F("GQ-001",Severity.INFO,Status.NOT_OBSERVED,"introspection did not return schema anonymously or authenticated",self.url))
    def _bypass(self):
        if any(f.id=="GQ-001" and f.status==Status.CONFIRMED and f.auth_profile=="anonymous" for f in self.findings):
            self.add(F("GQ-002",Severity.INFO,Status.SKIPPED,"anonymous introspection already open; bypass not applicable",self.url)); return
        tests=[("{__type(name:\"Query\"){name fields{name}}}","POST","__type"),
               ("{__schema{queryType{name}}}","GET","GET __schema"),
               ("query { ...F } fragment F on Query { __schema { queryType { name } } }","POST","fragment")]
        for q,method,label in tests:
            r=self.gql(q,pid="GQ-002",method=method); d=data_of(r) or {}
            if d.get("__type") or d.get("__schema"):
                self.add(F("GQ-002",Severity.HIGH,Status.CONFIRMED,f"bypass via {label} returned schema data",self.url,op=q,resp=r.body)); return
        self.add(F("GQ-002",Severity.INFO,Status.NOT_OBSERVED,"__type/GET/fragment variants returned no schema",self.url))
    def _discovery_extras(self):
        # guessing / suggestions (bounded)
        r=self.gql("{ usr { id } }",pid="GQ-010")
        sugg=re.findall(r"Did you mean ['\"]([^'\"]+)['\"]",err_text(r))
        if sugg:
            self.add(F("GQ-010",Severity.MEDIUM,Status.CONFIRMED,f"field suggestions leaked: {sugg}",self.url,resp=r.body))
        else:
            self.add(F("GQ-010",Severity.INFO,Status.NOT_OBSERVED,"no field suggestions in validation error (bounded check)",self.url))
        # debug / GraphiQL
        base=self.url.rsplit("/graphql",1)[0]
        found=False
        for path in ("/graphiql","/playground"):
            try:
                rr=self.t.request(base+path,method="GET",profile=self.anon,probe_id="GQ-026")
                if rr.status==200 and ("graphiql" in rr.body.lower() or "playground" in rr.body.lower()):
                    self.add(F("GQ-026",Severity.MEDIUM,Status.CONFIRMED,f"GraphQL IDE exposed at {path}",self.url,resp=rr.body)); found=True; break
            except Exception: pass
        if not found: self.add(F("GQ-026",Severity.INFO,Status.NOT_OBSERVED,"no GraphiQL/Playground at common paths",self.url))
        # fingerprint
        r=self.gql("{__typename}",pid="GQ-027"); fp=fingerprint(r.headers,r.body)
        self.add(F("GQ-027",Severity.INFO,Status.INFORMATIONAL,f"fingerprint: {fp}",self.url,confidence=fp.get("confidence",0)))
        # sensitive + mass assignment structural
        if self.summary:
            sens=self.summary["sensitive_fields"]
            self.add(F("GQ-013",Severity.INFO,Status.POTENTIAL if sens else Status.NOT_OBSERVED,
                f"sensitive-named schema fields (heuristic, not proof): {sens}",self.url,confidence=0.5))
            cand=mass_assignment_candidates(self.summary)
            self.add(F("GQ-022",Severity.MEDIUM if cand else Severity.INFO,
                Status.POTENTIAL if cand else Status.NOT_OBSERVED,
                f"sensitive mutation input fields (structural only, no dynamic role change attempted): {cand}",self.url,confidence=0.6))
            unb=self.summary["unbounded_lists"]
            self.add(F("GQ-029",Severity.INFO,Status.POTENTIAL if unb else Status.NOT_OBSERVED,
                f"list fields without pagination args (heuristic): {unb}",self.url,confidence=0.5))
    # --- resource
    def _nested(self,depth):
        q="id"
        for _ in range(depth): q=f"friends {{ {q} }}"
        return f"{{ me {{ {q} }} }}"
    def _resource(self):
        # depth bounded ladder
        max_ok=0; refused=False
        for d in (2,4,6,8,12,16,20):
            if d>self.s.max_depth_probe: break
            r=self.gql(self._nested(d),profile=self.auth,pid="GQ-003")
            if data_of(r): max_ok=d
            elif "depth" in err_text(r).lower() or "complexity" in err_text(r).lower(): refused=True; break
            else: break
        if max_ok>=12:
            self.add(F("GQ-003",Severity.MEDIUM,Status.LIKELY,f"depth {max_ok} accepted in bounded ladder; no refusal observed up to probe cap",self.url))
        else:
            self.add(F("GQ-003",Severity.INFO,Status.NOT_OBSERVED,f"max depth accepted {max_ok}; refusal={'yes' if refused else 'inconclusive/auth'}",self.url))
        # batch
        for n in (5,10,20):
            if n>self.s.max_batch_probe: break
            r=self.t.request(self.url,payload=[{"query":"{__typename}"}]*n,profile=self.auth,probe_id="GQ-004")
            j=r.json
            if isinstance(j,list) and len(j)==n and n>=20:
                self.add(F("GQ-004",Severity.MEDIUM,Status.LIKELY,f"batch of {n} executed; quota counting not evidenced",self.url,resp=r.body)); break
            if isinstance(j,list) and len(j)==n:
                last=n; continue
            self.add(F("GQ-004",Severity.INFO,Status.INFORMATIONAL,f"batching support/limit observed at <= {n} (support alone is not a vulnerability)",self.url)); break
        else:
            self.add(F("GQ-004",Severity.INFO,Status.INFORMATIONAL,"small batches executed (support alone is not a vulnerability)",self.url))
        # alias
        n=self.s.max_alias_probe
        q="{ "+" ".join(f"a{i}:__typename" for i in range(n))+" }"
        r=self.gql(q,profile=self.auth,pid="GQ-005")
        if data_of(r) and len(data_of(r))>=n:
            self.add(F("GQ-005",Severity.MEDIUM,Status.LIKELY,f"{n} aliases executed without refusal",self.url))
        else: self.add(F("GQ-005",Severity.INFO,Status.NOT_OBSERVED,f"{n} aliases refused/limited: {err_text(r)[:160]}",self.url))
        # duplication (field merging note)
        q="{ "+" ".join(["__typename"]*30)+" }"
        r=self.gql(q,profile=self.auth,pid="GQ-006")
        self.add(F("GQ-006",Severity.INFO,Status.INFORMATIONAL,
            f"30 duplicate fields response data={bool(data_of(r))}; GraphQL field merging may prevent repeated resolver execution, so not a vulnerability by itself",self.url))
        # directives
        q="{ __typename "+" ".join(f"@unknown{i}" for i in range(5))+" }"
        r=self.gql(q,profile=self.auth,pid="GQ-007")
        if data_of(r): self.add(F("GQ-007",Severity.LOW,Status.LIKELY,"unknown directives accepted",self.url,resp=r.body))
        else: self.add(F("GQ-007",Severity.INFO,Status.NOT_OBSERVED,f"unknown directives rejected: {err_text(r)[:160]}",self.url))
        # pagination live bounded
        r=self.gql("{ users(first:1000){id} }",profile=self.auth,pid="GQ-029")
        d=data_of(r) or {}
        if isinstance(d.get("users"),list):
            self.add(F("GQ-029",Severity.INFO,Status.INFORMATIONAL,f"users(first:1000) returned {len(d['users'])} records (bounded lab evidence; cap inferred only from count)",self.url))
    # --- authz
    def _authz(self):
        # GQ-008 anonymous replay
        r=self.gql("{ me { id name email } users { id email } }",pid="GQ-008"); d=data_of(r) or {}
        leaked=[k for k,v in d.items() if v]
        if leaked: self.add(F("GQ-008",Severity.CRITICAL,Status.CONFIRMED,f"anonymous data returned for {leaked}",self.url,resp=r.body))
        else: self.add(F("GQ-008",Severity.INFO,Status.NOT_OBSERVED,"anonymous replay returned no protected data",self.url))
        # identity / BOLA / tenant / BFLA / field-level using approved lab-style ids 1,2 (configurable via env in CLI profiles; defaults are lab ids)
        me_r=self.gql("{ me { id email tenantId role } }",profile=self.auth,pid="GQ-009"); me=(data_of(me_r) or {}).get("me") or {}
        my_id=str(me.get("id","1")); other="2" if my_id!="2" else "1"
        for label,q,pid in [
            ("root user",f'{{ user(id:"{other}"){{id name email tenantId}} }}',"GQ-009"),
            ("node",f'{{ node(id:"{other}"){{id email}} }}',"GQ-009"),
            ("nested friends",'{ me { friends { id email tenantId } } }',"GQ-009"),
            ("adminUsers",'{ adminUsers { id email role } }',"GQ-020"),
            ("field-level",f'{{ user(id:"{other}"){{id passwordHash internalNotes}} }}',"GQ-021"),
        ]:
            r=self.gql(q,profile=self.auth,pid=pid); d=data_of(r) or {}
            vals=[v for v in d.values() if v]
            blob=json.dumps(d)
            others=[e for e in ("alice@lab.invalid","bob@lab.invalid","admin@lab.invalid") if e.split("@")[0] not in (me.get("email") or "")]
            leaked=any(e in blob for e in others) or "lab-hash" in blob or "private" in blob or (label=="adminUsers" and bool(vals))
            is_admin=me.get("role")=="admin"
            if leaked and not is_admin:
                sev=Severity.HIGH
                self.add(F(pid,sev,Status.CONFIRMED,f"{label}: lower-privileged profile {self.auth.name} (id={my_id}) received data: {json.dumps(d)[:300]}",self.url,self.auth.name,op=q,resp=r.body))
                self.matrix.append({"identity":self.auth.name,"resource":label,"expected":"Deny","observed":"Allow"})
            else:
                self.add(F(pid,Severity.INFO,Status.NOT_OBSERVED,f"{label}: denied/no data for {self.auth.name} ({err_text(r)[:120]})",self.url,self.auth.name,op=q))
                self.matrix.append({"identity":self.auth.name,"resource":label,"expected":"Deny","observed":"Deny"})
        self.matrix=build_matrix(self.matrix)
        # mutation allowlist only
        r=self.gql("mutation { ping }",pid="GQ-011"); d=data_of(r) or {}
        if d.get("ping"): self.add(F("GQ-011",Severity.HIGH,Status.CONFIRMED,"allow-listed harmless mutation ping executed anonymously",self.url,resp=r.body))
        else: self.add(F("GQ-011",Severity.INFO,Status.NOT_OBSERVED,"anonymous ping mutation denied",self.url))
        # sensitive live
        r=self.gql(f'{{ user(id:"{other}"){{id passwordHash}} }}',pid="GQ-013"); d=data_of(r) or {}
        if (d.get("user") or {}).get("passwordHash"):
            self.add(F("GQ-013",Severity.CRITICAL,Status.CONFIRMED,"passwordHash returned anonymously (value redacted in evidence)",self.url,resp=re.sub(r'lab-hash-[a-z]+','[REDACTED]',r.body)))
    # --- transport
    def _transport(self):
        r=self.gql("{__typename}",method="GET",pid="GQ-014")
        get_ok=bool(data_of(r))
        r2=self.gql("mutation { ping }",method="GET",pid="GQ-014"); d2=data_of(r2) or {}
        if d2.get("ping"):
            self.add(F("GQ-014",Severity.HIGH,Status.CONFIRMED,"mutation executed over GET",self.url,resp=r2.body))
            self.add(F("GQ-024",Severity.HIGH,Status.LIKELY,"GET mutation + cookie posture creates CSRF exposure",self.url))
        else:
            self.add(F("GQ-014",Severity.INFO,Status.INFORMATIONAL,f"GET query supported={get_ok} (not a vulnerability alone); GET mutation rejected status={r2.status}",self.url))
        # CORS preflight
        try:
            rr=self.t.request(self.url,method="OPTIONS",headers={"Origin":"https://evil.example","Access-Control-Request-Method":"POST"},profile=self.anon,probe_id="GQ-023")
            acao=rr.headers.get("access-control-allow-origin",""); acac=rr.headers.get("access-control-allow-credentials","")
            if acac=="true" and acao in ("*","https://evil.example"):
                self.add(F("GQ-023",Severity.HIGH,Status.CONFIRMED,f"CORS ACAO={acao} with credentials=true",self.url,resp=str(rr.headers)))
            else: self.add(F("GQ-023",Severity.INFO,Status.NOT_OBSERVED,f"CORS ACAO={acao or 'none'} credentials={acac or 'none'}",self.url))
        except Exception as e: self.add(F("GQ-023",Severity.INFO,Status.INCONCLUSIVE,str(e),self.url))
        # cache + cookie
        r=self.gql("{ me { id email } }",profile=self.auth,pid="GQ-025")
        cc=r.headers.get("cache-control",""); cookie=r.headers.get("set-cookie","")
        if "public" in cc:
            self.add(F("GQ-025",Severity.MEDIUM,Status.LIKELY,f"authenticated response Cache-Control={cc}",self.url,resp=str(r.headers)))
        else: self.add(F("GQ-025",Severity.INFO,Status.NOT_OBSERVED,f"Cache-Control={cc or 'none'}",self.url))
        if cookie and "samesite" not in cookie.lower():
            self.add(F("GQ-024",Severity.MEDIUM,Status.POTENTIAL,"session cookie without SameSite (potential, needs browser CSRF proof)",self.url,resp=redact(cookie)))
        elif cookie:
            self.add(F("GQ-024",Severity.INFO,Status.NOT_OBSERVED,"cookie SameSite present",self.url))
        # subscription over HTTP (support alone info)
        r=self.gql("subscription { userEvents(userId:\"2\") }",pid="GQ-017"); d=data_of(r) or {}
        if d.get("userEvents"):
            self.add(F("GQ-017",Severity.HIGH,Status.CONFIRMED,"anonymous subscription returned event data over HTTP",self.url,resp=r.body))
        else:
            self.add(F("GQ-017",Severity.INFO,Status.INFORMATIONAL,"subscription support not proven vulnerable; HTTP subscription returned no event data (WS auth requires lab WS fixture)",self.url))
        # APQ
        q="{__typename}"; h=hashlib.sha256(q.encode()).hexdigest()
        ext={"persistedQuery":{"version":1,"sha256Hash":h}}
        r1=self.t.graphql(self.url,"",extensions=ext,profile=self.anon,probe_id="GQ-018")
        r2=self.t.graphql(self.url,q,extensions=ext,profile=self.anon,probe_id="GQ-018")
        r3=self.t.graphql(self.url,"",extensions=ext,profile=self.anon,probe_id="GQ-018")
        if data_of(r3):
            self.add(F("GQ-018",Severity.INFO,Status.INFORMATIONAL,"APQ registration+execution observed (normal APQ is not a vulnerability; trusted-doc deployments must be tested against unknown operations)",self.url))
        else:
            self.add(F("GQ-018",Severity.INFO,Status.NOT_OBSERVED,"APQ hash-only execution not observed",self.url))
    def _injection_upload(self):
        r=self.gql('{ search(q:"x\'") }',profile=self.auth,pid="GQ-015")
        txt=err_text(r)
        if re.search(r'(?i)sql syntax|/srv/|traceback|stack',txt):
            self.add(F("GQ-015",Severity.HIGH,Status.CONFIRMED,f"safe quote payload leaked raw error: {txt[:300]}",self.url,resp=r.body))
        else: self.add(F("GQ-015",Severity.INFO,Status.NOT_OBSERVED,"safe injection payload produced no raw DB/stack error",self.url))
        # upload inert multipart
        boundary="----gqlprobe2"
        ops=json.dumps({"query":'mutation { uploadFile(name:"lab-test.txt") }'})
        raw=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{ops}\r\n"
             f"--{boundary}\r\nContent-Disposition: form-data; name=\"0\"; filename=\"lab-test.txt\"\r\nContent-Type: text/plain\r\n\r\nhello lab\r\n--{boundary}--\r\n")
        try:
            r=self.t.request(self.url,raw=raw,content_type=f"multipart/form-data; boundary={boundary}",profile=self.anon,probe_id="GQ-019")
            d=data_of(r) or {}
            if d.get("uploadFile"):
                self.add(F("GQ-019",Severity.HIGH,Status.CONFIRMED,"inert file upload accepted anonymously",self.url,resp=r.body))
            else: self.add(F("GQ-019",Severity.INFO,Status.INFORMATIONAL,"upload not accepted anonymously (support alone would not be a vulnerability)",self.url))
        except Exception as e: self.add(F("GQ-019",Severity.INFO,Status.INCONCLUSIVE,str(e),self.url))
    def _federation(self):
        r=self.gql("{ _service }",pid="GQ-028"); d=data_of(r) or {}
        r2=self.gql('{ _entities(id:"2"){id email} }',profile=self.auth,pid="GQ-028"); d2=data_of(r2) or {}
        if d2.get("_entities"):
            self.add(F("GQ-028",Severity.HIGH,Status.CONFIRMED,f"_entities returned other user via entity path; _service exposed={bool(d.get('_service'))}",self.url,self.auth.name,resp=r2.body))
        elif d.get("_service"):
            self.add(F("GQ-028",Severity.MEDIUM,Status.POTENTIAL,"_service SDL exposed anonymously; entity auth held in this check",self.url,resp=r.body))
        else: self.add(F("GQ-028",Severity.INFO,Status.NOT_OBSERVED,"no federation _service/_entities exposure observed",self.url))
        self.add(F("GQ-030",Severity.INFO,Status.INFORMATIONAL,"tenant isolation assessed via BOLA/matrix rows (cross-tenant user id check in GQ-009)",self.url))
    def _timing(self):
        times=[]
        for _ in range(3):
            r=self.gql("{__typename}",profile=self.auth,pid="GQ-012"); times.append(r.duration)
        cost=analyze_operation(self._nested(4))
        self.add(F("GQ-012",Severity.INFO,Status.INFORMATIONAL,
            f"baseline median={statistics.median(times):.4f}s mean={statistics.mean(times):.4f}s; nested heuristic cost={cost} (estimate, not backend measurement)",self.url))
    def _rate_limit_last(self):
        codes=[]
        for _ in range(10):
            r=self.gql("{__typename}",profile=self.auth,pid="GQ-016"); codes.append(r.status)
        if 429 in codes:
            self.add(F("GQ-016",Severity.INFO,Status.NOT_OBSERVED,"429 observed in bounded sample (runs last)",self.url))
        else:
            self.add(F("GQ-016",Severity.INFO,Status.INCONCLUSIVE,
                f"no 429 in 10 bounded requests {codes}; this does NOT prove rate limiting is absent",self.url,confidence=0.3))
