from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass

from ..core.models import query_hash
from ..core.redaction import redact


class ScopeError(Exception): pass
class BudgetError(Exception): pass
class EndpointError(Exception): pass
@dataclass
class Response:
    status: int; headers: dict; body: str; duration: float; request_id: str
    method: str="POST"; endpoint: str=""; profile: str="anonymous"; probe_id: str=""; qhash: str=""
    @property
    def json(self):
        try: return json.loads(self.body)
        except Exception: return None
    def excerpt(self, secrets=(), n=600): return redact(self.body[:n], secrets)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
class Transport:
    """Shared transport: scope, budget, TLS verify, no cross-origin secret forwarding,
    redirects never auto-followed, bounded response, no mutation retries."""
    def __init__(self, settings):
        self.s=settings; self.count=0; self.records=[]
    def check_scope(self,url):
        u=urllib.parse.urlparse(url)
        if u.scheme not in ("http","https"): raise ScopeError(f"invalid scheme: {u.scheme!r}")
        host=(u.hostname or "").lower()
        local=host in ("127.0.0.1","localhost","::1")
        if not local and not self.s.authorized:
            raise ScopeError("external target requires explicit authorization (--authorized + scope config)")
        if self.s.allowed_hosts and host not in [h.lower() for h in self.s.allowed_hosts]:
            raise ScopeError(f"host {host} outside authorized scope {self.s.allowed_hosts}")
        if self.s.allowed_ports and u.port and u.port not in self.s.allowed_ports:
            raise ScopeError(f"port {u.port} outside scope")
        if self.s.allowed_paths and not any(u.path.startswith(p) for p in self.s.allowed_paths):
            raise ScopeError(f"path {u.path} outside scope")
        return u
    def request(self,url,method="POST",payload=None,headers=None,profile=None,probe_id="",raw=None,content_type=None):
        self.check_scope(url)
        if self.count>=self.s.max_requests: raise BudgetError(f"request budget {self.s.max_requests} exhausted")
        self.count+=1
        h={"Accept":"application/graphql-response+json, application/json","User-Agent":"GQLProbe/2.0"}
        secrets=[]
        if profile: h.update(profile.auth_headers()); secrets=profile.secrets()
        if headers: h.update(headers)
        data=None
        if raw is not None: data=raw if isinstance(raw,bytes) else raw.encode()
        elif payload is not None:
            data=json.dumps(payload).encode(); h.setdefault("Content-Type","application/json")
        if content_type: h["Content-Type"]=content_type
        req=urllib.request.Request(url,data=data,headers=h,method=method)
        ctx=ssl.create_default_context(cafile=self.s.ca_bundle or None) if self.s.verify_tls else ssl._create_unverified_context()
        handlers=[_NoRedirect(), urllib.request.HTTPSHandler(context=ctx)]
        if self.s.proxy: handlers.append(urllib.request.ProxyHandler({"http":self.s.proxy,"https":self.s.proxy}))
        opener=urllib.request.build_opener(*handlers)
        q=(payload or {}).get("query","") if isinstance(payload,dict) else ""
        rid=uuid.uuid4().hex[:12]; t0=time.time()
        try:
            with opener.open(req,timeout=self.s.timeout) as r:
                body=r.read(self.s.max_response_bytes+1)
                status,hdrs=r.status,dict(r.headers.items())
        except urllib.error.HTTPError as e:
            body=e.read(self.s.max_response_bytes+1); status,hdrs=e.code,dict(e.headers.items()) if e.headers else {}
        except Exception as e:
            raise EndpointError(redact(f"{type(e).__name__}: {e}",secrets)) from e
        if len(body)>self.s.max_response_bytes: body=body[:self.s.max_response_bytes]
        resp=Response(status,{k.lower():v for k,v in hdrs.items()},body.decode("utf-8","replace"),
                      time.time()-t0,rid,method,url,getattr(profile,"name","anonymous"),probe_id,query_hash(q) if q else "")
        self.records.append({"id":rid,"method":method,"endpoint":url,"status":status,"profile":resp.profile,
                             "probe":probe_id,"query_hash":resp.qhash,"duration":round(resp.duration,4),"bytes":len(body)})
        return resp
    def graphql(self,url,query,variables=None,profile=None,probe_id="",method="POST",extensions=None,headers=None):
        if method=="GET":
            qs=urllib.parse.urlencode({"query":query,**( {"variables":json.dumps(variables)} if variables else {})})
            return self.request(url+("?" if "?" not in url else "&")+qs,method="GET",profile=profile,probe_id=probe_id,headers=headers)
        payload={"query":query}
        if variables: payload["variables"]=variables
        if extensions: payload["extensions"]=extensions
        return self.request(url,payload=payload,profile=profile,probe_id=probe_id,headers=headers)
    def preflight(self,url,profile=None):
        """Fix v1.2 bug: unreachable/invalid => EndpointError, no false findings."""
        self.check_scope(url)
        r=self.graphql(url,"{__typename}",profile=profile,probe_id="preflight")
        j=r.json
        if j is None or not isinstance(j,(dict,list)):
            raise EndpointError(f"endpoint did not return GraphQL JSON (HTTP {r.status})")
        if isinstance(j,dict) and "data" not in j and "errors" not in j:
            raise EndpointError(f"endpoint response is not GraphQL (HTTP {r.status}): {r.excerpt()[:200]}")
        return r
