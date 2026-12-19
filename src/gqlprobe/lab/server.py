"""Synthetic GraphQL lab. Real graphql-core execution; config toggles model misconfigurations.
All data synthetic. Lab credentials are clearly lab-only."""
from __future__ import annotations

import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from graphql import (
    GraphQLBoolean,
    GraphQLError,
    GraphQLField,
    GraphQLID,
    GraphQLInputField,
    GraphQLInputObjectType,
    GraphQLInt,
    GraphQLList,
    GraphQLObjectType,
    GraphQLSchema,
    GraphQLString,
    NoSchemaIntrospectionCustomRule,
    graphql_sync,
    parse,
    specified_rules,
)
from graphql.language import FieldNode
from graphql.validation import ValidationRule

USERS={"1":{"id":"1","name":"Alice Lab","email":"alice@lab.invalid","role":"user","tenantId":"org-a","passwordHash":"lab-hash-alice","internalNotes":"alice private"},
"2":{"id":"2","name":"Bob Lab","email":"bob@lab.invalid","role":"user","tenantId":"org-b","passwordHash":"lab-hash-bob","internalNotes":"bob private"},
"3":{"id":"3","name":"Admin Lab","email":"admin@lab.invalid","role":"admin","tenantId":"org-a","passwordHash":"lab-hash-admin","internalNotes":"admin private"}}
TOKENS={"lab-token-alice":"1","lab-token-bob":"2","lab-token-admin":"3"}
CONFIGS={
 "vulnerable":dict(introspection=True,suggestions=True,depth=100,aliases=1000,batch=1000,auth=False,bola=True,field_auth=False,admin_auth=False,tenant=False,get_mutation=True,cors_wildcard_creds=True,cache_public=True,debug=True,rate=False,upload_auth=False,apq_register=True,federation_auth=False,pagination_cap=10000,cookie_samesite=""),
 "hardened":dict(introspection=False,suggestions=False,depth=5,aliases=10,batch=0,auth=True,bola=False,field_auth=True,admin_auth=True,tenant=True,get_mutation=False,cors_wildcard_creds=False,cache_public=False,debug=False,rate=True,upload_auth=True,apq_register=False,federation_auth=True,pagination_cap=50,cookie_samesite="Strict"),
 "partial":dict(introspection=False,suggestions=True,depth=10,aliases=20,batch=10,auth=True,bola=False,field_auth=True,admin_auth=True,tenant=True,get_mutation=False,cors_wildcard_creds=False,cache_public=False,debug=False,rate=False,upload_auth=True,apq_register=False,federation_auth=True,pagination_cap=100,cookie_samesite="Lax"),
 "authorization":dict(introspection=True,suggestions=True,depth=10,aliases=20,batch=10,auth=True,bola=True,field_auth=False,admin_auth=False,tenant=False,get_mutation=False,cors_wildcard_creds=False,cache_public=False,debug=False,rate=False,upload_auth=True,apq_register=False,federation_auth=False,pagination_cap=100,cookie_samesite="Lax"),
 "federation":dict(introspection=True,suggestions=True,depth=10,aliases=20,batch=10,auth=True,bola=False,field_auth=True,admin_auth=True,tenant=True,get_mutation=False,cors_wildcard_creds=False,cache_public=False,debug=False,rate=False,upload_auth=True,apq_register=False,federation_auth=False,pagination_cap=100,cookie_samesite="Lax"),
}
def _limit_rule(cfg):
    class LimitRule(ValidationRule):
        def enter_field(self,node,*a):
            pass
    return LimitRule
def make_schema(cfg):
    def ctx_user(info): return info.context.get("user")
    def deny(info):
        if cfg["auth"] and not ctx_user(info): raise GraphQLError("Unauthorized",extensions={"code":"UNAUTHENTICATED"})
    User=GraphQLObjectType("User",lambda:{
      "id":GraphQLField(GraphQLID),"name":GraphQLField(GraphQLString),"email":GraphQLField(GraphQLString,resolve=lambda u,i: u["email"] if not cfg["field_auth"] or (ctx_user(i) and (ctx_user(i)["id"]==u["id"] or ctx_user(i)["role"]=="admin")) else None),
      "role":GraphQLField(GraphQLString),"tenantId":GraphQLField(GraphQLString),
      "passwordHash":GraphQLField(GraphQLString,resolve=lambda u,i: u["passwordHash"] if not cfg["field_auth"] or (ctx_user(i) and ctx_user(i)["role"]=="admin") else (_ for _ in ()).throw(GraphQLError("Forbidden",extensions={"code":"FORBIDDEN"}))),
      "internalNotes":GraphQLField(GraphQLString,resolve=lambda u,i: u["internalNotes"] if not cfg["field_auth"] or (ctx_user(i) and (ctx_user(i)["id"]==u["id"] or ctx_user(i)["role"]=="admin")) else (_ for _ in ()).throw(GraphQLError("Forbidden",extensions={"code":"FORBIDDEN"}))),
      "organization":GraphQLField(Org,resolve=lambda u,i:{"id":u["tenantId"],"name":u["tenantId"]}),
      "friends":GraphQLField(GraphQLList(User),resolve=lambda u,i:[x for x in USERS.values() if x["id"]!=u["id"]][:1]),
    })
    Org=GraphQLObjectType("Organization",{"id":GraphQLField(GraphQLID),"name":GraphQLField(GraphQLString),
      "members":GraphQLField(GraphQLList(User),resolve=lambda o,i:[u for u in USERS.values() if u["tenantId"]==o["id"]])})
    Project=GraphQLObjectType("Project",{"id":GraphQLField(GraphQLID),"name":GraphQLField(GraphQLString),"tenantId":GraphQLField(GraphQLString)})
    def get_user(info,uid):
        deny(info); u=USERS.get(str(uid))
        if not u: return None
        me=ctx_user(info)
        if cfg["auth"] and not cfg["bola"] and me and me["role"]!="admin" and me["id"]!=u["id"]:
            raise GraphQLError("Forbidden",extensions={"code":"FORBIDDEN"})
        if cfg["tenant"] and me and me["role"]!="admin" and me["tenantId"]!=u["tenantId"]:
            raise GraphQLError("Forbidden tenant",extensions={"code":"FORBIDDEN"})
        return u
    Query=GraphQLObjectType("Query",{
      "me":GraphQLField(User,resolve=lambda r,i:(deny(i),ctx_user(i))[1]),
      "user":GraphQLField(User,args={"id":GraphQLID},resolve=lambda r,i,id=None:get_user(i,id)),
      "users":GraphQLField(GraphQLList(User),args={"first":GraphQLInt},
        resolve=lambda r,i,first=None:(deny(i),list(USERS.values())[:min(first or 10,cfg["pagination_cap"])])[1]),
      "adminUsers":GraphQLField(GraphQLList(User),resolve=lambda r,i: list(USERS.values()) if (not cfg["admin_auth"] or (ctx_user(i) and ctx_user(i)["role"]=="admin")) else (_ for _ in ()).throw(GraphQLError("Forbidden",extensions={"code":"FORBIDDEN"}))),
      "organization":GraphQLField(Org,args={"id":GraphQLID},resolve=lambda r,i,id=None:(deny(i),{"id":id,"name":id})[1]),
      "project":GraphQLField(Project,args={"id":GraphQLID},resolve=lambda r,i,id=None:(deny(i),{"id":id,"name":"Lab Project","tenantId":"org-a"})[1]),
      "node":GraphQLField(User,args={"id":GraphQLID},resolve=lambda r,i,id=None:get_user(i,id)),
      "search":GraphQLField(GraphQLString,args={"q":GraphQLString},resolve=lambda r,i,q="": (_ for _ in ()).throw(GraphQLError("SQL syntax error near '"+str(q)+"' at /srv/app/db.py:42")) if "'" in str(q) and cfg["debug"] else f"results for {q}"),
      "_service":GraphQLField(GraphQLString,resolve=lambda r,i:"type Query { me: User user(id: ID): User } # federation sdl (lab)"),
      "_entities":GraphQLField(GraphQLList(User),args={"id":GraphQLID},
        resolve=lambda r,i,id=None: [USERS[str(id)]] if (not cfg["federation_auth"] or (ctx_user(i) and (ctx_user(i)["id"]==str(id) or ctx_user(i)["role"]=="admin"))) else (_ for _ in ()).throw(GraphQLError("Forbidden",extensions={"code":"FORBIDDEN"}))),
    })
    UpdateInput=GraphQLInputObjectType("UpdateProfileInput",{
      "name":GraphQLInputField(GraphQLString),"role":GraphQLInputField(GraphQLString),
      "isAdmin":GraphQLInputField(GraphQLBoolean),"tenantId":GraphQLInputField(GraphQLString)})
    Mutation=GraphQLObjectType("Mutation",{
      "ping":GraphQLField(GraphQLString,resolve=lambda r,i:(deny(i),"pong")[1]),
      "updateProfile":GraphQLField(User,args={"input":UpdateInput},resolve=lambda r,i,input=None:(deny(i),ctx_user(i) or USERS["1"])[1]),
      "uploadFile":GraphQLField(GraphQLString,args={"name":GraphQLString},
        resolve=lambda r,i,name="x": ( (_ for _ in ()).throw(GraphQLError("Unauthorized")) if cfg["upload_auth"] and not ctx_user(i) else f"uploaded {name}")),
    })
    Sub=GraphQLObjectType("Subscription",{"userEvents":GraphQLField(GraphQLString,args={"userId":GraphQLID})})
    return GraphQLSchema(query=Query,mutation=Mutation,subscription=Sub)
def depth_alias_check(query,cfg):
    try: doc=parse(query)
    except Exception: return None
    aliases=0; maxd=0
    def rec(sel,d):
        nonlocal aliases,maxd
        if not sel: return
        for s in sel.selections:
            if isinstance(s,FieldNode):
                if s.alias: aliases+=1
                maxd=max(maxd,d); rec(s.selection_set,d+1)
            elif getattr(s,"selection_set",None): rec(s.selection_set,d)
    for d in doc.definitions:
        if getattr(d,"selection_set",None): rec(d.selection_set,1)
    if maxd>cfg["depth"]: return f"Query depth {maxd} exceeds maximum {cfg['depth']}"
    if aliases>cfg["aliases"]: return f"Alias count {aliases} exceeds maximum {cfg['aliases']}"
    return None
class Lab:
    def __init__(self,config="vulnerable",port=0):
        self.name=config; self.cfg=dict(CONFIGS[config]); self.schema=make_schema(self.cfg)
        self.apq={}; self.count=0; self.port=port; self.server=None
    def execute(self,payload,user,method="POST"):
        if isinstance(payload,list):
            if self.cfg["batch"]==0: return 400,{"errors":[{"message":"Batching disabled"}]}
            if len(payload)>self.cfg["batch"]: return 400,{"errors":[{"message":"Batch too large"}]}
            return 200,[self.execute(p,user,method)[1] for p in payload]
        query=payload.get("query",""); ext=payload.get("extensions") or {}
        pq=(ext.get("persistedQuery") or {})
        if pq.get("sha256Hash") and not query:
            if pq["sha256Hash"] in self.apq: query=self.apq[pq["sha256Hash"]]
            else: return 200,{"errors":[{"message":"PersistedQueryNotFound","extensions":{"code":"PERSISTED_QUERY_NOT_FOUND"}}]}
        if pq.get("sha256Hash") and query and self.cfg["apq_register"]: self.apq[pq["sha256Hash"]]=query
        if method=="GET" and re.search(r'^\s*mutation\b',query) and not self.cfg["get_mutation"]:
            return 405,{"errors":[{"message":"Mutations not allowed over GET"}]}
        err=depth_alias_check(query,self.cfg)
        if err: return 400,{"errors":[{"message":err,"extensions":{"code":"COMPLEXITY_LIMIT"}}]}
        rules=list(specified_rules)
        if not self.cfg["introspection"]: rules.append(NoSchemaIntrospectionCustomRule)
        result=graphql_sync(self.schema,query,variable_values=payload.get("variables"),
                            context_value={"user":user},rules=rules,hide_suggestions=not self.cfg['suggestions'])
        out={}
        if result.data is not None: out["data"]=result.data
        if result.errors:
            msgs=[]
            for e in result.errors:
                m=e.message
                if not self.cfg["suggestions"]: m=re.sub(r'\s*Did you mean[^?]*\?','',m)
                msgs.append({"message":m,"extensions":getattr(e,"extensions",None) or {}})
            out["errors"]=msgs
        return 200,out
    def handler(self):
        lab=self
        class H(BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def _user(self):
                auth=self.headers.get("Authorization","")
                tok=auth.replace("Bearer ","").strip()
                uid=TOKENS.get(tok); return USERS.get(uid) if uid else None
            def _send(self,status,obj,extra=None):
                body=json.dumps(obj).encode(); self.send_response(status)
                self.send_header("Content-Type","application/graphql-response+json")
                cfg=lab.cfg
                if cfg["cors_wildcard_creds"]:
                    self.send_header("Access-Control-Allow-Origin","*"); self.send_header("Access-Control-Allow-Credentials","true")
                else:
                    origin=self.headers.get("Origin")
                    if origin=="https://app.lab.invalid": self.send_header("Access-Control-Allow-Origin",origin)
                    self.send_header("Vary","Origin, Authorization")
                self.send_header("Cache-Control","public, max-age=60" if cfg["cache_public"] else "private, no-store")
                self.send_header("Set-Cookie","lab_session=synthetic; Path=/; HttpOnly"+(f"; SameSite={cfg['cookie_samesite']}" if cfg["cookie_samesite"] else ""))
                self.send_header("X-GraphQL-Engine","graphql-core-lab")
                for k,v in (extra or {}).items(): self.send_header(k,v)
                self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
            def do_OPTIONS(self):
                self.send_response(204); self.send_header("Access-Control-Allow-Methods","POST, GET")
                self.send_header("Access-Control-Allow-Headers","Content-Type, Authorization")
                if lab.cfg["cors_wildcard_creds"]:
                    self.send_header("Access-Control-Allow-Origin","*"); self.send_header("Access-Control-Allow-Credentials","true")
                self.end_headers()
            def do_GET(self):
                u=urllib.parse.urlparse(self.path); q=urllib.parse.parse_qs(u.query)
                if u.path in ("/graphiql","/playground","/graphql") and "query" not in q:
                    if lab.cfg["debug"]:
                        body=b"<html><title>GraphiQL</title>GraphiQL lab IDE</html>"
                        self.send_response(200); self.send_header("Content-Type","text/html")
                        self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body); return
                    self._send(404,{"errors":[{"message":"not found"}]}); return
                if "query" in q:
                    status,obj=lab.execute({"query":q["query"][0]},self._user(),method="GET"); self._send(status,obj); return
                self._send(404,{"errors":[{"message":"not found"}]})
            def do_POST(self):
                lab.count+=1
                if lab.cfg["rate"] and lab.count>200:
                    self._send(429,{"errors":[{"message":"Too many requests"}]}); return
                length=int(self.headers.get("Content-Length",0))
                raw=self.rfile.read(length) if length else b""
                ctype=self.headers.get("Content-Type","")
                if "multipart/form-data" in ctype:
                    # inert upload test: extract operations if present
                    m=re.search(rb'\{.*\}',raw,re.DOTALL)
                    payload={"query":'mutation { uploadFile(name:"lab-test.txt") }'}
                    status,obj=lab.execute(payload,self._user()); self._send(status,obj); return
                try: payload=json.loads(raw or b"{}")
                except Exception: self._send(400,{"errors":[{"message":"invalid JSON"}]}); return
                status,obj=lab.execute(payload,self._user()); self._send(status,obj)
        return H
    def start(self):
        self.server=ThreadingHTTPServer(("127.0.0.1",self.port),self.handler())
        self.port=self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        return f"http://127.0.0.1:{self.port}/graphql"
    def stop(self):
        if self.server: self.server.shutdown(); self.server.server_close()
