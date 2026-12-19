from __future__ import annotations

import html
import json
import re

from graphql import (
    build_client_schema,
    build_schema,
    get_introspection_query,
    is_enum_type,
    is_input_object_type,
    is_interface_type,
    is_list_type,
    is_non_null_type,
    is_object_type,
    is_union_type,
)

SENSITIVE=re.compile(r'(?i)password|secret|token|api.?key|ssn|credit|salary|internal|admin|role|permission|tenant|private|hash')
ADMIN=re.compile(r'(?i)admin|role|permission|grant|revoke|manage|settings')
def unwrap(t):
    while is_list_type(t) or is_non_null_type(t): t=t.of_type
    return t
def type_str(t):
    if is_non_null_type(t): return type_str(t.of_type)+"!"
    if is_list_type(t): return f"[{type_str(t.of_type)}]"
    return t.name
def load_schema(sdl=None,introspection=None):
    if sdl: return build_schema(sdl)
    if introspection:
        data=introspection.get("data",introspection)
        return build_client_schema(data)
    raise ValueError("no schema source")
def summarize(schema):
    types={}
    for name,t in sorted(schema.type_map.items()):
        if name.startswith("__"): continue
        kind=("object" if is_object_type(t) else "input" if is_input_object_type(t) else
              "interface" if is_interface_type(t) else "union" if is_union_type(t) else
              "enum" if is_enum_type(t) else "scalar")
        entry={"kind":kind,"fields":{}}
        if is_object_type(t) or is_interface_type(t):
            for fname,f in t.fields.items():
                entry["fields"][fname]={"type":type_str(f.type),
                    "args":{a:type_str(av.type) for a,av in f.args.items()},
                    "deprecated":bool(getattr(f,"deprecation_reason",None)),
                    "sensitive_name":bool(SENSITIVE.search(fname)),
                    "admin_name":bool(ADMIN.search(fname)),
                    "list":is_list_type(unwrap_list(f.type)),
                    "pagination_args":[a for a in f.args if a in ("first","limit","offset","after","cursor","page","pageSize")]}
        if is_input_object_type(t):
            entry["fields"]={fname:{"type":type_str(f.type),"sensitive_name":bool(SENSITIVE.search(fname))}
                             for fname,f in t.fields.items()}
        if is_union_type(t): entry["possible_types"]=[x.name for x in t.types]
        if is_enum_type(t): entry["values"]=list(t.values.keys())
        types[name]=entry
    return {"query":schema.query_type.name if schema.query_type else None,
            "mutation":schema.mutation_type.name if schema.mutation_type else None,
            "subscription":schema.subscription_type.name if schema.subscription_type else None,
            "types":types,
            "sensitive_fields":[f"{tn}.{fn}" for tn,t in types.items() for fn,f in t["fields"].items() if f.get("sensitive_name")],
            "admin_fields":[f"{tn}.{fn}" for tn,t in types.items() for fn,f in t["fields"].items() if f.get("admin_name")],
            "unbounded_lists":[f"{tn}.{fn}" for tn,t in types.items() for fn,f in t["fields"].items() if f.get("list") and not f.get("pagination_args")]}
def unwrap_list(t):
    while is_non_null_type(t): t=t.of_type
    return t
def relationships(schema):
    edges=[]
    for name,t in schema.type_map.items():
        if name.startswith("__") or not (is_object_type(t) or is_interface_type(t)): continue
        for fname,f in t.fields.items():
            target=unwrap(f.type)
            if is_object_type(target) or is_interface_type(target) or is_union_type(target):
                edges.append({"from":name,"field":fname,"to":target.name,"type":type_str(f.type)})
    return edges
def export_map(schema,fmt="json"):
    s=summarize(schema); edges=relationships(schema)
    if fmt=="json": return json.dumps({"summary":s,"edges":edges},indent=2)
    if fmt=="dot":
        lines=["digraph schema {"," rankdir=LR;"]
        for e in edges: lines.append(f' "{e["from"]}" -> "{e["to"]}" [label="{e["field"]}"];')
        return "\n".join(lines+["}"])
    if fmt=="md":
        out=[f"# Schema map\nQuery: {s['query']} Mutation: {s['mutation']} Subscription: {s['subscription']}\n"]
        for e in edges: out.append(f"- {e['from']}.{e['field']} → {e['to']} ({e['type']})")
        out.append("\nSensitive-named (heuristic, not proof): "+", ".join(s["sensitive_fields"]))
        return "\n".join(out)
    if fmt=="html":
        rows="".join(f"<tr><td>{html.escape(e['from'])}</td><td>{html.escape(e['field'])}</td><td>{html.escape(e['to'])}</td></tr>" for e in edges)
        return f"<!doctype html><title>GQLProbe schema map</title><style>body{{font-family:system-ui;background:#111;color:#eee}}td{{padding:4px 10px}}</style><h1>Schema map</h1><table>{rows}</table><p>Sensitive-named heuristic: {html.escape(', '.join(s['sensitive_fields']))}</p>"
    raise ValueError(fmt)
def diff_summaries(old,new):
    changes=[]
    ot,nt=old["types"],new["types"]
    for t in sorted(set(nt)-set(ot)): changes.append({"change":"type_added","path":t,"dangerous":bool(SENSITIVE.search(t))})
    for t in sorted(set(ot)-set(nt)): changes.append({"change":"type_removed","path":t,"breaking":True})
    for t in sorted(set(ot)&set(nt)):
        of,nf=ot[t]["fields"],nt[t]["fields"]
        for f in sorted(set(nf)-set(of)):
            changes.append({"change":"field_added","path":f"{t}.{f}","dangerous":bool(SENSITIVE.search(f) or ADMIN.search(f))})
        for f in sorted(set(of)-set(nf)): changes.append({"change":"field_removed","path":f"{t}.{f}","breaking":True})
        for f in sorted(set(of)&set(nf)):
            if of[f].get("type")!=nf[f].get("type"):
                changes.append({"change":"field_type_changed","path":f"{t}.{f}","from":of[f].get("type"),"to":nf[f].get("type"),"breaking":True})
            oa,na=set(of[f].get("args",{})),set(nf[f].get("args",{}))
            for a in sorted(na-oa):
                req=nf[f]["args"][a].endswith("!")
                changes.append({"change":"argument_added","path":f"{t}.{f}({a})","breaking":req})
    return changes
def templates(schema):
    out={}
    for root_name,root in (("query",schema.query_type),("mutation",schema.mutation_type),("subscription",schema.subscription_type)):
        if not root: continue
        for fname,f in root.fields.items():
            args=", ".join(f"{a}: ${a}" for a in f.args)
            target=unwrap(f.type)
            sel=" { __typename }" if (is_object_type(target) or is_interface_type(target)) else ""
            prefix="" if root_name=="query" else root_name+" "
            out[f"{root_name}.{fname}"]=f"{prefix}{{ {fname}({args}){sel} }}" if args else f"{prefix}{{ {fname}{sel} }}"
    return out
INTROSPECTION_QUERY=get_introspection_query(descriptions=True)
