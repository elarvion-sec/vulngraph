from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from pathlib import Path

from .. import __version__
from ..config.settings import Profile, Settings
from ..core.models import PROBES, Severity, Status
from ..graphql.astutil import analyze_operation
from ..lab.server import CONFIGS, Lab
from ..probes.engine import Scanner
from ..reporting.reporters import render
from ..schema.intelligence import (
    INTROSPECTION_QUERY,
    diff_summaries,
    export_map,
    load_schema,
    summarize,
    templates,
)
from ..transport.http import BudgetError, EndpointError, ScopeError, Transport

EXIT_CLEAN=0; EXIT_FINDINGS=1; EXIT_USAGE=2; EXIT_ENDPOINT=3; EXIT_INTERNAL=4
def _settings(args):
    s=Settings.load(getattr(args,"config",None))
    if getattr(args,"authorized",False): s.authorized=True
    if getattr(args,"max_requests",None): s.max_requests=args.max_requests
    if getattr(args,"timeout",None): s.timeout=args.timeout
    if getattr(args,"proxy",None): s.proxy=args.proxy
    # lab convenience profiles (synthetic, only when --lab-profile used)
    if getattr(args,"lab_profile",None):
        os.environ.setdefault("GQLPROBE_LAB_TOKEN",f"lab-token-{args.lab_profile}")
        s.profiles["lab"]=Profile("lab",token_env="GQLPROBE_LAB_TOKEN")
    return s
def _scan(args,mode="standard"):
    s=_settings(args)
    if s.safety_profile=="passive":
        print("passive profile: analyze supplied schema/report only; no active scan"); return EXIT_CLEAN
    t=Transport(s)
    prof_name="lab" if getattr(args,"lab_profile",None) else getattr(args,"profile","anonymous")
    _sel=args.probe.split(",") if getattr(args,"probe",None) else None
    if _sel and any(x not in PROBES for x in _sel):
        print(f"ERROR: unknown probe(s) {[x for x in _sel if x not in PROBES]}; run 'gqlprobe probes list'",file=sys.stderr); return EXIT_USAGE
    scanner=Scanner(t,s,args.url,auth_profile=s.profile(prof_name),
        selected=args.probe.split(",") if getattr(args,"probe",None) else None,
        skip=args.skip_probe.split(",") if getattr(args,"skip_probe",None) else None,profile_mode=mode)
    try:
        findings=scanner.run()
    except (EndpointError,ScopeError,BudgetError) as e:
        print(f"ERROR: {e}",file=sys.stderr); return EXIT_ENDPOINT if isinstance(e,EndpointError) else EXIT_USAGE
    fmt=getattr(args,"format","txt") or "txt"
    secrets=s.profile(prof_name).secrets()
    out=render(findings,fmt,args.url,scanner.matrix,t.records,secrets)
    if getattr(args,"output",None):
        p=Path(args.output); 
        if ".." in p.parts: print("ERROR: output path traversal refused",file=sys.stderr); return EXIT_USAGE
        p.parent.mkdir(parents=True,exist_ok=True); p.write_text(out); print(f"report written: {p}")
    if not getattr(args,"quiet",False): print(out)
    threshold=getattr(args,"severity",None)
    bad=[f for f in findings if f.status in (Status.CONFIRMED,Status.LIKELY)]
    if threshold:
        order=["Informational","Low","Medium","High","Critical"]
        bad=[f for f in bad if order.index(f.severity.value)>=order.index(threshold)]
    return EXIT_FINDINGS if bad else EXIT_CLEAN
def _doctor(args):
    print(f"GQLProbe {__version__} doctor")
    print(f"Python {platform.python_version()} ({platform.system()})")
    try:
        import graphql; print(f"graphql-core OK ({getattr(graphql,'__version__','installed')})")
    except Exception as e: print(f"graphql-core MISSING: {e} — pip install -e . in venv"); return EXIT_INTERNAL
    lab=Lab("hardened"); url=lab.start()
    try:
        s=Settings(); t=Transport(s); t.preflight(url); print(f"lab OK at {url}")
    finally: lab.stop()
    print("TLS verification: on by default; reports: txt/json/md/html/sarif/junit")
    return EXIT_CLEAN
def _lab(args):
    if args.action=="list": print("\n".join(CONFIGS)); return EXIT_CLEAN
    lab=Lab(args.config,port=args.port); url=lab.start()
    print(f"GQLProbe lab '{args.config}' at {url}")
    print("Lab-only synthetic tokens: lab-token-alice / lab-token-bob / lab-token-admin (never production)")
    print("Ctrl+C to stop")
    try:
        import time
        while True: time.sleep(3600)
    except KeyboardInterrupt: lab.stop()
    return EXIT_CLEAN
def _schema(args):
    if args.action in ("discover","snapshot"):
        s=_settings(args); t=Transport(s)
        prof=s.profile("lab" if getattr(args,"lab_profile",None) else "anonymous")
        try: r=t.graphql(args.url,INTROSPECTION_QUERY,profile=prof,probe_id="schema")
        except Exception as e: print(f"ERROR {e}",file=sys.stderr); return EXIT_ENDPOINT
        if not (r.json and (r.json.get("data") or {}).get("__schema")):
            print("introspection did not return schema",file=sys.stderr); return EXIT_ENDPOINT
        schema=load_schema(introspection=r.json); summary=summarize(schema)
        out=json.dumps(summary,indent=2)
        if getattr(args,"output",None): Path(args.output).write_text(out); print(args.output)
        else: print(out)
        return EXIT_CLEAN
    if args.action in ("analyze","map"):
        sdl=Path(args.file).read_text() if args.file.endswith(".graphql") or args.file.endswith(".sdl") else None
        intro=None if sdl else json.loads(Path(args.file).read_text())
        schema=load_schema(sdl=sdl,introspection=intro)
        print(export_map(schema,args.format if args.action=="map" else "md"))
        if args.action=="analyze": print(json.dumps(templates(schema),indent=2))
        return EXIT_CLEAN
    if args.action in ("diff","compare"):
        old=json.loads(Path(args.old).read_text()); new=json.loads(Path(args.new).read_text())
        # accept summary or introspection
        def norm(x): return x if "types" in x and isinstance(x["types"],dict) else summarize(load_schema(introspection=x))
        print(json.dumps(diff_summaries(norm(old),norm(new)),indent=2)); return EXIT_CLEAN
    return EXIT_USAGE
def _interactive(args):
    print("GQLPROBE — GRAPHQL SECURITY INTELLIGENCE\n[01] Scan lab vulnerable [02] Scan lab hardened [03] Probes [04] Doctor [00] Exit")
    choice=input("> ").strip()
    if choice in ("1","01","2","02"):
        lab=Lab("vulnerable" if choice in ("1","01") else "hardened"); url=lab.start()
        try:
            ns=argparse.Namespace(url=url,config=None,authorized=False,max_requests=300,timeout=10,proxy=None,
                lab_profile="alice",profile="anonymous",probe=None,skip_probe=None,format="txt",output=None,quiet=False,severity=None)
            return _scan(ns)
        finally: lab.stop()
    if choice in ("3","03"):
        for p in PROBES.values(): print(p.id,p.name); return EXIT_CLEAN
    if choice in ("4","04"): return _doctor(args)
    return EXIT_CLEAN
def build_parser():
    p=argparse.ArgumentParser(prog="gqlprobe",description="GQLProbe 2.0 GraphQL security intelligence CLI (authorized testing only)")
    p.add_argument("--version",action="version",version=f"GQLProbe {__version__}")
    sub=p.add_subparsers(dest="cmd")
    def scan_args(sp):
        sp.add_argument("url"); sp.add_argument("--config"); sp.add_argument("--authorized",action="store_true",help="acknowledge written authorization + scope for external target")
        sp.add_argument("--profile",default="anonymous"); sp.add_argument("--lab-profile",choices=["alice","bob","admin"])
        sp.add_argument("--probe"); sp.add_argument("--skip-probe"); sp.add_argument("--format",default="txt",choices=["txt","json","md","html","sarif","junit"])
        sp.add_argument("--output","-o"); sp.add_argument("--timeout",type=float); sp.add_argument("--max-requests",type=int)
        sp.add_argument("--proxy"); sp.add_argument("--severity",choices=["Low","Medium","High","Critical"])
        sp.add_argument("--quiet",action="store_true"); sp.add_argument("--verbose",action="store_true"); sp.add_argument("--no-color",action="store_true")
        sp.add_argument("--jobs",type=int,default=1); sp.add_argument("--baseline"); sp.add_argument("--diff"); sp.add_argument("--scope-file")
    sp=sub.add_parser("scan"); scan_args(sp); sp.add_argument("mode",nargs="?",default="standard",choices=["quick","standard","deep","ci","authorization","lab"]) if False else None
    for name in ("quick","deep","ci"):
        sp=sub.add_parser(name); scan_args(sp)
    sub.add_parser("doctor"); sub.add_parser("version"); sub.add_parser("update-check"); sub.add_parser("interactive")
    sp=sub.add_parser("probes"); sp.add_argument("action",choices=["list","run"]); sp.add_argument("url",nargs="?"); scan_args(sp) if False else None
    sp.add_argument("--probe"); sp.add_argument("--lab-profile",choices=["alice","bob","admin"]); sp.add_argument("--config")
    sp.add_argument("--authorized",action="store_true"); sp.add_argument("--format",default="txt"); sp.add_argument("--output")
    sp.add_argument("--max-requests",type=int); sp.add_argument("--timeout",type=float); sp.add_argument("--proxy")
    sp.add_argument("--profile",default="anonymous"); sp.add_argument("--skip-probe"); sp.add_argument("--quiet",action="store_true"); sp.add_argument("--severity")
    sp=sub.add_parser("lab"); sp.add_argument("action",choices=["list","start","status","stop"]); sp.add_argument("config",nargs="?",default="vulnerable",choices=list(CONFIGS)); sp.add_argument("--port",type=int,default=4000)
    sp=sub.add_parser("schema"); sp.add_argument("action",choices=["discover","analyze","map","snapshot","diff","compare"])
    sp.add_argument("url",nargs="?"); sp.add_argument("--file"); sp.add_argument("--old"); sp.add_argument("--new")
    sp.add_argument("--format",default="json",choices=["json","dot","md","html"]); sp.add_argument("--output"); sp.add_argument("--config")
    sp.add_argument("--lab-profile",choices=["alice","bob","admin"]); sp.add_argument("--authorized",action="store_true")
    sp.add_argument("--max-requests",type=int); sp.add_argument("--timeout",type=float); sp.add_argument("--proxy")
    sp=sub.add_parser("analyze"); sp.add_argument("action",choices=["complexity","operations"]); sp.add_argument("query")
    sp=sub.add_parser("authz"); scan_args(sp)
    sp=sub.add_parser("authorization"); sp.add_argument("action",choices=["matrix"]); scan_args(sp)
    sp=sub.add_parser("discover"); scan_args(sp)
    sp=sub.add_parser("fingerprint"); scan_args(sp)
    sp=sub.add_parser("baseline"); sp.add_argument("action",choices=["create","compare"]); sp.add_argument("--old"); sp.add_argument("--new")
    sp=sub.add_parser("report"); sp.add_argument("--input",required=True); sp.add_argument("--format",default="md",choices=["txt","json","md","html","sarif","junit"]); sp.add_argument("--output")
    return p
def main(argv=None):
    parser=build_parser(); args=parser.parse_args(argv)
    if not args.cmd: return _interactive(args)
    if args.cmd=="version": print(f"GQLProbe {__version__}"); return EXIT_CLEAN
    if args.cmd=="update-check": print("update-check: no network check performed (offline-safe); check your release source manually"); return EXIT_CLEAN
    if args.cmd=="doctor": return _doctor(args)
    if args.cmd=="interactive": return _interactive(args)
    if args.cmd=="lab":
        if args.action in ("status","stop"): print("lab runs in foreground via 'lab start'; stop with Ctrl+C"); return EXIT_CLEAN
        return _lab(args)
    if args.cmd=="probes":
        if args.action=="list":
            for pr in PROBES.values(): print(f"{pr.id}  {pr.name}  [{pr.category}/{pr.safety}] {pr.description}")
            return EXIT_CLEAN
        return _scan(args)
    if args.cmd in ("scan","quick","deep","ci","authz","discover","fingerprint"): return _scan(args,mode=args.cmd)
    if args.cmd=="authorization": return _scan(args,mode="authorization")
    if args.cmd=="schema":
        if args.action in ("analyze","map") and not args.file and args.url: args.file=args.url
        return _schema(args)
    if args.cmd=="analyze": print(json.dumps(analyze_operation(args.query),indent=2)); return EXIT_CLEAN
    if args.cmd=="baseline":
        if args.old and args.new:
            old=json.loads(Path(args.old).read_text()); new=json.loads(Path(args.new).read_text())
            print(json.dumps(diff_summaries(old,new),indent=2)); return EXIT_CLEAN
        print("baseline create: use 'schema snapshot <url> --output baseline.json'"); return EXIT_CLEAN
    if args.cmd=="report":
        data=json.loads(Path(args.input).read_text())
        from ..core.models import Finding
        findings=[]
        for f in data.get("findings",[]):
            f=dict(f); f["severity"]=Severity(f["severity"]); f["status"]=Status(f["status"]); findings.append(Finding(**f))
        out=render(findings,args.format,data.get("endpoint",""),data.get("authorization_matrix"))
        if args.output: Path(args.output).write_text(out)
        print(out); return EXIT_CLEAN
    parser.print_help(); return EXIT_USAGE
if __name__=="__main__": raise SystemExit(main())
