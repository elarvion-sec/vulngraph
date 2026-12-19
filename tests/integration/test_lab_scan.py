import os

import pytest

from gqlprobe.config.settings import Profile, Settings
from gqlprobe.core.models import Status
from gqlprobe.lab.server import Lab
from gqlprobe.probes.engine import Scanner
from gqlprobe.transport.http import EndpointError, ScopeError, Transport


def scan(cfg):
    lab=Lab(cfg); url=lab.start()
    try:
        s=Settings(); os.environ["GQL_T"]="lab-token-alice"; s.profiles["lab"]=Profile("lab",token_env="GQL_T")
        sc=Scanner(Transport(s),s,url,auth_profile=s.profile("lab")); return sc.run(), sc
    finally: lab.stop()
def confirmed(f): return {x.id for x in f if x.status in (Status.CONFIRMED,Status.LIKELY)}
def test_vulnerable_many():
    f,_=scan("vulnerable"); c=confirmed(f)
    assert {"GQ-001","GQ-008","GQ-009","GQ-014","GQ-023","GQ-028"} <= c
def test_hardened_clean():
    f,_=scan("hardened"); assert confirmed(f)==set()
def test_partial_suggestions_only_major():
    f,_=scan("partial"); assert "GQ-010" in confirmed(f); assert "GQ-009" not in confirmed(f)
def test_authorization_lab():
    f,_=scan("authorization"); assert {"GQ-009","GQ-020","GQ-021"} <= confirmed(f)
def test_federation_lab():
    f,_=scan("federation"); assert "GQ-028" in confirmed(f)
def test_unreachable_no_false_findings():
    s=Settings(); sc=Scanner(Transport(s),s,"http://127.0.0.1:44999/graphql")
    with pytest.raises(EndpointError): sc.run()
    assert sc.findings==[]
def test_invalid_url():
    s=Settings(); t=Transport(s)
    with pytest.raises((ScopeError,EndpointError)): t.preflight("not-a-url")
def test_external_scope_blocked():
    s=Settings(); t=Transport(s)
    with pytest.raises(ScopeError): t.check_scope("https://example.com/graphql")
def test_rate_limit_inconclusive_not_vuln():
    f,_=scan("hardened")
    rl=[x for x in f if x.id=="GQ-016"][0]; assert rl.status==Status.INCONCLUSIVE
def test_get_alone_not_vuln_hardened():
    f,_=scan("hardened")
    g=[x for x in f if x.id=="GQ-014"][0]; assert g.status==Status.INFORMATIONAL
