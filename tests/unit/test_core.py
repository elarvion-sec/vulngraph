import json

import pytest

from gqlprobe.authorization.matrix import build_matrix, mass_assignment_candidates
from gqlprobe.core.models import PROBES, Finding, Severity, Status, score
from gqlprobe.core.redaction import redact, scan_secrets
from gqlprobe.fingerprint.engine import fingerprint
from gqlprobe.graphql.astutil import analyze_operation, operation_type
from gqlprobe.reporting.reporters import render
from gqlprobe.schema.intelligence import (
    diff_summaries,
    export_map,
    load_schema,
    summarize,
    templates,
)

SDL="""
type Query { me: User user(id: ID!): User users(first: Int): [User!]! node(id: ID!): User }
type Mutation { updateProfile(input: UpdateInput): User ping: String }
type Subscription { userEvents(userId: ID): String }
type User { id: ID! name: String email: String passwordHash: String friends: [User!] organization: Org }
type Org { id: ID members: [User!] }
input UpdateInput { name: String role: String isAdmin: Boolean tenantId: ID }
union SearchResult = User | Org
interface Node { id: ID! }
enum Role { USER ADMIN }
scalar DateTime
"""
def test_probes_preserved():
    for i in range(1,20): assert f"GQ-{i:03d}" in PROBES
    assert len(PROBES)>=30
def test_redact():
    assert "secret123" not in redact("Authorization: Bearer secret123",["secret123"])
    assert scan_secrets("token abcdefgh",["abcdefgh"])
def test_ast_fragments_alias_directives():
    s=analyze_operation("query { a: me { ...F } } fragment F on User { id friends { id } }")
    assert s["aliases"]==1 and s["fragments"]==1 and s["max_depth"]>=3
    assert operation_type("mutation { ping }")=="mutation"
def test_ast_inline_and_variables():
    s=analyze_operation("query($id:ID!){ user(id:$id){ ... on User { id } } }")
    assert s["fields"]>=2
def test_schema_summary():
    sch=load_schema(sdl=SDL); s=summarize(sch)
    assert s["query"]=="Query" and "User.passwordHash" in s["sensitive_fields"]
    assert "UpdateInput.role" in mass_assignment_candidates(s)
    assert templates(sch)
@pytest.mark.parametrize("fmt",["json","dot","md","html"])
def test_schema_export(fmt): assert export_map(load_schema(sdl=SDL),fmt)
def test_schema_diff():
    a=summarize(load_schema(sdl=SDL)); b=summarize(load_schema(sdl=SDL.replace("ping: String","ping: String adminReset: String")))
    changes=diff_summaries(a,b); assert any(c["change"]=="field_added" for c in changes)
def test_matrix(): assert build_matrix([{"identity":"a","resource":"r","expected":"Deny","observed":"Allow"}])[0]["result"]=="FAIL"
def test_fingerprint_unknown(): assert fingerprint({},"{}")["engine"]=="unknown"
def test_fingerprint_lab(): assert "graphql-core" in fingerprint({"x-graphql-engine":"graphql-core-lab"},"")["engine"]
def _finding(): return Finding("GQ-001","t","c",Severity.HIGH,Status.CONFIRMED,evidence="e token=abc12345")
@pytest.mark.parametrize("fmt",["txt","json","md","html","sarif","junit"])
def test_reports(fmt):
    out=render([_finding()],fmt,"http://127.0.0.1/graphql",secrets=["abc12345"])
    assert "abc12345" not in out
    if fmt=="json": json.loads(out)
    if fmt=="sarif": assert json.loads(out)["version"]=="2.1.0"
def test_score_info_not_deduct():
    f=Finding("GQ-014","GET","t",Severity.INFO,Status.INFORMATIONAL)
    assert score([f])["score"]==100
