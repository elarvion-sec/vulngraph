import html
import json
from xml.sax.saxutils import escape as xesc

from ..core.models import Status, score
from ..core.redaction import redact, scan_secrets


def payload(findings,endpoint="",matrix=None,records=None):
    return {"tool":"GQLProbe","version":"2.0.0","endpoint":endpoint,"score":score(findings),
            "findings":[f.to_dict() for f in findings],"authorization_matrix":matrix or [],
            "requests":records or [],"migration_note":"v1.2 IDs GQ-001..019 preserved; semantics corrected: GET/subscription/APQ/upload/batching support alone = informational, rate-limit small sample = inconclusive."}
def render(findings,fmt,endpoint="",matrix=None,records=None,secrets=()):
    p=payload(findings,endpoint,matrix,records)
    if fmt=="json": out=json.dumps(p,indent=2)
    elif fmt in ("txt","md"):
        s=p["score"]; lines=[f"GQLProbe 2.0 report — {endpoint}",f"Score {s['score']}/100 {s['grade']} confirmed={s['confirmed']} likely={s['likely']} potential={s['potential']} info={s['informational']} inconclusive={s['inconclusive']}",""]
        for f in findings:
            lines += [f"[{f.id}] {f.title} — {f.severity.value} / {f.status.value} (confidence {f.confidence})",
                      f"  Evidence: {f.evidence}",f"  Fix: {f.remediation}"]
        if matrix:
            lines+=["","Authorization matrix:"]
            for r in matrix: lines.append(f"  {r['identity']} -> {r['resource']}: expected {r['expected']}, observed {r['observed']} [{r['result']}]")
        out="\n".join(lines)
    elif fmt=="html":
        rows="".join(f"<tr><td>{f.id}</td><td>{html.escape(f.title)}</td><td>{f.severity.value}</td><td>{f.status.value}</td><td>{html.escape(f.evidence)}</td></tr>" for f in findings)
        out=f"<!doctype html><title>GQLProbe 2.0</title><style>body{{font-family:system-ui;background:#14100e;color:#f5e9e2}}td,th{{padding:6px;border-bottom:1px solid #443}}</style><h1>GQLProbe 2.0 — {html.escape(endpoint)}</h1><p>Score {p['score']['score']}/100 {p['score']['grade']}</p><table><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Status</th><th>Evidence</th></tr>{rows}</table>"
    elif fmt=="sarif":
        results=[]
        for f in findings:
            if f.status in (Status.CONFIRMED,Status.LIKELY,Status.POTENTIAL):
                results.append({"ruleId":f.id,"level":"error" if f.severity.value in ("Critical","High") else "warning",
                    "message":{"text":f"{f.title}: {f.evidence}"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":endpoint or "graphql"}}}]})
        out=json.dumps({"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
          "runs":[{"tool":{"driver":{"name":"GQLProbe","version":"2.0.0","rules":[{"id":f.id,"name":f.title} for f in findings]}},"results":results}]},indent=2)
    elif fmt=="junit":
        cases=[]
        for f in findings:
            fail=f.status in (Status.CONFIRMED,Status.LIKELY)
            cases.append(f'<testcase classname="gqlprobe" name="{f.id} {xesc(f.title)}">'+(f'<failure message="{xesc(f.severity.value)}">{xesc(f.evidence)}</failure>' if fail else "")+"</testcase>")
        fails=sum(1 for f in findings if f.status in (Status.CONFIRMED,Status.LIKELY))
        out=f'<?xml version="1.0"?><testsuite name="gqlprobe" tests="{len(findings)}" failures="{fails}">'+"".join(cases)+"</testsuite>"
    else: raise ValueError(fmt)
    out=redact(out,secrets)
    hits=scan_secrets(out,secrets)
    if hits: raise ValueError(f"secret scan failed in report: {hits}")
    return out
