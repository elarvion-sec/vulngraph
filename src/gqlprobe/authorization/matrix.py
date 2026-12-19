import re

SENSITIVE_INPUT=re.compile(r'(?i)^(role|isAdmin|isOwner|permissions|tenantId|organizationId|accountStatus|verified|approved|accessLevel)$')
def mass_assignment_candidates(schema_summary):
    out=[]
    for tname,t in schema_summary["types"].items():
        if t["kind"]!="input": continue
        for fname in t["fields"]:
            if SENSITIVE_INPUT.match(fname): out.append(f"{tname}.{fname}")
    return out
def build_matrix(rows):
    """rows: dicts identity/resource/expected/observed"""
    for r in rows: r["result"]="PASS" if r["expected"]==r["observed"] else "FAIL"
    return rows
def matrix_markdown(rows):
    lines=["| Identity | Resource | Expected | Observed | Result |","|---|---|---|---|---|"]
    for r in rows: lines.append(f"| {r['identity']} | {r['resource']} | {r['expected']} | {r['observed']} | {r['result']} |")
    return "\n".join(lines)
