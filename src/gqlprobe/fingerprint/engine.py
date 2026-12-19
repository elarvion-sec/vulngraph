def fingerprint(headers, body_text):
    h={k.lower():v.lower() for k,v in headers.items()}; b=(body_text or "").lower()
    candidates=[]
    def add(name,score,ev): candidates.append({"engine":name,"confidence":round(min(score,0.95),2),"evidence":ev})
    if "apollo" in str(h) or "apollo" in b: add("Apollo Server",0.8,"apollo marker in headers/body")
    if "hasura" in str(h) or "hasura" in b: add("Hasura",0.8,"hasura marker")
    if "graphql-core" in str(h): add("graphql-core (Python)",0.85,"X-GraphQL-Engine header")
    if "strawberry" in b: add("Strawberry",0.6,"strawberry marker")
    if "graphene" in b: add("Graphene",0.6,"graphene marker")
    if "hot chocolate" in b: add("Hot Chocolate",0.6,"hot chocolate marker")
    if "extensions" in b and "code" in b: add("GraphQL.js-family / Apollo-like",0.4,"extensions.code error shape")
    if not candidates: return {"engine":"unknown","confidence":0.0,"evidence":"insufficient evidence","alternatives":[]}
    candidates.sort(key=lambda x:-x["confidence"])
    return {**candidates[0],"alternatives":candidates[1:],"note":"family only; no exact version/CVE claim"}
