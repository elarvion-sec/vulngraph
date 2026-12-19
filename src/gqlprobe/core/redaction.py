import re

PATTERNS=[(re.compile(r'(?i)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s"\']+'),r'\1[REDACTED]'),
(re.compile(r'(?i)((?:api[_-]?key|token|password|secret|cookie|session)\s*[:=]\s*)[^\s"\',}]+'),r'\1[REDACTED]'),
(re.compile(r'\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),'[REDACTED-JWT]')]
def redact(text, secrets=()):
    if text is None: return ""
    out=str(text)
    for s in secrets:
        if s and len(str(s))>=4: out=out.replace(str(s),"[REDACTED]")
    for pat,repl in PATTERNS: out=pat.sub(repl,out)
    return out
def scan_secrets(text, secrets=()):
    hits=[]
    for s in secrets:
        if s and len(str(s))>=4 and str(s) in text: hits.append("known-secret-present")
    if re.search(r'\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b',text): hits.append("jwt-like")
    return hits
