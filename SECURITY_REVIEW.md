# Security review
Scope enforced every request; external requires --authorized + allowed_hosts. Redirects never
auto-followed (no cross-origin secret forwarding). TLS verify default on. Request budget,
response size cap, timeouts. Secrets from env only, redacted, report secret-scan gate.
Mutations: allow-listed ping only, never retried. Rate-limit probe last, bounded.
No credential stuffing/DoS/destructive payloads. Lab synthetic data only.
