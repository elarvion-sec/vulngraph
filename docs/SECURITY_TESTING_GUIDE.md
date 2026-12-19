# VulnGraph security testing guide
Written authorization + scope first. Start passive/schema, then safe-active, authz with
approved test identities/records, transport, federation only in scope. Verify findings
manually, fix, rescan, baseline diff in CI. Never credential-stuff, dump data, or DoS.
