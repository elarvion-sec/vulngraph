# VulnGraph CLI reference
gqlprobe scan|quick|deep|ci|authz|discover|fingerprint <url> [--lab-profile alice|bob|admin]
 [--profile NAME] [--config f.toml] [--authorized] [--probe GQ-001,GQ-009] [--skip-probe ...]
 [--format txt|json|md|html|sarif|junit] [-o file] [--max-requests N] [--timeout S] [--severity High]
gqlprobe probes list|run; doctor; version; update-check; interactive
gqlprobe schema discover|snapshot <url> --output f.json; schema analyze|map --file schema.graphql --format json|dot|md|html
gqlprobe schema diff|compare --old a.json --new b.json; baseline create|compare
gqlprobe analyze complexity|operations '<query>'; lab list|start <config> --port N
gqlprobe report --input report.json --format md
Exit: 0 clean 1 findings 2 usage/scope 3 endpoint 4 internal.
