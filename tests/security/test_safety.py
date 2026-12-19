import pytest

from gqlprobe.config.settings import Settings
from gqlprobe.transport.http import BudgetError, ScopeError, Transport


def test_budget():
    s=Settings(max_requests=0); t=Transport(s)
    with pytest.raises(BudgetError): t.request("http://127.0.0.1:9/graphql",payload={"query":"{__typename}"})
def test_scope_port():
    s=Settings(allowed_ports=[4000]); t=Transport(s)
    with pytest.raises(ScopeError): t.check_scope("http://127.0.0.1:9999/graphql")
def test_tls_default(): assert Settings().verify_tls is True
def test_no_mutation_retry_design():
    import inspect

    from gqlprobe.transport import http
    assert "retry" not in inspect.getsource(http.Transport.request).lower()
