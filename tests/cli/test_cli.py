from gqlprobe.cli.main import main


def test_version(capsys): assert main(["version"])==0; assert "2.0.0" in capsys.readouterr().out
def test_probes_list(capsys): assert main(["probes","list"])==0; assert "GQ-019" in capsys.readouterr().out
def test_doctor(): assert main(["doctor"])==0
def test_analyze(capsys): assert main(["analyze","complexity","{ me { id friends { id } } }"])==0
def test_lab_list(capsys): assert main(["lab","list"])==0; assert "federation" in capsys.readouterr().out
def test_unreachable_exit():
    assert main(["scan","http://127.0.0.1:44999/graphql","--quiet"])!=0
def test_unknown_probe_rejected():
    assert main(["scan","http://127.0.0.1:4000/graphql","--probe","GQ-999"])==2
