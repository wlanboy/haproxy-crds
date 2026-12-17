import yaml
from conftest import EXAMPLES

from haproxy_crds.cli import main


def test_examples_only_one(tmp_path, capsys):
    assert main([str(EXAMPLES), "--only", "monitoring", "--out", str(tmp_path)]) == 0
    assert (tmp_path / "monitoring" / "REPORT.md").exists()
    assert not (tmp_path / "shop").exists()
    docs = list(yaml.safe_load_all((tmp_path / "monitoring" / "40-virtualservices.yaml").read_text()))
    assert len(docs) == 24
    assert "kubectl apply -f" in capsys.readouterr().out


def test_unknown_instance(tmp_path, capsys):
    assert main([str(EXAMPLES), "--only", "gibtsnicht", "--out", str(tmp_path)]) == 2
    assert "unbekannte Instanz" in capsys.readouterr().err


def test_conflicting_hosts_between_instances(tmp_path):
    for name in ("a", "b"):
        d = tmp_path / "cfg" / name
        d.mkdir(parents=True)
        (d / "haproxy.cfg").write_text(
            "defaults\n mode http\nfrontend f\n bind :80\n default_backend w\nbackend w\n server s web:80\n"
        )
    assert main([str(tmp_path / "cfg"), "--out", str(tmp_path / "out")]) == 0
    report = (tmp_path / "out" / "a" / "REPORT.md").read_text()
    assert "auch von anderen Instanzen" in report
