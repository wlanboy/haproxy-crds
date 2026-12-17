from haproxy_crds.config import load_instance, tokenize
from haproxy_crds.units import duration, k8s_name, parse_time_ms


def test_tokenize_quotes_comments_and_regex():
    assert tokenize('stats auth "${U}:${P}"  # Kommentar') == ["stats", "auth", "${U}:${P}"]
    assert tokenize(r"acl x path_reg ^/api\.v1") == ["acl", "x", "path_reg", r"^/api\.v1"]
    assert tokenize(r"http-request set-header X a\ b") == ["http-request", "set-header", "X", "a b"]
    assert tokenize("   ") == []


def test_sections_inherit_last_defaults(tmp_path):
    d = tmp_path / "lb"
    d.mkdir()
    (d / "haproxy.cfg").write_text("defaults\n  timeout server 5s\nfrontend f\n  bind :80\n")
    (d / "backends.cfg").write_text("defaults\n  timeout server 9s\nbackend b\n  server s 1.2.3.4:80\n")
    inst = load_instance(d)
    assert [f.name for f in inst.files] == ["haproxy.cfg", "backends.cfg"]
    fe = inst.by_kind("frontend")[0]
    be = inst.backend("b")
    assert be is not None
    fe_timeout = fe.last("timeout", "server")
    be_timeout = be.last("timeout", "server")
    assert fe_timeout is not None and fe_timeout.args == ["server", "5s"]
    assert be_timeout is not None and be_timeout.args == ["server", "9s"]


def test_units():
    assert parse_time_ms("30s") == 30_000
    assert parse_time_ms("500") == 500
    assert parse_time_ms("2m") == 120_000
    assert duration(30_000) == "30s"
    assert duration(1500) == "1500ms"
    assert k8s_name("Shop", "gitea_backend") == "shop-gitea-backend"
