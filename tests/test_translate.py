from conftest import by_kind

BASE = """
defaults
    mode http
    timeout connect 5s
    timeout server 30s
"""


def test_host_map_and_default(run):
    cfg = (
        BASE
        + """
frontend fe
    bind *:8080
    http-request set-var(txn.host) req.hdr(host),field(1,:),lower
    use_backend %[var(txn.host),map(/etc/haproxy/hosts.map,web)]
    default_backend web
backend web
    server w1 web:80
backend api
    server a1 10.0.0.1:8080 weight 2
    server a2 10.0.0.2:8080 weight 1
"""
    )
    ctx = run(cfg, hosts_map="api.example.com api\n# Kommentar\n")
    vs = {v["spec"]["hosts"][0]: v for v in by_kind(ctx, "VirtualService")}
    assert set(vs) == {"api.example.com", "*"}
    assert vs["api.example.com"]["spec"]["http"][0]["route"][0]["destination"]["host"] == "api.lb.haproxy.internal"
    assert vs["*"]["spec"]["http"][0]["route"][0]["destination"]["host"] == "web.lb.haproxy.internal"

    (gw,) = by_kind(ctx, "Gateway")
    assert gw["spec"]["servers"][0]["port"]["number"] == 80
    assert gw["spec"]["servers"][0]["hosts"] == ["*"]

    se = {s["metadata"]["name"]: s for s in by_kind(ctx, "ServiceEntry")}
    api = se["lb-api"]["spec"]
    assert api["resolution"] == "STATIC"
    assert [e["weight"] for e in api["endpoints"]] == [2, 1]
    assert se["lb-web"]["spec"]["resolution"] == "DNS"


def test_route_order_and_matches(run):
    cfg = (
        BASE
        + """
frontend fe
    bind :80
    acl shop hdr(host) -i shop.example.com
    acl api path_beg /api/
    use_backend api if shop api
    default_backend web
backend web
    server w1 web:80
backend api
    server a1 api:80
"""
    )
    ctx = run(cfg)
    vs = {v["spec"]["hosts"][0]: v for v in by_kind(ctx, "VirtualService")}
    routes = vs["shop.example.com"]["spec"]["http"]
    assert routes[0]["match"] == [{"uri": {"prefix": "/api/"}}]
    assert "match" not in routes[1]
    assert routes[1]["name"] == "web"
    assert len(vs["*"]["spec"]["http"]) == 1


def test_backend_policies(run):
    cfg = (
        BASE
        + """
    retries 2
    option httpchk
frontend fe
    bind :443 ssl crt /certs/site.pem
    bind :80
    http-request redirect scheme https unless { ssl_fc }
    default_backend web
backend web
    balance leastconn
    default-server check inter 5s fall 2 rise 3
    server w1 web1:8443 ssl verify none
    server w2 web2:8443 ssl verify none
    server w3 web3:8443 backup
"""
    )
    ctx = run(cfg)
    (dr,) = by_kind(ctx, "DestinationRule")
    tp = dr["spec"]["trafficPolicy"]
    assert tp["loadBalancer"] == {"simple": "LEAST_REQUEST"}
    assert tp["connectionPool"]["tcp"]["connectTimeout"] == "5s"
    assert tp["outlierDetection"] == {
        "consecutive5xxErrors": 2,
        "interval": "5s",
        "baseEjectionTime": "15s",
        "maxEjectionPercent": 100,
    }
    assert tp["tls"] == {"mode": "SIMPLE", "insecureSkipVerify": True}

    (se,) = by_kind(ctx, "ServiceEntry")
    assert [e["address"] for e in se["spec"]["endpoints"]] == ["web1", "web2"]

    (gw,) = by_kind(ctx, "Gateway")
    servers = {s["port"]["number"]: s for s in gw["spec"]["servers"]}
    assert servers[80]["tls"] == {"httpsRedirect": True}
    assert servers[443]["tls"]["credentialName"] == "lb-site"

    (vs,) = by_kind(ctx, "VirtualService")
    route = vs["spec"]["http"][0]
    assert route["timeout"] == "30s"
    assert route["retries"] == {"attempts": 2, "retryOn": "connect-failure,refused-stream"}

    messages = [e.message for e in ctx.report.entries if e.level == "error"]
    assert any("backup" in m for m in messages)
    assert any(e.level == "todo" and "lb-site" in e.message for e in ctx.report.entries)


def test_unsupported_rule_is_reported_and_skipped(run):
    cfg = (
        BASE
        + """
frontend fe
    bind :80
    acl internal src 10.0.0.0/8
    use_backend admin if internal
    http-request deny if { path_beg /admin }
    default_backend web
backend web
    server w1 web:80
backend admin
    server a1 admin:80
"""
    )
    ctx = run(cfg)
    hosts = [s["spec"]["hosts"][0] for s in by_kind(ctx, "ServiceEntry")]
    assert hosts == ["web.lb.haproxy.internal"]
    errors = [e.message for e in ctx.report.entries if e.level == "error"]
    assert any("use_backend admin" in m for m in errors)
    assert any("http-request deny" in m for m in errors)


def test_stats_frontend_and_tcp_are_skipped(run):
    cfg = (
        BASE
        + """
frontend stats
    bind :8404
    stats enable
frontend db
    mode tcp
    bind :5432
    default_backend pg
backend pg
    mode tcp
    server p1 pg:5432
"""
    )
    ctx = run(cfg)
    assert by_kind(ctx, "Gateway") == []
    assert any("TCP" in e.message for e in ctx.report.entries if e.level == "error")


def test_listen_section(run):
    cfg = (
        BASE
        + """
listen app
    bind :80
    server a1 app:8080
"""
    )
    ctx = run(cfg)
    (vs,) = by_kind(ctx, "VirtualService")
    assert vs["spec"]["http"][0]["route"][0]["destination"]["host"] == "app.lb.haproxy.internal"
    assert not [e for e in ctx.report.entries if e.level == "error"]
