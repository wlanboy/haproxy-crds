"""HAProxy-Backend -> ServiceEntry + DestinationRule (+ Timeout/Retries für die Route)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .config import Line, Section
from .coverage import report_rest
from .model import API, BackendTarget, Context
from .units import duration, k8s_name, parse_time_ms

# Server-Parameter mit Argument. Alle anderen gelten als Schalter ohne Argument.
_SERVER_ARGS = {
    "weight",
    "inter",
    "fastinter",
    "downinter",
    "fall",
    "rise",
    "maxconn",
    "minconn",
    "maxqueue",
    "port",
    "addr",
    "cookie",
    "sni",
    "verify",
    "ca-file",
    "crt",
    "crl-file",
    "resolvers",
    "init-addr",
    "alpn",
    "check-alpn",
    "proto",
    "slowstart",
    "on-error",
    "on-marked-down",
    "on-marked-up",
    "observe",
    "check-sni",
    "ssl-min-ver",
    "ssl-max-ver",
    "id",
    "source",
    "track",
    "ws",
    "pool-max-conn",
    "pool-purge-delay",
    "pool-low-conn",
    "error-limit",
    "resolve-prefer",
    "resolve-net",
    "namespace",
    "verifyhost",
    "ciphers",
    "ciphersuites",
    "agent-check",
    "agent-port",
    "agent-inter",
    "agent-addr",
    "agent-send",
    "health-check-proto",
    "max-reuse",
    "tcp-ut",
    "log-proto",
    "redir",
    "curves",
    "sigalgs",
    "set-proxy-v2-tlv-fmt",
    "hash-key",
    "guid",
    "check-proto",
    "shard",
    "idle-ping",
}

# HAProxy retry-on -> Istio retryOn
_RETRY_ON = {
    "conn-failure": ["connect-failure", "refused-stream"],
    "empty-response": ["reset"],
    "junk-response": ["reset"],
    "response-timeout": ["reset"],
    "0rtt-rejected": [],
    "all-retryable-errors": ["connect-failure", "refused-stream", "reset", "5xx"],
}

# Ziel-Header, die Envoy ohnehin setzt
_AUTO_HEADERS = {"x-forwarded-proto", "x-forwarded-for", "x-request-id"}


@dataclass
class Server:
    name: str
    address: str
    port: int | None
    params: dict[str, str] = field(default_factory=dict)
    line: Line | None = None

    @property
    def weight(self) -> int:
        try:
            return int(self.params.get("weight", "1"))
        except ValueError:
            return 1

    @property
    def checked(self) -> bool:
        return "check" in self.params and "no-check" not in self.params


def parse_server_params(tokens: list[str]) -> dict[str, str]:
    params: dict[str, str] = {}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in _SERVER_ARGS and i + 1 < len(tokens):
            params[tok] = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("no-") and tok[3:] in params:
            # z. B. no-check hebt check aus default-server auf
            params.pop(tok[3:], None)
        params[tok] = ""
        i += 1
    return params


def split_address(addr: str) -> tuple[str, int | None]:
    for prefix in ("ipv4@", "ipv6@", "fd@"):
        addr = addr.removeprefix(prefix)
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port.isdigit() else None
    if addr.count(":") == 1:
        host, port = addr.split(":")
        return host, int(port) if port.isdigit() else None
    return addr, None


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def default_server_params(section: Section) -> dict[str, str]:
    params: dict[str, str] = {}
    chain = []
    s: Section | None = section
    while s is not None:
        chain.append(s)
        s = s.defaults
    for sec in reversed(chain):
        for line in sec.find("default-server"):
            params.update(parse_server_params(line.args))
    return params


def parse_servers(section: Section, ctx: Context, handled: set[int]) -> list[Server]:
    base = default_server_params(section)
    servers = []
    for line in section.find("default-server"):
        handled.add(id(line))
    for line in section.find("server"):
        handled.add(id(line))
        if len(line.args) < 2:
            ctx.report.error(f"{section.label} ({line.where})", f"`{line.text()}`: Adresse fehlt")
            continue
        name, addr = line.args[0], line.args[1]
        params = dict(base)
        for key, value in parse_server_params(line.args[2:]).items():
            if key.startswith("no-"):
                params.pop(key[3:], None)
            params[key] = value
        if addr.startswith(("unix@", "abns@", "/")):
            ctx.report.error(
                f"{section.label} ({line.where})",
                f"Server {name}: Unix-Socket {addr} ist aus dem Cluster nicht erreichbar",
            )
            continue
        host, port = split_address(addr)
        servers.append(Server(name=name, address=host, port=port, params=params, line=line))
    return servers


def effective_mode(section: Section) -> str:
    line = section.last("mode")
    return line.args[0] if line and line.args else "tcp"


def translate_backend(section: Section, ctx: Context, handled: set[int] | None = None) -> BackendTarget | None:
    """Erzeugt ServiceEntry und DestinationRule. Gibt None zurück, wenn das Backend nicht übersetzbar ist.

    Bei listen-Sektionen übergibt das Routing seine handled-Menge und meldet den Rest selbst.
    """
    opts, report, inst = ctx.options, ctx.report, ctx.instance
    where = section.label
    own = handled is None
    handled = set() if handled is None else handled
    for line in section.find("mode"):
        handled.add(id(line))

    if effective_mode(section) != "http":
        report.error(
            where,
            "Backend läuft nicht im HTTP-Modus, TCP-Backends werden nicht übersetzt",
        )
        if own:
            report_rest(report, section, handled)
        return None

    servers = parse_servers(section, ctx, handled)
    active = []
    for s in servers:
        sw = f"{where} ({s.line.where if s.line else ''})"
        if "disabled" in s.params:
            report.info(sw, f"Server {s.name} ist disabled und entfällt")
        elif "backup" in s.params:
            report.error(
                sw,
                f"Server {s.name} ist backup-Server. Istio kennt keine Backup-Server, er entfällt",
            )
        elif s.weight == 0:
            report.info(sw, f"Server {s.name} hat weight 0 und entfällt")
        else:
            active.append(s)
    if not active:
        report.error(where, "keine aktiven Server, Backend wird nicht übersetzt")
        if own:
            report_rest(report, section, handled)
        return None

    # Endpunkte, doppelte Adressen zusammenfassen
    endpoints: dict[tuple[str, int], int] = {}
    for s in active:
        port = s.port
        if port is None:
            port = opts.http_port
            report.warn(
                where,
                f"Server {s.name} hat keinen Port (HAProxy nutzt den Zielport des Clients), verwendet {port}",
            )
        key = (s.address, port)
        endpoints[key] = endpoints.get(key, 0) + s.weight
    if len(endpoints) < len(active):
        report.info(
            where,
            f"{len(active)} Server auf {len(endpoints)} unterschiedliche Adressen zusammengefasst, Gewichte addiert",
        )

    name = k8s_name(inst.name, section.name)
    host = f"{k8s_name(section.name)}.{k8s_name(inst.name)}.{opts.host_suffix}"
    se_port = next(iter(endpoints))[1]
    weights = set(endpoints.values())
    ep_list = []
    for (address, port), weight in endpoints.items():
        ep: dict = {"address": address, "ports": {"http": port}}
        if len(weights) > 1:
            ep["weight"] = weight
        ep_list.append(ep)
    all_ip = all(is_ip(a) for a, _ in endpoints)
    for address, _ in endpoints:
        if "${" in address:
            report.todo(
                where,
                f"Server-Adresse {address} enthält eine Umgebungsvariable, im YAML ersetzen",
            )

    desc = section.last("description", inherit=False)
    if desc:
        handled.add(id(desc))
    extra = {"backend": section.name}
    if desc:
        extra["description"] = " ".join(desc.args)
    ctx.resources.append(
        {
            "apiVersion": API,
            "kind": "ServiceEntry",
            "metadata": ctx.metadata(name, **extra),
            "spec": {
                "hosts": [host],
                "location": "MESH_EXTERNAL",
                "resolution": "STATIC" if all_ip else "DNS",
                "ports": [{"number": se_port, "name": "http", "protocol": "HTTP"}],
                "endpoints": ep_list,
            },
        }
    )

    policy: dict = {}
    lb = _load_balancer(section, ctx, handled)
    if lb:
        policy["loadBalancer"] = lb
    connect = section.last("timeout", "connect")
    if connect:
        handled.add(id(connect))
        ms = parse_time_ms(connect.args[1]) if len(connect.args) > 1 else None
        if ms:
            policy["connectionPool"] = {"tcp": {"connectTimeout": duration(ms)}}
    outlier = _outlier(section, active, ctx, handled)
    if outlier:
        policy["outlierDetection"] = outlier
    tls = _tls(section, active, ctx)
    if tls:
        policy["tls"] = tls
    ctx.resources.append(
        {
            "apiVersion": API,
            "kind": "DestinationRule",
            "metadata": ctx.metadata(name, backend=section.name),
            "spec": {"host": host, "trafficPolicy": policy} if policy else {"host": host},
        }
    )

    target = BackendTarget(name=section.name, host=host, port=se_port)
    server_timeout = section.last("timeout", "server")
    if server_timeout:
        handled.add(id(server_timeout))
        ms = parse_time_ms(server_timeout.args[1]) if len(server_timeout.args) > 1 else None
        if ms:
            target.timeout = duration(ms)
            report.warn(
                where,
                f"timeout server {server_timeout.args[1]} wird Gesamt-Timeout der Route "
                "(HAProxy misst Inaktivität, Istio die ganze Antwort; lange Downloads/Streams prüfen)",
            )
    target.retries = _retries(section, handled)
    _header_actions(section, target, ctx, handled)
    if own:
        report_rest(report, section, handled)
    return target


def _load_balancer(section: Section, ctx: Context, handled: set[int]) -> dict | None:
    where = section.label
    cookie = section.last("cookie")
    balance = section.last("balance")
    if cookie:
        handled.add(id(cookie))
        if balance is not None:
            handled.add(id(balance))
            ctx.report.warn(
                where, f"balance {' '.join(balance.args)} entfällt, die Cookie-Persistenz bestimmt das Ziel"
            )
        args = cookie.args
        ttl = "0s"
        if "maxlife" in args and args.index("maxlife") + 1 < len(args):
            ms = parse_time_ms(args[args.index("maxlife") + 1])
            ttl = duration(ms) if ms else ttl
        ctx.report.warn(
            where,
            f"Sticky Sessions per Cookie {args[0]} als Consistent Hash übersetzt. "
            "Ändert sich die Server-Liste, wandern einige Sessions auf andere Server",
        )
        return {"consistentHash": {"httpCookie": {"name": args[0], "path": "/", "ttl": ttl}}}

    if balance is None:
        return {"simple": "ROUND_ROBIN"}
    handled.add(id(balance))
    algo = balance.args[0] if balance.args else "roundrobin"
    if algo in ("roundrobin", "static-rr"):
        return {"simple": "ROUND_ROBIN"}
    if algo == "leastconn":
        ctx.report.warn(
            where,
            "balance leastconn als LEAST_REQUEST übersetzt (Envoy zählt offene Requests statt Verbindungen)",
        )
        return {"simple": "LEAST_REQUEST"}
    if algo == "random":
        return {"simple": "RANDOM"}
    if algo == "first":
        ctx.report.warn(where, "balance first hat kein Gegenstück, ROUND_ROBIN verwendet")
        return {"simple": "ROUND_ROBIN"}
    if algo == "source":
        return {"consistentHash": {"useSourceIp": True}}
    if algo == "url_param" and len(balance.args) > 1:
        return {"consistentHash": {"httpQueryParameterName": balance.args[1]}}
    if algo.startswith("hdr(") and algo.endswith(")"):
        return {"consistentHash": {"httpHeaderName": algo[4:-1]}}
    ctx.report.error(
        where,
        f"balance {' '.join(balance.args)} hat kein Gegenstück, ROUND_ROBIN verwendet",
    )
    return {"simple": "ROUND_ROBIN"}


def _outlier(section: Section, servers: list[Server], ctx: Context, handled: set[int]) -> dict | None:
    where = section.label
    checked = [s for s in servers if s.checked]
    httpchk = section.option("httpchk")
    for line in section.find("option", "httpchk") + section.find("http-check"):
        handled.add(id(line))
    if not checked:
        return None
    if len(checked) < len(servers):
        ctx.report.warn(where, "nur ein Teil der Server hat check, Outlier Detection gilt für alle")

    def values(s: Server) -> tuple[int, int, int]:
        inter = parse_time_ms(s.params.get("inter", "2s")) or 2000
        fall = int(s.params.get("fall", "3"))
        rise = int(s.params.get("rise", "2"))
        return inter, fall, rise

    combos = {values(s) for s in checked}
    inter, fall, rise = values(checked[0])
    if len(combos) > 1:
        ctx.report.warn(
            where,
            f"Server haben unterschiedliche inter/fall/rise, Werte von {checked[0].name} verwendet",
        )

    outlier: dict = {}
    if httpchk:
        outlier["consecutive5xxErrors"] = fall
    else:
        outlier["consecutiveGatewayErrors"] = fall
    outlier["interval"] = duration(inter)
    outlier["baseEjectionTime"] = duration(max(inter * rise, 1000))
    outlier["maxEjectionPercent"] = 100

    if httpchk:
        chk = section.last("option", "httpchk")
        check_lines = [chk.text()] if chk and len(chk.args) > 1 else []
        check_lines += [ln.text() for ln in _http_check_lines(section)]
        detail = f" ({'; '.join(check_lines)})" if check_lines else ""
        what = f"aktiver HTTP-Check{detail} wird passive Outlier Detection: der Check-Pfad wird nicht mehr abgefragt"
    else:
        what = "aktiver TCP-Check wird passive Outlier Detection"
    ctx.report.warn(where, f"{what}. Envoy nimmt einen Server erst nach {fall} Fehlern echter Requests heraus")
    return outlier


def _http_check_lines(section: Section) -> list[Line]:
    s: Section | None = section
    while s is not None:
        lines = s.find("http-check")
        if lines:
            return lines
        s = s.defaults
    return []


def _tls(section: Section, servers: list[Server], ctx: Context) -> dict | None:
    where = section.label
    ssl = [s for s in servers if "ssl" in s.params]
    if not ssl:
        return None
    if len(ssl) < len(servers):
        ctx.report.error(
            where,
            "nur ein Teil der Server nutzt ssl, Istio kann TLS nur für das ganze Backend einschalten",
        )
    first = ssl[0].params
    tls: dict = {"mode": "SIMPLE"}
    if first.get("verify") == "none":
        tls["insecureSkipVerify"] = True
    sni = first.get("sni", "")
    if sni.startswith("str(") and sni.endswith(")"):
        tls["sni"] = sni[4:-1]
    elif sni:
        ctx.report.warn(where, f"sni {sni} ist dynamisch, Istio setzt keinen festen SNI")
    if "ca-file" in first:
        ctx.report.todo(
            where,
            f"CA {first['ca-file']} als Secret anlegen und in tls.credentialName der DestinationRule eintragen",
        )
    if "crt" in first:
        ctx.report.todo(
            where,
            f"Client-Zertifikat {first['crt']}: Modus MUTUAL mit credentialName nachtragen",
        )
    return tls


def _retries(section: Section, handled: set[int]) -> dict:
    line = section.last("retries")
    attempts = 3
    if line:
        handled.add(id(line))
        if line.args and line.args[0].isdigit():
            attempts = int(line.args[0])
    if attempts == 0:
        return {"attempts": 0}
    retry_on = section.last("retry-on")
    conditions: list[str] = []
    if retry_on:
        handled.add(id(retry_on))
        for kw in retry_on.args:
            if kw == "none":
                return {"attempts": 0}
            if kw.isdigit():
                conditions.append(kw)
            else:
                conditions.extend(_RETRY_ON.get(kw, []))
    else:
        conditions = _RETRY_ON["conn-failure"]
    unique = list(dict.fromkeys(conditions)) or _RETRY_ON["conn-failure"]
    return {"attempts": attempts, "retryOn": ",".join(unique)}


def header_action(line: Line) -> tuple[str, str, str | None] | None:
    """'http-request set-header X v' -> ('set', 'X', 'v'). None, wenn keine einfache Header-Aktion."""
    if len(line.tokens) < 3 or line.tokens[1] not in (
        "set-header",
        "add-header",
        "del-header",
    ):
        return None
    action = line.tokens[1].split("-")[0]
    rest = line.tokens[2:]
    if "if" in rest or "unless" in rest:
        return None
    if action == "del":
        return ("remove", rest[0], None) if len(rest) == 1 else None
    if len(rest) != 2 or "%" in rest[1]:
        return None
    return (action, rest[0], rest[1])


def apply_header_lines(
    lines: list[Line],
    request: dict,
    response: dict,
    ctx: Context,
    where: str,
    handled: set[int],
) -> None:
    for line in lines:
        if line.keyword not in ("http-request", "http-response") or len(line.tokens) < 3:
            continue
        if line.tokens[1] not in ("set-header", "add-header", "del-header"):
            continue
        handled.add(id(line))
        target = request if line.keyword == "http-request" else response
        parsed = header_action(line)
        if parsed is None:
            name = line.tokens[2].lower()
            if line.keyword == "http-request" and name in _AUTO_HEADERS:
                ctx.report.info(
                    f"{where} ({line.where})",
                    f"`{line.text()}`: Envoy setzt {line.tokens[2]} selbst",
                )
            else:
                ctx.report.error(
                    f"{where} ({line.where})",
                    f"`{line.text()}`: bedingte oder dynamische Header-Aktion nicht übersetzt",
                )
            continue
        action, name, value = parsed
        if action == "remove":
            target.setdefault("remove", []).append(name)
        else:
            target.setdefault(action, {})[name] = value


def _header_actions(section: Section, target: BackendTarget, ctx: Context, handled: set[int]) -> None:
    apply_header_lines(
        section.lines,
        target.request_headers,
        target.response_headers,
        ctx,
        section.label,
        handled,
    )
