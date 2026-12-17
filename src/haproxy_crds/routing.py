"""HAProxy-Frontend (oder listen) -> Gateway + VirtualServices."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .backends import apply_header_lines, effective_mode, translate_backend
from .conditions import (
    Acl,
    Fragment,
    Unsupported,
    classify,
    condition_fragments,
    host_patterns,
    is_not_ssl,
    parse_acl_tokens,
    parse_condition,
    split_converters,
    string_match,
)
from .config import Line, Section
from .coverage import report_rest
from .model import API, BackendTarget, Context
from .units import k8s_name

_TLS_VERSIONS = {
    "TLSv1.0": "TLSV1_0",
    "TLSv1.1": "TLSV1_1",
    "TLSv1.2": "TLSV1_2",
    "TLSv1.3": "TLSV1_3",
}
_MAP_METHODS = {
    "map": "str",
    "map_str": "str",
    "map_beg": "beg",
    "map_end": "end",
    "map_dom": "dom",
    "map_reg": "reg",
    "map_sub": "sub",
    "map_dir": "dir",
}


@dataclass
class Rule:
    fragments: list[Fragment]
    backend: str
    where: str


@dataclass
class Bind:
    port: int
    ssl: bool
    params: dict[str, list[str]] = field(default_factory=dict)
    line: Line | None = None


def _cond_start(tokens: list[str]) -> int:
    for i, tok in enumerate(tokens):
        if tok in ("if", "unless"):
            return i
    return len(tokens)


def _parse_bind(line: Line) -> list[Bind] | None:
    if not line.args:
        return None
    addrs = line.args[0].split(",")
    params: dict[str, list[str]] = {}
    tokens = line.args[1:]
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in (
            "crt",
            "crt-list",
            "alpn",
            "ssl-min-ver",
            "ssl-max-ver",
            "ca-file",
            "verify",
            "ciphers",
            "name",
            "process",
            "accept-proxy",
        ):
            if tok == "accept-proxy":
                params.setdefault(tok, []).append("")
                i += 1
                continue
            params.setdefault(tok, []).append(tokens[i + 1] if i + 1 < len(tokens) else "")
            i += 2
        else:
            params.setdefault(tok, []).append("")
            i += 1
    binds = []
    for addr in addrs:
        if addr.startswith(("unix@", "abns@", "/")):
            return None
        port = addr.rsplit(":", 1)[-1]
        if "-" in port:
            port = port.split("-")[0]
        if not port.isdigit():
            return None
        binds.append(Bind(port=int(port), ssl="ssl" in params, params=params, line=line))
    return binds


def _map_rules(line: Line, expr: str, variables: dict[str, str], ctx: Context) -> list[Rule]:
    """use_backend %[<fetch>,map(<datei>,<default>)] -> eine Regel pro Map-Eintrag."""

    parts = split_converters(expr)
    idx = next((i for i, p in enumerate(parts) if p.split("(")[0] in _MAP_METHODS), None)
    if idx is None or idx == 0:
        raise Unsupported(f"dynamischer Backend-Name {expr!r} ohne Map")
    conv = parts[idx]
    method = _MAP_METHODS[conv.split("(")[0]]
    args = conv[conv.index("(") + 1 : conv.rindex(")")].split(",")
    map_file = args[0]
    default = args[1] if len(args) > 1 else None
    fetch = classify(",".join(parts[:idx]), {}, variables)
    if fetch.kind not in ("host", "path"):
        raise Unsupported(f"Map über {fetch.text!r}: nur Host oder Pfad werden unterstützt")

    rules = []
    warnings: list[str] = []
    for key, backend in ctx.instance.read_map(map_file):
        try:
            if fetch.kind == "host":
                frag = Fragment(hosts=host_patterns(key, method, warnings))
            else:
                frag = Fragment(match={"uri": string_match(key, method, fetch.lower)})
        except Unsupported as exc:
            ctx.report.error(f"{Path(map_file).name}", f"Eintrag {key} -> {backend}: {exc}")
            continue
        rules.append(Rule([frag], backend, f"{Path(map_file).name}: {key}"))
    for w in warnings:
        ctx.report.warn(line.where, w)
    if default:
        rules.append(Rule([Fragment()], default, f"{line.where} (Default der Map)"))
    ctx.report.info(
        line.where,
        f"Map {Path(map_file).name} mit {len(rules)} Einträgen in Routen übersetzt",
    )
    return rules


def _host_covers(pattern: str, host: str) -> bool:
    if pattern == host:
        return True
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return False


def _route(target: BackendTarget, matches: list[dict], fe_req: dict, fe_resp: dict, name: str) -> dict:
    route: dict = {"name": name}
    if matches:
        route["match"] = matches
    route["route"] = [{"destination": {"host": target.host, "port": {"number": target.port}}}]
    headers = {}
    for key, fe, be in (
        ("request", fe_req, target.request_headers),
        ("response", fe_resp, target.response_headers),
    ):
        merged: dict = {}
        for action in ("set", "add"):
            values = {**fe.get(action, {}), **be.get(action, {})}
            if values:
                merged[action] = values
        remove = fe.get("remove", []) + be.get("remove", [])
        if remove:
            merged["remove"] = remove
        if merged:
            headers[key] = merged
    if headers:
        route["headers"] = headers
    if target.timeout:
        route["timeout"] = target.timeout
    if target.retries is not None:
        route["retries"] = target.retries
    return route


def get_target(name: str, ctx: Context) -> BackendTarget | None:
    if name not in ctx.targets:
        section = ctx.instance.backend(name)
        if section is None:
            ctx.report.error(f"backend {name}", "Backend wird referenziert, ist aber nicht definiert")
            ctx.targets[name] = None
        elif section.kind == "listen":
            # listen-Sektionen übersetzt translate_frontend samt Backend-Teil
            ctx.targets[name] = None
            ctx.report.error(
                f"listen {name}",
                "listen-Sektion als Ziel von use_backend wird nicht unterstützt",
            )
        else:
            ctx.targets[name] = translate_backend(section, ctx)
    return ctx.targets[name]


def translate_frontend(section: Section, ctx: Context) -> None:
    report, opts, inst = ctx.report, ctx.options, ctx.instance
    where = section.label
    handled: set[int] = set()
    is_listen = section.kind == "listen"

    for line in section.find("mode"):
        handled.add(id(line))
    if effective_mode(section) != "http":
        report.error(
            where,
            "Frontend läuft nicht im HTTP-Modus, TCP-Routing wird nicht übersetzt",
        )
        return

    routing = section.find("use_backend") + section.find("default_backend")
    if not routing and not is_listen:
        report.info(
            f"{where} ({section.file}:{section.lineno})",
            "Frontend ohne use_backend/default_backend (Stats/Monitoring), entfällt: "
            + "; ".join(ln.text() for ln in section.lines),
        )
        return

    # ACLs
    acls: dict[str, list[Acl]] = {}
    for line in section.find("acl"):
        handled.add(id(line))
        if len(line.args) < 2:
            continue
        acls.setdefault(line.args[0], []).append(parse_acl_tokens(line.args[1:], line.where))

    # Variablen aus http-request set-var(...)
    variables: dict[str, str] = {}
    for line in section.find("http-request"):
        if len(line.tokens) > 2 and line.tokens[1].startswith("set-var(") and line.tokens[1].endswith(")"):
            handled.add(id(line))
            variables[line.tokens[1][8:-1]] = line.tokens[2]
            if len(line.tokens) > 3:
                report.warn(
                    f"{where} ({line.where})",
                    f"`{line.text()}`: Bedingung von set-var ignoriert",
                )

    # bind
    binds: list[Bind] = []
    for line in section.find("bind"):
        handled.add(id(line))
        parsed = _parse_bind(line)
        if parsed is None:
            report.error(f"{where} ({line.where})", f"`{line.text()}`: Adresse nicht übersetzbar")
            continue
        binds.extend(parsed)
    if not binds:
        report.error(where, "kein bind, Frontend wird nicht übersetzt")
        return

    # HTTP -> HTTPS
    https_redirect = False
    for line in section.lines:
        toks = line.tokens
        if toks[:3] == ["http-request", "redirect", "scheme"] or toks[:2] == [
            "redirect",
            "scheme",
        ]:
            handled.add(id(line))
            start = toks.index("scheme")
            if toks[start + 1] != "https":
                report.error(f"{where} ({line.where})", f"`{line.text()}` nicht übersetzt")
                continue
            c = _cond_start(toks)
            try:
                dnf = parse_condition(toks[c:], acls, line.where)
            except Unsupported as exc:
                report.error(f"{where} ({line.where})", f"`{line.text()}`: {exc}")
                continue
            if c == len(toks) or is_not_ssl(dnf, variables):
                https_redirect = True
            else:
                report.error(
                    f"{where} ({line.where})",
                    f"`{line.text()}`: Bedingung nicht übersetzbar",
                )

    # Header-Aktionen des Frontends (bei listen übernimmt das der Backend-Teil)
    fe_req: dict = {}
    fe_resp: dict = {}
    if not is_listen:
        apply_header_lines(section.lines, fe_req, fe_resp, ctx, where, handled)

    # Regeln in Auswertungsreihenfolge
    rules: list[Rule] = []
    for line in section.lines:
        if line.keyword not in ("use_backend", "default_backend"):
            continue
        handled.add(id(line))
        lw = f"{where} ({line.where})"
        if not line.args:
            continue
        backend = line.args[0]
        if line.keyword == "default_backend":
            continue
        try:
            if backend.startswith("%[") and backend.endswith("]"):
                if len(line.args) > 1:
                    raise Unsupported("dynamischer Backend-Name mit Bedingung")
                rules.extend(_map_rules(line, backend[2:-1], variables, ctx))
                continue
            if "%[" in backend:
                raise Unsupported(f"zusammengesetzter Backend-Name {backend}")
            warnings: list[str] = []
            dnf = parse_condition(line.args[1:], acls, line.where)
            frags = condition_fragments(dnf, variables, inst.read_map, warnings)
            for w in warnings:
                report.warn(lw, w)
            rules.append(Rule(frags, backend, line.where))
        except (Unsupported, FileNotFoundError) as exc:
            report.error(
                lw,
                f"`{line.text()}` ausgelassen: {exc}. Anfragen fallen auf spätere Regeln durch",
            )

    default = section.last("default_backend", inherit=True)
    if default is not None:
        handled.add(id(default))
        rules.append(Rule([Fragment()], default.args[0], default.where))

    if is_listen:
        target = translate_backend(section, ctx, handled)
        ctx.targets[section.name] = target
        if not rules:
            rules.append(Rule([Fragment()], section.name, f"{section.file}:{section.lineno}"))

    # Hosts
    explicit: set[str] = set()
    catch_all = False
    for rule in rules:
        for frag in rule.fragments:
            if frag.hosts is None:
                catch_all = True
            else:
                explicit.update(frag.hosts)

    gw_name = k8s_name(inst.name, section.name)
    vs_hosts = sorted(explicit, key=lambda h: (h.startswith("*"), h)) + (["*"] if catch_all else [])
    virtual_services = []
    for host in vs_hosts:
        routes = []
        used_names: set[str] = set()
        for rule in rules:
            matches = []
            for frag in rule.fragments:
                if host == "*":
                    applies = frag.hosts is None
                else:
                    applies = frag.hosts is None or any(_host_covers(p, host) for p in frag.hosts)
                if applies:
                    matches.append(frag.match)
            if not matches:
                continue
            target = get_target(rule.backend, ctx)
            if target is None:
                report.error(
                    rule.where,
                    f"Ziel {rule.backend} nicht übersetzt, Regel entfällt für {host}",
                )
                continue
            catch = any(not m for m in matches)
            name = k8s_name(rule.backend)
            if name in used_names:
                name = k8s_name(rule.backend, str(len(routes) + 1))
            used_names.add(name)
            routes.append(_route(target, [] if catch else matches, fe_req, fe_resp, name))
            if catch:
                break
        if not routes:
            continue
        slug = "catchall" if host == "*" else host.replace("*", "wildcard")
        virtual_services.append(
            {
                "apiVersion": API,
                "kind": "VirtualService",
                "metadata": ctx.metadata(k8s_name(inst.name, section.name, slug), frontend=section.name),
                "spec": {"hosts": [host], "gateways": [gw_name], "http": routes},
            }
        )

    if not virtual_services:
        report.error(where, "keine übersetzbare Route, Gateway entfällt")
        report_rest(report, section, handled)
        return

    gw_hosts = ["*"] if catch_all else [h for h in vs_hosts]
    servers = _gateway_servers(section, binds, gw_hosts, https_redirect, ctx)
    ctx.resources.append(
        {
            "apiVersion": API,
            "kind": "Gateway",
            "metadata": ctx.metadata(gw_name, frontend=section.name),
            "spec": {"selector": dict(opts.gateway_selector), "servers": servers},
        }
    )
    ctx.resources.extend(virtual_services)
    report_rest(report, section, handled)


def _gateway_servers(
    section: Section,
    binds: list[Bind],
    hosts: list[str],
    https_redirect: bool,
    ctx: Context,
) -> list[dict]:
    opts, report = ctx.options, ctx.report
    servers: list[dict] = []
    seen: set[tuple[int, bool]] = set()
    for b in binds:
        number = opts.https_port if b.ssl else opts.http_port
        lw = f"{section.label} ({b.line.where if b.line else ''})"
        if b.port != number:
            report.info(lw, f"bind-Port {b.port} wird Gateway-Port {number}")
        if (number, b.ssl) in seen:
            continue
        seen.add((number, b.ssl))
        proto = "HTTPS" if b.ssl else "HTTP"
        server: dict = {
            "port": {
                "number": number,
                "name": f"{proto.lower()}-{number}",
                "protocol": proto,
            },
            "hosts": list(hosts),
        }
        if b.ssl:
            crts = b.params.get("crt", [])
            if not crts:
                report.error(lw, "ssl ohne crt (z. B. crt-list), Zertifikat manuell eintragen")
                cred = k8s_name(ctx.instance.name, section.name, "tls")
            else:
                cred = k8s_name(ctx.instance.name, Path(crts[0]).stem)
                if len(crts) > 1 or crts[0].endswith("/"):
                    report.todo(
                        lw,
                        f"mehrere Zertifikate {crts}: pro Host einen eigenen Gateway-Server mit credentialName anlegen",
                    )
            tls: dict = {"mode": "SIMPLE", "credentialName": cred}
            minver = b.params.get("ssl-min-ver")
            if minver and minver[0] in _TLS_VERSIONS:
                tls["minProtocolVersion"] = _TLS_VERSIONS[minver[0]]
            server["tls"] = tls
            report.todo(
                lw,
                f"TLS-Secret {cred} im Namespace {opts.gateway_namespace} anlegen: "
                f"kubectl -n {opts.gateway_namespace} create secret tls {cred} --cert=<cert.pem> --key=<key.pem> "
                f"(HAProxy-PEM {crts[0] if crts else '?'} enthält beides, vorher aufteilen)",
            )
            if "verify" in b.params and b.params["verify"][0] in (
                "required",
                "optional",
            ):
                report.error(
                    lw,
                    "Client-Zertifikate (verify) nicht übersetzt, ggf. tls.mode MUTUAL setzen",
                )
        elif https_redirect:
            server["tls"] = {"httpsRedirect": True}
        servers.append(server)
    return servers
