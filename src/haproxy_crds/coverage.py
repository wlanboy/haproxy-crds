"""Meldet Direktiven, die keine Übersetzung bekommen haben."""

from __future__ import annotations

from .config import Line, Section
from .report import Report

_LOGGING = "Logging übernehmen Envoy-Access-Logs bzw. die Istio-Telemetry-API"
_CONN = "Verbindungsverwaltung zum Client übernimmt Envoy"
_CLIENT_TIMEOUT = (
    "Client-seitige Timeouts sind am Gateway (ProxyConfig/EnvoyFilter) einzustellen, nicht per Routing-CRD"
)

# Präfix der Tokens -> Grund, warum die Direktive bewusst entfällt
IGNORED: dict[tuple[str, ...], str] = {
    ("log",): _LOGGING,
    ("log-format",): _LOGGING,
    ("capture",): _LOGGING,
    ("option", "httplog"): _LOGGING,
    ("option", "tcplog"): _LOGGING,
    ("option", "dontlognull"): _LOGGING,
    ("option", "dontlog-normal"): _LOGGING,
    ("option", "log-separate-errors"): _LOGGING,
    ("no", "log"): _LOGGING,
    ("option", "forwardfor"): "Envoy setzt X-Forwarded-For selbst",
    ("option", "http-server-close"): _CONN,
    ("option", "http-keep-alive"): _CONN,
    ("option", "httpclose"): _CONN,
    ("option", "abortonclose"): _CONN,
    (
        "option",
        "redispatch",
    ): "Istio wählt bei Retries per Default einen anderen Host (previous_hosts)",
    ("maxconn",): "Verbindungslimit des HAProxy-Prozesses, beim Gateway über Replicas/Ressourcen steuern",
    ("timeout", "client"): _CLIENT_TIMEOUT,
    ("timeout", "http-request"): _CLIENT_TIMEOUT,
    ("timeout", "http-keep-alive"): _CLIENT_TIMEOUT,
    ("timeout", "client-fin"): _CLIENT_TIMEOUT,
    ("timeout", "queue"): "Envoy hat keine Server-Warteschlange wie HAProxy",
    (
        "timeout",
        "check",
    ): "aktive Health-Checks entfallen (Outlier Detection ist passiv)",
    ("description",): "nur Anzeige in der Stats-UI",
    ("stats",): "Stats-UI des HAProxy entfällt, Metriken liefert Envoy/Prometheus",
    ("monitor-uri",): "Health-Endpunkt des HAProxy entfällt, das Gateway hat /healthz/ready auf Port 15021",
    ("unique-id-format",): "Envoy setzt x-request-id selbst",
    ("unique-id-header",): "Envoy setzt x-request-id selbst",
    ("option", "http-buffer-request"): "Envoy puffert nach eigenen Regeln",
    ("option", "splice-auto"): "Kernel-Optimierung des HAProxy",
}

# Diese Direktiven werden in Frontends oder Backends ausgewertet, die von der
# defaults-Sektion erben. Die defaults-Sektion selbst meldet sie deshalb nicht.
INHERITED = [
    ("mode",),
    ("balance",),
    ("timeout", "connect"),
    ("timeout", "server"),
    ("retries",),
    ("retry-on",),
    ("option", "httpchk"),
    ("no", "option", "httpchk"),
    ("http-check",),
    ("default-server",),
    ("cookie",),
]


def ignored_reason(line: Line) -> str | None:
    for prefix, reason in IGNORED.items():
        if tuple(line.tokens[: len(prefix)]) == prefix:
            return reason
    return None


def report_rest(report: Report, section: Section, handled: set[int]) -> None:
    for line in section.lines:
        if id(line) in handled:
            continue
        if section.kind == "defaults" and any(tuple(line.tokens[: len(p)]) == p for p in INHERITED):
            continue
        where = f"{section.label} ({line.where})"
        reason = ignored_reason(line)
        if reason:
            report.info(where, f"`{line.text()}`: {reason}")
        else:
            report.error(where, f"`{line.text()}` hat keine Übersetzung")


SECTION_NOTES = {
    "global": ("info", "Prozess-Einstellungen des HAProxy, ohne Gegenstück in Istio"),
    "resolvers": ("info", "DNS-Auflösung übernimmt Kubernetes/Envoy"),
    "peers": ("info", "Stick-Table-Synchronisation hat kein Gegenstück"),
    "userlist": (
        "error",
        "Benutzerlisten für Basic Auth: in Istio per RequestAuthentication/ext_authz neu lösen",
    ),
    "cache": ("error", "HTTP-Cache: Istio hat keinen eingebauten Cache"),
    "http-errors": (
        "error",
        "eigene Fehlerseiten: per EnvoyFilter oder im Backend lösen",
    ),
    "mailers": ("info", "Mail-Benachrichtigung des HAProxy entfällt"),
    "program": ("info", "vom HAProxy gestartete Prozesse entfallen"),
}


def report_section(report: Report, section: Section) -> None:
    level, note = SECTION_NOTES.get(section.kind, ("error", "Sektionstyp wird nicht übersetzt"))
    keywords = sorted({ln.keyword for ln in section.lines})
    detail = f" (Direktiven: {', '.join(keywords)})" if keywords else ""
    report.add(level, f"{section.label} ({section.file}:{section.lineno})", note + detail)
