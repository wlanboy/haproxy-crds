"""Übersetzt eine komplette HAProxy-Instanz und prüft Konflikte zwischen Instanzen."""

from __future__ import annotations

from collections import defaultdict

from .config import Instance
from .coverage import report_rest, report_section
from .model import Context, Options
from .report import Report
from .routing import translate_frontend

_KIND_ORDER = {
    "Namespace": 0,
    "ServiceEntry": 1,
    "DestinationRule": 2,
    "Gateway": 3,
    "VirtualService": 4,
}


def translate(instance: Instance, options: Options) -> Context:
    ctx = Context(instance=instance, options=options, report=Report(instance.name))
    for section in instance.sections:
        if section.kind in ("frontend", "listen"):
            translate_frontend(section, ctx)
        elif section.kind == "defaults":
            report_rest(ctx.report, section, set())
        elif section.kind != "backend":
            report_section(ctx.report, section)

    for section in instance.by_kind("backend"):
        if section.name not in ctx.targets:
            ctx.report.info(
                f"backend {section.name}",
                "von keinem übersetzten Frontend referenziert, nicht erzeugt",
            )

    ctx.resources.sort(key=lambda r: _KIND_ORDER[r["kind"]])
    ctx.resources.insert(
        0,
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": options.namespace,
                "labels": {"app.kubernetes.io/managed-by": "haproxy-crds", "istio-injection": "disabled"},
            },
        },
    )
    return ctx


def check_conflicts(contexts: list[Context]) -> None:
    """Gleiche Hosts auf gleichem Gateway-Port in mehreren Instanzen führen zu Konflikten im Ingress-Gateway."""
    owners: dict[tuple[int, str], set[str]] = defaultdict(set)
    for ctx in contexts:
        for res in ctx.resources:
            if res["kind"] != "Gateway":
                continue
            for server in res["spec"]["servers"]:
                for host in server["hosts"]:
                    owners[(server["port"]["number"], host)].add(ctx.instance.name)
    by_name = {c.instance.name: c for c in contexts}
    for (port, host), names in owners.items():
        if len(names) < 2:
            continue
        others = ", ".join(sorted(names))
        for name in names:
            by_name[name].report.error(
                f"Gateway-Port {port}",
                f"Host {host} wird auch von anderen Instanzen bedient ({others}). "
                "Istio führt die VirtualServices zusammen, die Reihenfolge ist nicht festgelegt",
            )
