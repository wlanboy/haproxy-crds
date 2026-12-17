"""Schreibt die erzeugten Ressourcen als YAML-Dateien pro Kind."""

from __future__ import annotations

from pathlib import Path

import yaml

from .model import Context

FILES = {
    "Namespace": "00-namespace.yaml",
    "ServiceEntry": "10-serviceentries.yaml",
    "DestinationRule": "20-destinationrules.yaml",
    "Gateway": "30-gateways.yaml",
    "VirtualService": "40-virtualservices.yaml",
}
REPORT = "REPORT.md"


class _Dumper(yaml.SafeDumper):
    """Keine Anker/Aliase, Listen eingerückt."""

    def ignore_aliases(self, data):
        return True

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def dump(resources: list[dict]) -> str:
    return yaml.dump_all(
        resources,
        Dumper=_Dumper,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    )


def write(ctx: Context, out_dir: Path) -> Path:
    target = out_dir / ctx.instance.name
    target.mkdir(parents=True, exist_ok=True)
    # Nur eigene Dateien ersetzen, fremde Dateien im Ordner bleiben stehen
    for name in [*FILES.values(), REPORT]:
        (target / name).unlink(missing_ok=True)

    header = f"# Erzeugt von haproxy-crds aus {ctx.instance.path}. Nicht von Hand ändern.\n"
    for kind, filename in FILES.items():
        items = [r for r in ctx.resources if r["kind"] == kind]
        if items:
            (target / filename).write_text(header + dump(items), encoding="utf-8")
    (target / REPORT).write_text(ctx.report.markdown(ctx.resources), encoding="utf-8")
    return target
