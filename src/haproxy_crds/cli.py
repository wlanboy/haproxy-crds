"""Kommandozeile: uv run main.py <ordner> [--only a,b]."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import discover, load_instance
from .model import Options
from .output import write
from .translate import check_conflicts, translate


def _selector(value: str) -> dict[str, str]:
    result = {}
    for pair in value.split(","):
        key, sep, val = pair.partition("=")
        if not sep or not key:
            raise argparse.ArgumentTypeError(f"erwartet key=value, bekommen {pair!r}")
        result[key.strip()] = val.strip()
    return result


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="haproxy-crds",
        description="Übersetzt HAProxy-Konfigurationen (ein Unterordner pro Instanz) in Istio-CRDs.",
    )
    p.add_argument("config_dir", type=Path, help="Ordner mit einem Unterordner pro HAProxy-Instanz")
    p.add_argument(
        "--only",
        default="",
        help="kommagetrennte Instanzen, die ersetzt werden sollen (Standard: alle)",
    )
    p.add_argument("--list", action="store_true", help="gefundene Instanzen auflisten und beenden")
    p.add_argument("--out", type=Path, default=Path("out"), help="Ausgabeordner (Standard: out)")
    p.add_argument(
        "--namespace",
        default=Options.namespace,
        help=f"Namespace der CRDs (Standard: {Options.namespace})",
    )
    p.add_argument(
        "--gateway-selector",
        type=_selector,
        default={"istio": "ingressgateway"},
        help="Labels des Ingress-Gateways (Standard: istio=ingressgateway)",
    )
    p.add_argument(
        "--gateway-namespace",
        default=Options.gateway_namespace,
        help=f"Namespace des Ingress-Gateways, dort liegen TLS-Secrets (Standard: {Options.gateway_namespace})",
    )
    p.add_argument(
        "--http-port",
        type=int,
        default=Options.http_port,
        help="HTTP-Port des Gateways (Standard: 80)",
    )
    p.add_argument(
        "--https-port",
        type=int,
        default=Options.https_port,
        help="HTTPS-Port des Gateways (Standard: 443)",
    )
    p.add_argument(
        "--host-suffix",
        default=Options.host_suffix,
        help=f"Suffix der ServiceEntry-Hosts <backend>.<instanz>.<suffix> (Standard: {Options.host_suffix})",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root: Path = args.config_dir
    if not root.is_dir():
        print(f"Fehler: {root} ist kein Ordner", file=sys.stderr)
        return 2

    found = discover(root)
    if not found:
        print(f"Fehler: keine Unterordner mit .cfg-Dateien in {root}", file=sys.stderr)
        return 2
    if args.list:
        for path in found:
            files = ", ".join(sorted(p.name for p in path.iterdir() if p.is_file()))
            print(f"{path.name}: {files}")
        return 0

    wanted = [n.strip() for n in args.only.split(",") if n.strip()]
    names = {p.name for p in found}
    unknown = [n for n in wanted if n not in names]
    if unknown:
        print(
            f"Fehler: unbekannte Instanz(en) {', '.join(unknown)}. Gefunden: {', '.join(sorted(names))}",
            file=sys.stderr,
        )
        return 2
    selected = [p for p in found if not wanted or p.name in wanted]

    options = Options(
        namespace=args.namespace,
        gateway_selector=args.gateway_selector,
        gateway_namespace=args.gateway_namespace,
        http_port=args.http_port,
        https_port=args.https_port,
        host_suffix=args.host_suffix,
    )
    contexts = [translate(load_instance(p), options) for p in selected]
    check_conflicts(contexts)

    for ctx in contexts:
        target = write(ctx, args.out)
        kinds: dict[str, int] = {}
        for r in ctx.resources:
            kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
        summary = ", ".join(f"{n} {k}" for k, n in kinds.items())
        rep = ctx.report
        print(f"{ctx.instance.name}: {summary}")
        print(
            f"  nicht übersetzt: {rep.count('error')}, Abweichungen: {rep.count('warn')}, "
            f"Aufgaben: {rep.count('todo')}, ignoriert: {rep.count('info')}"
        )
        print(f"  -> {target}/  (Details in {target / 'REPORT.md'})")
    print()
    print("Anwenden: kubectl apply -f " + " -f ".join(str(args.out / c.instance.name) for c in contexts))
    return 0
