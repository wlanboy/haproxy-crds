"""Gemeinsame Typen für die Übersetzung einer Instanz."""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import Instance
from .report import Report

API = "networking.istio.io/v1"
MANAGED_BY = "haproxy-crds"


@dataclass
class Options:
    namespace: str = "haproxy-migration"
    gateway_selector: dict[str, str] = field(default_factory=lambda: {"istio": "ingressgateway"})
    gateway_namespace: str = "istio-ingress"
    http_port: int = 80
    https_port: int = 443
    host_suffix: str = "haproxy.internal"


@dataclass
class BackendTarget:
    """Was eine Route braucht, um auf ein übersetztes Backend zu zeigen."""

    name: str
    host: str
    port: int
    timeout: str | None = None
    retries: dict | None = None
    request_headers: dict = field(default_factory=dict)
    response_headers: dict = field(default_factory=dict)


@dataclass
class Context:
    instance: Instance
    options: Options
    report: Report
    targets: dict[str, BackendTarget | None] = field(default_factory=dict)
    resources: list[dict] = field(default_factory=list)

    def metadata(self, name: str, **extra) -> dict:
        meta = {
            "name": name,
            "namespace": self.options.namespace,
            "labels": {
                "app.kubernetes.io/managed-by": MANAGED_BY,
                "haproxy-crds/instance": self.instance.name,
            },
        }
        if extra:
            meta["annotations"] = {f"haproxy-crds/{k}": v for k, v in extra.items()}
        return meta
