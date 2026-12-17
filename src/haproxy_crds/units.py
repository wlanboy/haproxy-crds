"""Hilfsfunktionen: Zeitangaben und Kubernetes-Namen."""

from __future__ import annotations

import re

_TIME_RE = re.compile(r"^(\d+)(us|ms|s|m|h|d)?$")
_FACTOR_MS = {
    "us": 0.001,
    "ms": 1,
    None: 1,
    "s": 1000,
    "m": 60_000,
    "h": 3_600_000,
    "d": 86_400_000,
}


def parse_time_ms(value: str) -> int | None:
    """HAProxy-Zeitangabe in Millisekunden. Ohne Einheit meint HAProxy Millisekunden."""
    m = _TIME_RE.match(value.strip())
    if not m:
        return None
    return max(1, int(int(m.group(1)) * _FACTOR_MS[m.group(2)]))


def duration(ms: int) -> str:
    """Millisekunden als Istio-Duration."""
    if ms % 1000 == 0:
        return f"{ms // 1000}s"
    return f"{ms}ms"


def k8s_name(*parts: str, limit: int = 63) -> str:
    """DNS-1123-Label aus beliebigen Teilen, z. B. 'gitea_backend' -> 'gitea-backend'."""
    joined = "-".join(p for p in parts if p)
    name = re.sub(r"[^a-z0-9-]+", "-", joined.lower())
    name = re.sub(r"-{2,}", "-", name).strip("-")
    if len(name) > limit:
        name = name[:limit].rstrip("-")
    return name or "x"
