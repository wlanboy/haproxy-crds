from pathlib import Path

import pytest

from haproxy_crds.config import load_instance
from haproxy_crds.model import Options
from haproxy_crds.translate import translate

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture
def run(tmp_path):
    """Übersetzt eine HAProxy-Konfiguration aus Text. Zusätzliche Dateien als Keyword-Argumente."""

    def _run(cfg: str, name: str = "lb", **files: str):
        inst_dir = tmp_path / name
        inst_dir.mkdir()
        (inst_dir / "haproxy.cfg").write_text(cfg)
        for filename, content in files.items():
            (inst_dir / filename.replace("_", ".")).write_text(content)
        return translate(load_instance(inst_dir), Options())

    return _run


def by_kind(ctx, kind):
    return [r for r in ctx.resources if r["kind"] == kind]
