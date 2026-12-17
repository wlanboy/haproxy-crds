"""Liest HAProxy-Konfigurationen: Tokenizer, Sektionen, Map-Dateien, Instanzen."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

SECTION_KEYWORDS = {
    "global",
    "defaults",
    "frontend",
    "backend",
    "listen",
    "resolvers",
    "peers",
    "userlist",
    "mailers",
    "program",
    "http-errors",
    "ring",
    "cache",
    "crt-store",
    "traces",
    "log-forward",
    "fcgi-app",
}

# Einfache Escapes außerhalb von Anführungszeichen. Andere Backslash-Folgen bleiben
# unverändert, damit Regex wie ^/api\. erhalten bleiben.
_ESCAPABLE = {" ", "#", "\\", '"', "'"}


@dataclass
class Line:
    tokens: list[str]
    file: str
    lineno: int

    @property
    def keyword(self) -> str:
        return self.tokens[0]

    @property
    def args(self) -> list[str]:
        return self.tokens[1:]

    @property
    def where(self) -> str:
        return f"{self.file}:{self.lineno}"

    def text(self) -> str:
        return " ".join(self.tokens)


@dataclass
class Section:
    kind: str
    name: str
    file: str
    lineno: int
    lines: list[Line] = field(default_factory=list)
    defaults: Section | None = None

    @property
    def label(self) -> str:
        return f"{self.kind} {self.name}".strip()

    def find(self, *keywords: str) -> list[Line]:
        """Alle Zeilen, deren erste Tokens den Schlüsselwörtern entsprechen."""
        n = len(keywords)
        return [ln for ln in self.lines if ln.tokens[:n] == list(keywords)]

    def last(self, *keywords: str, inherit: bool = True) -> Line | None:
        hits = self.find(*keywords)
        if hits:
            return hits[-1]
        if inherit and self.defaults is not None:
            return self.defaults.last(*keywords)
        return None

    def option(self, name: str, inherit: bool = True) -> bool | None:
        """Wert von 'option <name>' bzw. 'no option <name>', None wenn nicht gesetzt."""
        value: bool | None = None
        for ln in self.lines:
            if ln.tokens[:2] == ["option", name]:
                value = True
            elif ln.tokens[:3] == ["no", "option", name]:
                value = False
        if value is None and inherit and self.defaults is not None:
            return self.defaults.option(name)
        return value


@dataclass
class Instance:
    name: str
    path: Path
    files: list[Path]
    sections: list[Section]
    maps: dict[str, Path]

    def by_kind(self, *kinds: str) -> list[Section]:
        return [s for s in self.sections if s.kind in kinds]

    def backend(self, name: str) -> Section | None:
        for s in self.sections:
            if s.kind in ("backend", "listen") and s.name == name:
                return s
        return None

    def read_map(self, ref: str) -> list[tuple[str, str]]:
        """Liest eine Map- oder Listen-Datei. ref ist der Pfad aus der Konfiguration."""
        path = self.maps.get(Path(ref).name)
        if path is None:
            raise FileNotFoundError(f"Map-Datei {ref} liegt nicht in {self.path}")
        entries = []
        for raw in path.read_text(encoding="utf-8").splitlines():
            tokens = tokenize(raw)
            if not tokens:
                continue
            key = tokens[0]
            value = " ".join(tokens[1:])
            entries.append((key, value))
        return entries


def tokenize(line: str) -> list[str]:
    """Zerlegt eine Konfigurationszeile nach den Quoting-Regeln von HAProxy."""
    tokens: list[str] = []
    cur: list[str] = []
    in_token = False
    i = 0
    quote: str | None = None
    while i < len(line):
        c = line[i]
        if quote == '"':
            if c == "\\" and i + 1 < len(line):
                cur.append(line[i + 1])
                i += 2
                continue
            if c == '"':
                quote = None
            else:
                cur.append(c)
        elif quote == "'":
            if c == "'":
                quote = None
            else:
                cur.append(c)
        elif c in ('"', "'"):
            quote = c
            in_token = True
        elif c == "\\" and i + 1 < len(line) and line[i + 1] in _ESCAPABLE:
            cur.append(line[i + 1])
            in_token = True
            i += 2
            continue
        elif c == "#":
            break
        elif c.isspace():
            if in_token:
                tokens.append("".join(cur))
                cur = []
                in_token = False
        else:
            cur.append(c)
            in_token = True
        i += 1
    if in_token:
        tokens.append("".join(cur))
    return tokens


def _order(files: list[Path]) -> list[Path]:
    """haproxy.cfg zuerst, danach alphabetisch (wie mehrere -f in üblicher Reihenfolge)."""
    return sorted(files, key=lambda p: (p.name != "haproxy.cfg", p.name))


def parse_files(files: list[Path]) -> list[Section]:
    sections: list[Section] = []
    named_defaults: dict[str, Section] = {}
    current_defaults: Section | None = None
    current: Section | None = None

    for path in files:
        for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            tokens = tokenize(raw)
            if not tokens:
                continue
            if tokens[0] in SECTION_KEYWORDS:
                kind = tokens[0]
                rest = tokens[1:]
                parent_name = None
                if "from" in rest:
                    idx = rest.index("from")
                    parent_name = rest[idx + 1] if idx + 1 < len(rest) else None
                    rest = rest[:idx]
                name = rest[0] if rest else ""
                current = Section(kind=kind, name=name, file=path.name, lineno=lineno)
                parent = named_defaults.get(parent_name) if parent_name else current_defaults
                if kind == "defaults":
                    current.defaults = named_defaults.get(parent_name) if parent_name else None
                    current_defaults = current
                    if name:
                        named_defaults[name] = current
                elif kind in ("frontend", "backend", "listen"):
                    current.defaults = parent
                sections.append(current)
                continue
            if current is None:
                continue
            current.lines.append(Line(tokens=tokens, file=path.name, lineno=lineno))
    return sections


def load_instance(path: Path) -> Instance:
    files = _order([p for p in path.iterdir() if p.is_file() and p.suffix == ".cfg"])
    maps = {p.name: p for p in path.iterdir() if p.is_file() and p.suffix != ".cfg"}
    return Instance(name=path.name, path=path, files=files, sections=parse_files(files), maps=maps)


def discover(root: Path) -> list[Path]:
    """Jeder Unterordner mit mindestens einer .cfg-Datei ist eine HAProxy-Instanz."""
    return sorted(p for p in root.iterdir() if p.is_dir() and any(p.glob("*.cfg")))
