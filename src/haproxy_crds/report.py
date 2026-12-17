"""Sammelt Hinweise zur Übersetzung und schreibt sie als Markdown."""

from __future__ import annotations

from dataclasses import dataclass, field

# Reihenfolge und Überschriften im Bericht
LEVELS = {
    "error": "Nicht übersetzt (Verhalten fehlt in Istio)",
    "warn": "Übersetzt mit Abweichung",
    "todo": "Vor dem Anwenden erledigen",
    "info": "Bewusst ignoriert",
}


@dataclass
class Entry:
    level: str
    where: str
    message: str


@dataclass
class Report:
    instance: str
    entries: list[Entry] = field(default_factory=list)

    def add(self, level: str, where: str, message: str) -> None:
        entry = Entry(level, where, message)
        if entry not in self.entries:
            self.entries.append(entry)

    def error(self, where: str, message: str) -> None:
        self.add("error", where, message)

    def warn(self, where: str, message: str) -> None:
        self.add("warn", where, message)

    def todo(self, where: str, message: str) -> None:
        self.add("todo", where, message)

    def info(self, where: str, message: str) -> None:
        self.add("info", where, message)

    def count(self, level: str) -> int:
        return sum(1 for e in self.entries if e.level == level)

    def markdown(self, resources: list[dict]) -> str:
        out = [f"# Bericht für HAProxy-Instanz `{self.instance}`", ""]
        out.append("## Erzeugte Ressourcen")
        out.append("")
        out.append("| Kind | Name | Namespace |")
        out.append("| --- | --- | --- |")
        for r in resources:
            meta = r["metadata"]
            out.append(f"| {r['kind']} | {meta['name']} | {meta.get('namespace', '')} |")
        out.append("")
        for level, title in LEVELS.items():
            items = [e for e in self.entries if e.level == level]
            if not items:
                continue
            out.append(f"## {title}")
            out.append("")
            # Gleiche Meldung an mehreren Stellen nur einmal ausgeben
            grouped: dict[str, list[str]] = {}
            for e in items:
                grouped.setdefault(e.message, []).append(e.where)
            for message, wheres in grouped.items():
                if len(wheres) == 1:
                    out.append(f"- `{wheres[0]}`: {message}")
                else:
                    out.append(f"- {message}")
                    out.append(f"  Betrifft ({len(wheres)}): {', '.join(f'`{w}`' for w in wheres)}")
            out.append("")
        return "\n".join(out)
