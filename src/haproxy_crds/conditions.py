"""Übersetzt HAProxy-ACLs und Bedingungen (if/unless) in Istio-Match-Fragmente.

Ein Fragment ist eine Host-Liste (None = jeder Host) plus ein HTTPMatchRequest ohne Host.
Eine Bedingung wird zu einer Liste von Fragmenten, die per ODER verknüpft sind.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

# Flags von ACLs, die ein Argument erwarten
_FLAGS_WITH_ARG = {"-f", "-m", "-M", "-u"}
_FLAGS = {"-i", "-n", "--"} | _FLAGS_WITH_ARG

_FETCH_RE = re.compile(
    r"^(?P<name>[a-z0-9_.]+?)(?:_(?P<suffix>beg|end|dom|reg|sub|dir|len|cnt|found|str))?(?:\((?P<arg>[^)]*)\))?$"
)


class Unsupported(Exception):
    """Bedingung ohne Gegenstück in einem VirtualService-Match."""


@dataclass
class Acl:
    criterion: str
    flags: dict[str, str]
    values: list[str]
    where: str
    # Mehrfach definierte ACL mit gleichem Namen: ODER über alle Definitionen
    alternatives: list[Acl] = field(default_factory=list)

    @property
    def ignore_case(self) -> bool:
        return "-i" in self.flags


@dataclass
class Fragment:
    hosts: list[str] | None = None
    match: dict = field(default_factory=dict)


@dataclass
class Fetch:
    kind: str  # host, path, method, header, ssl_fc, sni, other
    method: str  # str, beg, end, dom, reg, sub, dir, found
    header: str = ""
    lower: bool = False
    text: str = ""


def parse_acl_tokens(tokens: list[str], where: str) -> Acl:
    """tokens: criterion [flags] [values], ohne 'acl <name>'."""
    if not tokens:
        raise Unsupported("leere ACL")
    criterion = tokens[0]
    flags: dict[str, str] = {}
    i = 1
    while i < len(tokens) and tokens[i] in _FLAGS:
        flag = tokens[i]
        if flag == "--":
            i += 1
            break
        if flag in _FLAGS_WITH_ARG and i + 1 < len(tokens):
            flags[flag] = tokens[i + 1]
            i += 2
        else:
            flags[flag] = ""
            i += 1
    return Acl(criterion=criterion, flags=flags, values=tokens[i:], where=where)


def parse_condition(tokens: list[str], acls: dict[str, list[Acl]], where: str) -> list[list[tuple[bool, Acl]]]:
    """Bedingung nach if/unless in disjunktive Normalform: ODER-Liste von UND-Listen."""
    if not tokens:
        return [[]]
    negate_all = tokens[0] == "unless"
    if tokens[0] in ("if", "unless"):
        tokens = tokens[1:]

    terms: list[list[tuple[bool, Acl]]] = [[]]
    i = 0
    neg = False
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("||", "or"):
            terms.append([])
            i += 1
            continue
        if tok == "!":
            neg = not neg
            i += 1
            continue
        if tok.startswith("!") and len(tok) > 1:
            neg = not neg
            tok = tok[1:]
            tokens[i] = tok
            continue
        if tok == "{":
            end = tokens.index("}", i)
            acl = parse_acl_tokens(tokens[i + 1 : end], where)
            terms[-1].append((neg, acl))
            neg = False
            i = end + 1
            continue
        if tok not in acls:
            raise Unsupported(f"ACL {tok!r} ist nicht definiert")
        # Mehrfach definierte ACLs mit gleichem Namen sind ODER-verknüpft
        defs = acls[tok]
        if len(defs) == 1:
            terms[-1].append((neg, defs[0]))
        else:
            terms[-1].append(
                (
                    neg,
                    Acl(
                        criterion=tok,
                        flags={},
                        values=[],
                        where=where,
                        alternatives=defs,
                    ),
                )
            )
        neg = False
        i += 1

    if negate_all:
        # De Morgan: nicht (A1 und A2 oder B1) = (nicht A1 oder nicht A2) und nicht B1
        negated = [[(not n, a) for n, a in term] for term in terms]
        return [list(choice) for choice in itertools.product(*negated)]
    return terms


def classify(expr: str, flags: dict[str, str], variables: dict[str, str]) -> Fetch:
    """Ordnet einen Sample-Fetch samt Konvertern einer Match-Art zu."""
    parts = split_converters(expr)
    fetch, converters = parts[0], parts[1:]
    lower = any(c.startswith("lower") for c in converters)

    var = re.match(r"^var\(([^)]+)\)$", fetch)
    if var:
        source = variables.get(var.group(1))
        if source is None:
            raise Unsupported(f"Variable {var.group(1)} wird im Frontend nicht gesetzt")
        inner = classify(source, flags, variables)
        inner.lower = inner.lower or lower
        if "-m" in flags:
            inner.method = flags["-m"]
        return inner

    m = _FETCH_RE.match(fetch)
    if not m:
        return Fetch("other", "str", text=expr)
    name, suffix, arg = m.group("name"), m.group("suffix"), m.group("arg")
    method = flags.get("-m") or suffix or "str"

    if name in ("hdr", "req.hdr", "req.fhdr", "fhdr"):
        header = (arg or "").split(",")[0].strip().lower()
        if header == "host":
            return Fetch("host", method, lower=lower, text=expr)
        return Fetch("header", method, header=header, lower=lower, text=expr)
    if name in ("path", "path_beg", "path_end", "path_reg", "path_dir", "path_sub"):
        return Fetch("path", method, lower=lower, text=expr)
    if name == "method":
        return Fetch("method", method, text=expr)
    if name == "ssl_fc" and not suffix:
        return Fetch("ssl_fc", "found", text=expr)
    if name in ("ssl_fc_sni", "req.ssl_sni"):
        return Fetch("host", method, lower=True, text=expr)
    return Fetch("other", method, text=expr)


def split_converters(expr: str) -> list[str]:
    """'req.hdr(host),field(1,:),lower' -> ['req.hdr(host)', 'field(1,:)', 'lower']."""
    parts, depth, cur = [], 0, []
    for c in expr:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    parts.append("".join(cur))
    return parts


def host_patterns(value: str, method: str, warnings: list[str]) -> list[str]:
    host = value.lower().split(":")[0] if not value.startswith("[") else value.lower()
    if method == "str":
        return [host]
    if method == "dom":
        return [host, f"*.{host}"]
    if method == "end":
        if host.startswith("."):
            return [f"*{host}"]
        warnings.append(f"hdr_end(host) {value} als {host} und *.{host} übersetzt (HAProxy trifft auch x{host})")
        return [host, f"*.{host}"]
    raise Unsupported(f"Host-Vergleich mit Methode {method!r} hat keine Entsprechung in VirtualService.hosts")


def string_match(value: str, method: str, ignore_case: bool) -> dict:
    """StringMatch für URI oder Header."""
    if method == "str" and not ignore_case:
        return {"exact": value}
    if method == "beg" and not ignore_case:
        return {"prefix": value}
    flag = "(?i)" if ignore_case else ""
    esc = re.escape(value)
    if method == "str":
        return {"regex": f"{flag}{esc}"}
    if method == "beg":
        return {"regex": f"{flag}{esc}.*"}
    if method == "end":
        return {"regex": f"{flag}.*{esc}"}
    if method == "sub":
        return {"regex": f"{flag}.*{esc}.*"}
    if method == "dir":
        return {"regex": f"{flag}(.*/)?{esc}(/.*)?"}
    if method == "reg":
        return {"regex": flag + anchor_regex(value)}
    raise Unsupported(f"Vergleichsmethode {method!r} wird nicht unterstützt")


def anchor_regex(value: str) -> str:
    """HAProxy sucht ungeankert, Envoy prüft den ganzen String: offene Enden mit .* auffüllen."""
    if "|" in value:
        # Bei ^a|b$ gelten die Anker nur für eine Alternative, also nichts entfernen
        return f".*(?:{value}).*"
    body = value
    head = ".*"
    tail = ".*"
    if body.startswith("^"):
        body, head = body[1:], ""
    if body.endswith("$") and not body.endswith("\\$"):
        body, tail = body[:-1], ""
    if not head and not tail:
        return body
    return f"{head}(?:{body}){tail}"


def acl_fragments(acl: Acl, variables: dict[str, str], values_from_file, warnings: list[str]) -> list[Fragment]:
    """Eine ACL als ODER-Liste von Fragmenten."""
    if acl.alternatives:
        out: list[Fragment] = []
        for d in acl.alternatives:
            out.extend(acl_fragments(d, variables, values_from_file, warnings))
        return out

    values = list(acl.values)
    if "-f" in acl.flags:
        values += [k for k, _ in values_from_file(acl.flags["-f"])]
    fetch = classify(acl.criterion, acl.flags, variables)
    ignore_case = acl.ignore_case or fetch.lower

    if fetch.kind == "host":
        hosts: list[str] = []
        for v in values:
            hosts.extend(host_patterns(v, fetch.method, warnings))
        return [Fragment(hosts=hosts)]
    if fetch.kind == "path":
        match_list = []
        for v in values:
            sm = string_match(v, fetch.method, False)
            m: dict = {"uri": sm}
            if ignore_case and "regex" not in sm:
                m["ignoreUriCase"] = True
            elif ignore_case:
                sm["regex"] = "(?i)" + sm["regex"]
            match_list.append(Fragment(match=m))
        return match_list
    if fetch.kind == "method":
        return [Fragment(match={"method": {"exact": v.upper()}}) for v in values]
    if fetch.kind == "header":
        if fetch.method == "found" or not values:
            return [Fragment(match={"headers": {fetch.header: {"regex": ".*"}}})]
        return [Fragment(match={"headers": {fetch.header: string_match(v, fetch.method, ignore_case)}}) for v in values]
    raise Unsupported(f"Kriterium {acl.criterion!r} hat keine Entsprechung im VirtualService-Match")


def merge(a: Fragment, b: Fragment) -> Fragment:
    """UND-Verknüpfung zweier Fragmente."""
    if a.hosts is not None and b.hosts is not None:
        raise Unsupported("zwei Host-Bedingungen in einer UND-Verknüpfung")
    hosts = a.hosts if a.hosts is not None else b.hosts
    match = dict(a.match)
    for key, value in b.match.items():
        if key == "headers":
            headers = dict(match.get("headers", {}))
            for h, sm in value.items():
                if h in headers:
                    raise Unsupported(f"Header {h} zweimal in einer UND-Verknüpfung")
                headers[h] = sm
            match["headers"] = headers
        elif key in match and match[key] != value:
            raise Unsupported(f"{key} zweimal in einer UND-Verknüpfung")
        else:
            match[key] = value
    return Fragment(hosts=hosts, match=match)


def condition_fragments(
    dnf: list[list[tuple[bool, Acl]]],
    variables: dict[str, str],
    values_from_file,
    warnings: list[str],
) -> list[Fragment]:
    result: list[Fragment] = []
    for term in dnf:
        per_acl: list[list[Fragment]] = []
        for negated, acl in term:
            if negated:
                raise Unsupported(f"negierte Bedingung ({acl.criterion}) lässt sich nicht als Match ausdrücken")
            per_acl.append(acl_fragments(acl, variables, values_from_file, warnings))
        for combo in itertools.product(*per_acl):
            frag = Fragment()
            for f in combo:
                frag = merge(frag, f)
            result.append(frag)
    return result


def is_not_ssl(dnf: list[list[tuple[bool, Acl]]], variables: dict[str, str]) -> bool:
    """True für Bedingungen der Form '!{ ssl_fc }' bzw. 'unless { ssl_fc }'."""
    if len(dnf) != 1 or len(dnf[0]) != 1:
        return False
    negated, acl = dnf[0][0]
    if acl.alternatives:
        return False
    return negated and classify(acl.criterion, acl.flags, variables).kind == "ssl_fc"
