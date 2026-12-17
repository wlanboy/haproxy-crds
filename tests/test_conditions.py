import pytest

from haproxy_crds.conditions import (
    Unsupported,
    anchor_regex,
    condition_fragments,
    parse_acl_tokens,
    parse_condition,
)


def frags(cond: str, acls: dict[str, str] | None = None):
    defs = {}
    for name, text in (acls or {}).items():
        defs.setdefault(name, []).append(parse_acl_tokens(text.split(), "t"))
    dnf = parse_condition(cond.split(), defs, "t")
    return condition_fragments(dnf, {}, lambda _: [], [])


def test_host_and_path_and():
    (f,) = frags("if h p", {"h": "hdr(host) -i a.example.com", "p": "path_beg /api"})
    assert f.hosts == ["a.example.com"]
    assert f.match == {"uri": {"prefix": "/api"}}


def test_or_gives_separate_fragments():
    result = frags("if p || h", {"h": "hdr_dom(host) -i example.com", "p": "path /x"})
    assert result[0].match == {"uri": {"exact": "/x"}} and result[0].hosts is None
    assert result[1].hosts == ["example.com", "*.example.com"]


def test_anonymous_acl_and_header():
    (f,) = frags("if { hdr(x-v) 2 } { method post }")
    assert f.match == {"headers": {"x-v": {"exact": "2"}}, "method": {"exact": "POST"}}


def test_negation_is_unsupported():
    with pytest.raises(Unsupported):
        frags("if !h", {"h": "hdr(host) a"})


def test_unless_negates():
    with pytest.raises(Unsupported):
        frags("unless h", {"h": "hdr(host) a"})


def test_src_is_unsupported():
    with pytest.raises(Unsupported):
        frags("if { src 10.0.0.0/8 }")


def test_anchor_regex():
    assert anchor_regex("^/a/.*$") == "/a/.*"
    assert anchor_regex("^/a") == "(?:/a).*"
    assert anchor_regex("foo") == ".*(?:foo).*"
    assert anchor_regex("^a|b$") == ".*(?:^a|b$).*"
