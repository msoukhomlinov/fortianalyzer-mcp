# ruff: noqa: F811  (the faz fixture is imported, then named as a parameter)
"""Scope ids, control characters and unicode digits never reach exported text (#60 finding).

``ipaddress`` on Python 3.13 accepts ``2001:db8::1%a\\nend`` and keeps the scope id in
``str()``. One strict parser (``utils/ipcanon``) is used at every parse site, and the export
has its own output gate behind it.
"""

from __future__ import annotations

import ipaddress
import re
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from fortianalyzer_mcp.skills import abuse_candidates as ac
from fortianalyzer_mcp.skills import abuse_export as ex
from fortianalyzer_mcp.skills import auth_anomalies as aa
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.utils.config import Settings
from fortianalyzer_mcp.utils.ipcanon import UNPARSABLE, parse_address, parse_network, safe_text
from tests.test_abuse_export import body, candidate, lint_cli, render, rules_with
from tests.test_skill_abuse_candidates import START, WINDOW, faz, many, run  # noqa: F401

PAYLOADS = [
    "fe80::1%eth0",
    "2001:db8::1%a\nend",
    "2606:4700::1%eth0",
    "2606:4700::1%a\nend",
    "%x;y",
    "8.8.4.4;%x;y",
    "8.8.4.4\n",
    "8.8.4.4\nexecute reboot",
    "8.8.4.4\t",
    "8.8.4.4\x00",
    "8.8.4.4\rend",
    "８.８.４.４",
    "٨.٨.٤.٤",
]
PUBLIC_V6_SCOPED = "2606:4700::1%eth0\nexecute reboot"


@pytest.mark.parametrize("payload", PAYLOADS)
def test_the_parser_rejects_every_payload(payload: str) -> None:
    with pytest.raises(ValueError):
        parse_address(payload)
    with pytest.raises(ValueError):
        parse_network(payload + "/24" if "%" not in payload else payload)
    assert safe_text(payload) == UNPARSABLE
    assert ac.classify_address(payload)[0] == "unparsable"
    assert not ac.Nets(["8.8.4.0/24"]).hit(payload)


def test_the_stdlib_really_accepts_what_the_parser_refuses() -> None:
    """Pins why the helper exists: if this stops being true the finding is gone."""
    assert "%" in str(ipaddress.ip_network("2001:db8::1%a\nend", strict=False))


def test_valid_input_is_rebuilt_from_the_integer_not_echoed() -> None:
    assert str(parse_address(" 2606:4700:0::0001 ")) == "2606:4700::1"
    assert str(parse_network("8.8.4.77/24")) == "8.8.4.0/24"
    assert str(parse_network("2606:4700::1/32")) == "2606:4700::/32"
    # IPv4-mapped is unwrapped: CPython 3.12 prints it hex and 3.13 dotted, we print neither
    assert str(parse_address("::ffff:8.8.4.4")) == "8.8.4.4"
    assert str(parse_address("::ffff:808:404")) == "8.8.4.4"
    assert str(parse_network("::ffff:8.8.4.0/120")) == "8.8.4.0/24"
    assert str(parse_network("::ffff:0:0/96")) == "0.0.0.0/0"
    assert str(parse_network("::ffff:0:0/95")).count(".") == 0  # wider than the mapped block
    with pytest.raises(ValueError):
        parse_address("8.8.4.4 8.8.8.8")


@pytest.mark.parametrize("fmt", ex.FORMATS)
@pytest.mark.parametrize("payload", [*PAYLOADS, PUBLIC_V6_SCOPED])
def test_no_export_format_ever_carries_a_payload(fmt: str, payload: str) -> None:
    out = render([candidate(payload), candidate("8.8.4.4")], fmt=fmt, min_confidence="low")
    text = out["export_text"]
    assert out["entries"] == 1 and out["omitted"]["invalid"] == 1
    assert "\r" not in text and "\x00" not in text and "execute" not in text
    assert "%" not in text and "８" not in text
    assert "8.8.4.4" in text
    for ln in text.splitlines():
        assert (
            ln.startswith("#")
            or fmt == "fortios_cli"
            or re.fullmatch(r"[0-9a-f:./,]+|ip,.*|8\.8\.4\.4,.*", ln)
        ), ln
    if fmt == "fortios_cli":
        assert lint_cli(text) == []
    assert "invalid" in text.splitlines()[4]  # counted in the header


BOUNDARY = [
    "0.0.0.0", "255.255.255.255", "8.8.4.4", "::", "::1", "::2", "::8.8.4.4", "::1.2.3.4",
    "::ffff:0.0.0.0", "::ffff:8.8.4.4", "::ffff:808:404", "::ffff:10.0.0.1", "::ffff:127.0.0.1",
    "::ffff:255.255.255.255", "::fffe:808:404", "::1:ffff:808:404", "64:ff9b::808:404",
    "2002:808:404::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2606:4700::1",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8:0:0:0:0:0:1", "fe80::1", "1::",
    "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4",
]  # fmt: skip


@pytest.mark.parametrize("raw", BOUNDARY)
def test_the_canonical_output_always_passes_the_gate_and_is_never_dotted_ipv6(raw: str) -> None:
    """A mismatch between the renderer and the gate must never turn into a silent `invalid`."""
    addr = parse_address(raw)
    text = str(addr)
    assert ex.ENTRY_RE.fullmatch(text), (raw, text)
    assert addr.version == 4 or "." not in text
    net = parse_network(f"{raw}/{addr.max_prefixlen}")
    assert ex.ENTRY_RE.fullmatch(f"{net.network_address}/{net.prefixlen}")
    entry = ex.Entry(ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}"), [candidate(raw)])
    omitted = {"invalid": 0}
    assert ex._gate(entry, omitted) and omitted["invalid"] == 0
    if text.upper() != text:  # IPv6 hex letters: lowercase only, as rendered
        assert ex.ENTRY_RE.fullmatch(text.upper()) is None


def test_the_gate_accepts_the_hex_rendering_and_refuses_the_dotted_ipv6_one() -> None:
    """The two CPython renderings of one mapped address: only the hex one is plain hex."""
    assert ex.ENTRY_RE.fullmatch("::ffff:808:404")
    assert ex.ENTRY_RE.fullmatch("::ffff:8.8.4.4") is None
    assert str(parse_address("::ffff:808:404")) == str(parse_address("::ffff:8.8.4.4")) == "8.8.4.4"


@pytest.mark.parametrize("mapped", ["::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:100.64.0.1",
                                    "::ffff:169.254.1.1", "::ffff:192.168.0.1", "::ffff:224.0.0.1",
                                    "::ffff:a00:1", "::ffff:7f00:1"])  # fmt: skip
def test_a_mapped_private_or_special_address_is_excluded_not_invalid_and_not_exported(
    mapped,
) -> None:
    assert ac.classify_address(mapped)[0] == "non_public"
    for fmt in ex.FORMATS:
        out = render([candidate(mapped), candidate("8.8.4.4")], fmt=fmt, min_confidence="low")
        assert out["omitted"]["excluded"] == 1 and out["omitted"]["invalid"] == 0, (fmt, mapped)
        assert out["entries"] == 1 and "ffff" not in out["export_text"]


@pytest.mark.parametrize("mapped", ["::ffff:8.8.9.9", "::ffff:808:909"])
def test_a_mapped_public_address_is_exported_as_plain_ipv4_and_matches_the_ipv4_lists(
    mapped,
) -> None:
    out = render([candidate(mapped)], min_confidence="low")
    assert body(out["export_text"]) == ["8.8.9.9"] and out["omitted"]["invalid"] == 0
    excluded = render([candidate(mapped)], rules_with(FAZ_ABUSE_OWN_RANGES=["8.8.9.0/24"]))
    assert excluded["entries"] == 0 and excluded["omitted"]["excluded"] == 1
    mapped_list = rules_with(FAZ_ABUSE_OWN_RANGES=["::ffff:8.8.9.0/120"])
    assert render([candidate("8.8.9.9")], mapped_list)["omitted"]["excluded"] == 1
    # a duplicate across the two spellings is one entry
    both = render([candidate(mapped), candidate("8.8.9.9")], min_confidence="low")
    assert both["entries"] == 1 and both["omitted"]["duplicate"] == 1


def test_the_output_gate_alone_stops_a_scoped_address(monkeypatch) -> None:
    """With the parser made permissive, the gate still refuses the entry."""
    monkeypatch.setattr(ex, "parse_address", lambda v: ipaddress.ip_address(v))
    monkeypatch.setattr(ac.ExclusionRules, "reason", lambda self, v: None)
    for fmt in ex.FORMATS:
        out = render(
            [candidate("2606:4700::1%eth0"), candidate("8.8.4.4")], fmt=fmt, min_confidence="low"
        )
        assert "%" not in out["export_text"] and "eth0" not in out["export_text"], fmt
        assert out["entries"] == 1 and out["omitted"]["invalid"] == 1


def test_a_csv_cell_has_no_control_characters_or_formula_lead() -> None:
    c = candidate("8.8.4.4")
    c.reasons = ["=cmd|' /C calc'!A0\r\nnext", "ok\x00"]
    t = render([c], fmt="csv")["export_text"]
    assert "\r" not in t and "\x00" not in t
    assert "'=cmd" in t


# ------------------------------------------------------------ the entry paths


@pytest.mark.parametrize("param", ["sources", "exclude"])
@pytest.mark.parametrize("payload", PAYLOADS)
async def test_explicit_lists_refuse_a_payload_without_echoing_it(
    faz, param: str, payload: str
) -> None:
    out = await run_skill(
        "abuse_candidates", {"adom": "acme", "window": WINDOW, "export": "list", param: [payload]}
    )
    assert out["status"] == "error" and out["error"] == "invalid_skill_params"
    assert f"{param}[0] is not an IP address" in out["message"]
    assert payload not in out["message"] or payload == ""


async def test_a_payload_in_the_logs_is_counted_not_exported(faz) -> None:
    faz.rows = [*faz.rows, *many(80, START + 50, "2606:4700::1%eth0\nexecute reboot")]
    res = await run(export="list", export_min_confidence="low")
    assert any(e["srcip"] == UNPARSABLE and e["reason"] == "unparsable" for e in res["excluded"])
    assert "eth0" not in str(res) and "execute" not in res["export"]["export_text"]
    assert body(res["export"]["export_text"]) == ["8.8.4.4", "4.4.4.4"]  # the real candidates


def test_the_exclusion_settings_refuse_a_payload() -> None:
    for payload in ("fe80::1%eth0", "2606:4700::1%a\nend", "８.８.４.４"):
        with pytest.raises(ValidationError, match="FAZ_ABUSE_OWN_RANGES"):
            Settings(FORTIANALYZER_HOST="x.local", FAZ_ABUSE_OWN_RANGES=payload)
        with pytest.raises(ValidationError, match="FAZ_AUTH_MGMT_RANGES"):
            Settings(FORTIANALYZER_HOST="x.local", FAZ_AUTH_MGMT_RANGES=payload)


def test_a_range_file_line_with_a_payload_names_the_line(tmp_path) -> None:
    f = tmp_path / "r.txt"
    f.write_text("8.8.8.8\n2606:4700::1%eth0\n")
    with pytest.raises(ValidationError, match=r"r\.txt line 2: '2606:4700::1%eth0'"):
        Settings(FORTIANALYZER_HOST="x.local", FAZ_ABUSE_ALLOWLIST=f"@{f}")


def test_auth_anomalies_paths_use_the_same_parser() -> None:
    assert aa.admin_source({"srcip": "2606:4700::1%a\nend", "ui": "https(2606:4700::1%x)"}) is None
    assert aa.admin_source({"srcip": "x", "ui": "https(8.8.4.4)"}) == "8.8.4.4"
    params = SimpleNamespace(window=None, last_hours=None, management_ranges=["fe80::1%eth0"])
    from fortianalyzer_mcp.skills.handlers import SkillParamError

    with pytest.raises(SkillParamError, match=r"management_ranges\[0\]"):
        aa._check_params(params)  # type: ignore[arg-type]


def test_the_abuse_feed_never_echoes_a_payload() -> None:
    rows: list[dict[str, Any]] = [
        {"srcip": p, "failures": 30, "distinct_users": 5, "label": "spray", "vpn_type": "ssl-web"}
        for p in ("2606:4700::1%eth0\nexecute reboot", "8.8.4.4\n")
    ] + [
        {
            "srcip": "8.8.8.8",
            "failures": 30,
            "distinct_users": 5,
            "label": "spray",
            "vpn_type": "ssl-web",
        }
    ]
    q = SimpleNamespace(ok=True, coverage="covered")
    ctx = SimpleNamespace(main=SimpleNamespace(time_range="a|b"))
    rules = rules_with()
    feed = aa.build_feed(rows, q, ctx, rules)  # type: ignore[arg-type]
    assert sorted(f["srcip"] for f in feed) == ["8.8.8.8", UNPARSABLE]
    bad = next(f for f in feed if f["srcip"] == UNPARSABLE)
    assert bad["eligible"] is False and bad["ineligible_reason"] == "unparsable"
    assert bad["signal"]["value"]["failures"] == 60  # both rows counted, not dropped
    assert "execute" not in str(feed)
