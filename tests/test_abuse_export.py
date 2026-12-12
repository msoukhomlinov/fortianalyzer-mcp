"""``abuse_candidates`` export (#30): review-only text, exclusions that cannot be bypassed.

Offline, over the same estate as ``test_skill_abuse_candidates``. Not verified on a real
appliance: the FortiOS syntax assumptions listed in ``skills/abuse_export.py``.
"""

# ruff: noqa: F811  (the faz fixture is imported, then named as a parameter)
from __future__ import annotations

import csv
import io
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.wrapper import OutputMasker
from fortianalyzer_mcp.result_cap import install_result_cap
from fortianalyzer_mcp.skills import abuse_candidates as ac
from fortianalyzer_mcp.skills import abuse_export as ex
from fortianalyzer_mcp.skills.models import AbuseCandidate, AbuseCandidatesResult, AbuseSignal
from fortianalyzer_mcp.skills.runner import run_skill
from fortianalyzer_mcp.utils.config import Settings, get_settings
from tests.test_skill_abuse_candidates import (
    CDN_P,
    MONITOR,
    SCAN,
    UDP_SRC,
    WINDOW,
    faz,  # noqa: F401
    run,
)

NOW = datetime(2024, 3, 2, 0, 0, tzinfo=UTC)
KEY = "2DE79D232DF5585D68CE47882AE256D6"
STATEMENT = "review before applying; nothing was applied"


# ------------------------------------------------------------ helpers


def candidate(
    ip: str, band: str = "high", score: float = 80.0, seen: bool = True
) -> AbuseCandidate:
    sigs = [
        AbuseSignal(
            id="denied_sessions", kind="volume", available=True, value={"denied_rows": 172},
            exactness="exact", coverage="covered", query="q", window="w", weight=25,
        ),
    ]  # fmt: skip
    if seen:
        sigs.append(
            AbuseSignal(
                id="persistence", kind="persistence", available=True,
                value={"subwindows": [
                    {"window": "2024-03-01 00:00:00|2024-03-01 06:00:00", "state": "absent"},
                    {"window": "2024-03-01 06:00:00|2024-03-01 12:00:00", "state": "present"},
                    {"window": "2024-03-01 12:00:00|2024-03-01 18:00:00", "state": "present"},
                ]},
                exactness="exact", coverage="covered", query="q", window="w", weight=20,
            )
        )  # fmt: skip
    return AbuseCandidate(
        srcip=ip, rank=0, band=band, score=score, score_possible=45,  # type: ignore[arg-type]
        classes_fired=["volume", "persistence"], reasons=["two classes fired"], signals=sigs,
    )  # fmt: skip


def result_of(cands: list[AbuseCandidate], partial: bool = False) -> AbuseCandidatesResult:
    return AbuseCandidatesResult(
        adom="acme",
        window={"start": "2024-03-01 00:00:00", "end": "2024-03-02 00:00:00", "timezone": "UTC"},
        scope={}, discovery={"bounded": partial}, thresholds={}, scoring={},
        coverage={"status": "covered"}, candidates=cands, candidates_total=len(cands),
        counts={}, excluded=[], excluded_total=0, excluded_counts={}, below_threshold={},
        not_assessed=[], summary=[], queries_used=1, queries_max=2, partial=partial,
    )  # fmt: skip


def rules_with(**lists: list[str]) -> ac.ExclusionRules:
    s = Settings(FORTIANALYZER_HOST="x.local")
    for name, nets in lists.items():
        setattr(s, name, nets)
    return ac.build_rules(s, ac.Nets([]))


#: Cap for tests that export more than the helper default of 50 entries.
HIGH_CAP = 500


def render(cands: list[AbuseCandidate], rules: Any = None, **kw: Any) -> dict[str, Any]:
    partial = kw.pop("partial", False)
    args: dict[str, Any] = {
        "fmt": "list", "min_confidence": "high", "max_entries": 50, "aggregate": "none",
        "prefix": None, "masking": "off", "now": NOW,
    }  # fmt: skip
    args.update(kw)
    return ex.build_export(result_of(cands, partial), rules or rules_with(), **args)


def body(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln and not ln.startswith("#")]


NAME = re.compile(r"[A-Za-z0-9_-]{1,79}")
LINT_OK = re.compile(
    r"^(?:config firewall (?:address6?|addrgrp6?)"
    r'|    edit "[A-Za-z0-9_-]{1,79}"'
    r"|        set (?:subnet \d{1,3}(?:\.\d{1,3}){3}/\d{1,2}|ip6 [0-9a-f:]+/\d{1,3})"
    r'|        set comment "[A-Za-z0-9 .,:;_=/()+-]{0,200}"'
    r'|        (?:set|append) member(?: "[A-Za-z0-9_-]{1,79}")+'
    r"|    next|end)$"
)


def lint_cli(text: str) -> list[str]:
    """Errors in a FortiOS snippet: only the constructs we emit, balanced, valid names."""
    errors = []
    depth = 0
    for n, ln in enumerate(body(text), 1):
        if not LINT_OK.match(ln):
            errors.append(f"line {n}: {ln!r}")
        if ln.startswith("config "):
            depth += 1
        if ln == "end":
            depth -= 1
        if re.search(r"\b(execute|exec|diagnose)\b", ln):
            errors.append(f"line {n}: forbidden command")
    if depth:
        errors.append("unbalanced config/end")
    return errors


# ------------------------------------------------------------ the safety invariants


@pytest.mark.parametrize(
    "ip",
    ["10.1.2.3", "100.64.0.9", "127.0.0.1", "169.254.1.1", "224.0.0.5", "192.0.2.7",
     "198.51.100.1", "203.0.113.9", "192.168.1.1", "172.16.5.5", "240.0.0.1", "0.0.0.1",
     "fc00::1", "fe80::1", "2001:db8::1", "ff02::1", "::ffff:10.0.0.1", "::1"],
)  # fmt: skip
def test_no_private_or_special_purpose_address_is_ever_exported(ip: str) -> None:
    for fmt in ex.FORMATS:
        out = render([candidate(ip), candidate("8.8.4.4")], fmt=fmt, min_confidence="low")
        assert ip not in out["export_text"].replace("8.8.4.4", ""), (fmt, ip)
        assert out["entries"] == 1 and out["omitted"]["excluded"] == 1


@pytest.mark.parametrize(
    "setting",
    ["FAZ_ABUSE_OWN_RANGES", "FAZ_ABUSE_CUSTOMER_RANGES", "FAZ_ABUSE_PARTNER_RANGES",
     "FAZ_ABUSE_ALLOWLIST", "FAZ_ABUSE_CDN_RANGES"],
)  # fmt: skip
def test_an_address_in_any_exclusion_list_is_dropped_and_counted(setting: str) -> None:
    rules = rules_with(**{setting: ["9.9.9.0/24"]})
    for fmt in ex.FORMATS:
        out = render([candidate("9.9.9.9"), candidate("8.8.4.4")], rules, fmt=fmt)
        assert "9.9.9.9" not in out["export_text"] and "8.8.4.4" in out["export_text"]
        assert out["omitted"] == {
            "below_confidence": 0, "excluded": 1, "duplicate": 0, "invalid": 0,
        }  # fmt: skip


def test_the_caller_exclude_list_is_part_of_the_same_engine() -> None:
    s = Settings(FORTIANALYZER_HOST="x.local")
    rules = ac.build_rules(s, ac._validate_exclude(["8.8.4.4/32"]))
    out = render([candidate("8.8.4.4")], rules)
    assert out["entries"] == 0 and out["omitted"]["excluded"] == 1


def test_export_asks_the_scoring_engine_for_every_candidate(monkeypatch) -> None:
    """Shared engine: one change to ExclusionRules.reason changes the export too."""
    asked: list[str] = []
    real = ac.ExclusionRules.reason

    def spy(self: Any, value: str) -> Any:
        asked.append(value)
        return real(self, value)

    monkeypatch.setattr(ac.ExclusionRules, "reason", spy)
    render([candidate("8.8.4.4"), candidate("1.1.1.1")])
    assert asked == ["8.8.4.4", "1.1.1.1"]
    monkeypatch.setattr(ac.ExclusionRules, "reason", lambda self, value: ("own_range", ""))
    assert render([candidate("8.8.4.4")])["entries"] == 0


async def test_an_excluded_address_passed_explicitly_never_reaches_an_export(faz) -> None:
    low = {"export_min_confidence": "low", "export_max_entries": 500}
    for fmt in ex.FORMATS:
        res = await run(
            export=fmt, sources=[MONITOR, CDN_P, "10.0.0.5", "100.64.1.1"], exclude=[UDP_SRC], **low
        )
        text = res["export"]["export_text"]
        for banned in (MONITOR, CDN_P, "10.0.0.5", "100.64.1.1", UDP_SRC):
            assert banned not in text, (fmt, banned)
        assert SCAN in text
    reasons = {e["srcip"]: e["reason"] for e in res["excluded"]}
    assert reasons[MONITOR] == "allowlist" and reasons["10.0.0.5"] == "non_public"


async def test_the_fake_client_saw_reads_only(faz) -> None:
    await run(export="fortios_cli", export_min_confidence="low")
    names = {n for n, _ in faz.calls}
    assert names
    writers = [n for n in names if not n.startswith(("get_", "list_", "logsearch_", "ensure_"))]
    assert not writers, writers
    assert "logsearch_start" in names


# ------------------------------------------------------------ formats


async def test_list_and_feed_are_one_address_per_line_with_a_header(faz) -> None:
    for fmt in ("list", "feed"):
        res = await run(export=fmt)
        e = res["export"]
        assert e["status"] == "ready" and e["format"] == fmt and e["entries"] == 1
        assert body(e["export_text"]) == [SCAN]
        assert e["statement"] == STATEMENT and STATEMENT in e["export_text"]
        assert e["export_text"].startswith("# abuse_candidates export")
        assert "source skill: abuse_candidates, adom acme" in e["export_text"]
        assert "window: 2024-03-01 00:00:00 to 2024-03-02 00:00:00" in e["export_text"]
        stamp = re.search(r"generated: (\S+) \(UTC\)", e["export_text"]).group(1)  # type: ignore[union-attr]
        assert datetime.fromisoformat(stamp).utcoffset().total_seconds() == 0  # type: ignore[union-attr]
        assert e["generated_at"] == stamp


async def test_default_confidence_is_high_only_and_the_rest_is_counted(faz) -> None:
    high = (await run(export="list"))["export"]
    low = (await run(export="list", export_min_confidence="low"))["export"]
    assert low["entries"] > high["entries"] == 1
    assert high["omitted"]["below_confidence"] == low["entries"] - 1
    assert low["omitted"]["below_confidence"] == 0
    mid = (await run(export="list", export_min_confidence="medium"))["export"]
    assert high["entries"] <= mid["entries"] <= low["entries"]


async def test_csv_has_the_evidence_columns(faz) -> None:
    res = await run(export="csv", export_min_confidence="low")
    rows = list(csv.reader(io.StringIO("\n".join(body(res["export"]["export_text"])))))
    assert tuple(rows[0]) == ex.CSV_COLUMNS
    assert len(rows) - 1 == res["export"]["entries"]
    mine = next(r for r in rows[1:] if r[0] == SCAN)
    assert mine[2] == "high" and float(mine[1]) > 60 and mine[5] == "acme" and mine[6]
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", mine[3])  # first_seen measured
    assert "sub-window boundaries" in res["export"]["export_text"]


def test_csv_leaves_first_and_last_seen_empty_when_unmeasured_and_fills_them_otherwise() -> None:
    out = render([candidate("8.8.4.4"), candidate("1.1.1.1", seen=False)], fmt="csv")
    rows = list(csv.reader(io.StringIO("\n".join(body(out["export_text"])))))
    assert rows[1][3:5] == ["2024-03-01 06:00:00", "2024-03-01 18:00:00"]
    assert rows[2][3:5] == ["", ""]


async def test_fortios_cli_passes_the_lint_and_is_config_text_only(faz) -> None:
    res = await run(export="fortios_cli", export_min_confidence="low")
    text = res["export"]["export_text"]
    assert lint_cli(text) == []
    assert 'config firewall address\n    edit "faz-abuse-001"' in text
    assert f"set subnet {SCAN}/32" in text and 'set comment "high score' in text
    assert "2024-03-02" in text and 'edit "faz-abuse-grp"' in text
    assert res["export"]["name_prefix"] == "faz-abuse"
    assert not re.search(r"\b(execute|exec)\b", text)


def test_fortios_cli_ipv6_and_group_members_and_comment_quoting() -> None:
    c6 = candidate("2606:4700::1111", band="medium")
    c4 = candidate("8.8.4.4")
    c4.reasons = ['quote " back\\slash $x `y` ?']
    out = render([c4, c6], fmt="fortios_cli", min_confidence="medium")
    assert lint_cli(out["export_text"]) == []
    t = out["export_text"]
    assert "config firewall address6" in t and "set ip6 2606:4700::1111/128" in t
    assert "config firewall addrgrp6" in t and 'edit "faz-abuse6-grp"' in t


def test_a_long_group_uses_append_and_stays_lint_clean() -> None:
    cands = [candidate(f"8.8.{i // 250}.{i % 250 + 1}") for i in range(120)]
    out = render(cands, fmt="fortios_cli", max_entries=HIGH_CAP)
    assert out["status"] == "ready", out["message"]
    t = out["export_text"]
    assert lint_cli(t) == []
    assert t.count("set member") == 1 and t.count("append member") == 2
    assert t.count("        set member") + t.count("        append member") == 3


def test_the_lint_itself_rejects_what_it_should() -> None:
    bad = 'config firewall address\n    edit "x y"\n        set comment "a"b"\n    next\nend\nexecute reboot'
    assert len(lint_cli(bad)) >= 3
    assert lint_cli("config firewall address") == ["unbalanced config/end"]


# ------------------------------------------------------------ names


@pytest.mark.parametrize(
    ("raw", "want"),
    [(None, "faz-abuse"), ("", "faz-abuse"), ("my rules!", "my-rules"), ("$$$", "faz-abuse"),
     ("a" * 90, "a" * 40), ("-x_", "x"), ("acme/blocks; rm", "acme-blocks-rm")],
)  # fmt: skip
def test_prefix_is_sanitised_and_bounded(raw: str | None, want: str) -> None:
    assert ex.safe_prefix(raw) == want


def test_every_name_is_valid_unique_and_within_the_limit() -> None:
    cands = [candidate(f"8.8.{i // 250}.{i % 250 + 1}") for i in range(300)]
    cands += [candidate("2606:4700::1"), candidate("8.8.0.1")]  # a duplicate address
    out = render(cands, fmt="fortios_cli", max_entries=HIGH_CAP, prefix="p" * 90 + "!!")
    assert out["status"] == "ready", out["message"]
    names = re.findall(r'edit "([^"]+)"', out["export_text"])
    assert len(names) == len(set(names)) == out["entries"] + 2  # + two groups
    assert all(NAME.fullmatch(n) and len(n) <= ex.NAME_MAX for n in names)
    assert out["entries"] == 301 and out["omitted"]["duplicate"] == 1  # collapsed and counted
    assert (
        out["export_text"]
        == render(cands, fmt="fortios_cli", max_entries=HIGH_CAP, prefix="p" * 92)["export_text"]
    )


def test_the_prefix_setting_is_validated() -> None:
    assert Settings(FORTIANALYZER_HOST="x.local").FAZ_EXPORT_NAME_PREFIX == "faz-abuse"
    for bad in ("", "a b", "x" * 41, "-x", "a;b"):
        with pytest.raises(ValidationError, match="FAZ_EXPORT_NAME_PREFIX"):
            Settings(FORTIANALYZER_HOST="x.local", FAZ_EXPORT_NAME_PREFIX=bad)


# ------------------------------------------------------------ aggregation, caps


def block(prefix: str, n: int = 256) -> list[AbuseCandidate]:
    return [candidate(f"{prefix}.{i}") for i in range(n)]


def test_a_24_is_aggregated_only_when_asked_and_only_when_all_256_are_candidates() -> None:
    full = block("8.8.4")
    asked = render(full, fmt="list", aggregate="/24", max_entries=HIGH_CAP)
    assert asked["status"] == "ready", asked["message"]
    assert body(asked["export_text"]) == ["8.8.4.0/24"] and asked["aggregated_blocks"] == 1
    assert "1 /24 block(s) aggregated" in asked["export_text"]
    not_asked = render(full, fmt="list", max_entries=HIGH_CAP)
    assert not_asked["status"] == "ready", not_asked["message"]
    assert not_asked["entries"] == 256 and not_asked["aggregated_blocks"] == 0
    short = render(block("8.8.4", 255), fmt="list", aggregate="/24", max_entries=HIGH_CAP)
    assert short["status"] == "ready", short["message"]
    assert short["entries"] == 255 and short["aggregated_blocks"] == 0
    assert "8.8.4.0/24" not in short["export_text"]


def test_a_24_with_one_excluded_or_weaker_address_is_not_aggregated() -> None:
    rules = rules_with(FAZ_ABUSE_PARTNER_RANGES=["8.8.4.77"])
    out = render(block("8.8.4"), rules, aggregate="/24", max_entries=HIGH_CAP)
    assert out["status"] == "ready", out["message"]
    assert out["entries"] == 255 and out["omitted"]["excluded"] == 1
    weak = block("8.8.4")
    weak[5] = candidate("8.8.4.5", band="low")
    out = render(weak, aggregate="/24", max_entries=HIGH_CAP)  # high only: the low one is filtered
    assert out["status"] == "ready", out["message"]
    assert out["entries"] == 255 and out["aggregated_blocks"] == 0


def test_aggregate_in_cli_names_the_weakest_band_and_csv_is_never_aggregated() -> None:
    cands = block("8.8.4")
    cands[0] = candidate("8.8.4.0", band="medium")
    cli = render(cands, fmt="fortios_cli", aggregate="/24", min_confidence="medium", max_entries=9)
    assert (
        "set subnet 8.8.4.0/24" in cli["export_text"]
        and "aggregate of 256 candidates, weakest medium" in cli["export_text"]
    )
    assert lint_cli(cli["export_text"]) == []
    csv_out = render(block("8.8.4"), fmt="csv", aggregate="/24", max_entries=HIGH_CAP)
    assert csv_out["status"] == "ready", csv_out["message"]
    assert csv_out["entries"] == 256 and csv_out["aggregated_blocks"] == 0


def test_over_the_entry_cap_is_refused_whole_never_truncated() -> None:
    out = render([candidate(f"8.8.4.{i}") for i in range(10)], max_entries=9)
    assert out["status"] == "refused" and out["export_text"] is None and out["entries"] == 0
    assert out["qualifying"] == 10 and "over export_max_entries=9" in out["message"]
    assert "nothing was truncated" in out["message"]
    assert render([candidate(f"8.8.4.{i}") for i in range(9)], max_entries=9)["entries"] == 9


async def test_the_entry_cap_through_the_skill(faz) -> None:
    res = await run(export="list", export_min_confidence="low", export_max_entries=1)
    assert res["export"]["status"] == "refused" and res["export"]["export_text"] is None
    assert res["candidates"]  # the ranked result itself is still complete


def test_no_candidate_gives_an_empty_export_with_a_header_not_silence() -> None:
    out = render([])
    assert out["status"] == "empty" and out["entries"] == 0 and STATEMENT in out["export_text"]
    assert out["message"] and body(out["export_text"]) == []


# ------------------------------------------------------------ completeness, header


def test_a_partial_run_is_labelled_partial_and_a_complete_one_is_not() -> None:
    cands = [candidate("8.8.4.4")]
    part = ex.build_export(
        result_of(cands, partial=True), rules_with(), fmt="list", min_confidence="high",
        max_entries=5, aggregate="none", prefix=None, masking="off", now=NOW,
    )  # fmt: skip
    full = render(cands)
    assert (
        part["partial"] is True and "completeness: PARTIAL, not a full list" in part["export_text"]
    )
    assert "completeness: complete" not in part["export_text"]
    assert (
        full["partial"] is False
        and "completeness: complete for the window read" in full["export_text"]
    )
    assert "PARTIAL" not in full["export_text"]


async def test_the_scenario_run_is_partial_and_so_is_its_export(faz) -> None:
    res = await run(export="list")
    assert res["partial"] is True and "completeness: PARTIAL" in res["export"]["export_text"]
    assert res["export"]["partial"] is True


async def test_the_export_comes_from_the_final_candidate_structure(faz) -> None:
    res = await run(export="csv", export_min_confidence="low")
    rows = list(csv.reader(io.StringIO("\n".join(body(res["export"]["export_text"])))))[1:]
    want = [(c["srcip"], f"{c['score']:g}", c["band"]) for c in res["candidates"]]
    assert [(r[0], r[1], r[2]) for r in rows] == want
    assert res["candidates_trimmed"] == 0
    assert f"entries: {len(rows)}" in res["export"]["export_text"]


def test_a_naive_clock_is_refused() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        render([candidate("8.8.4.4")], now=datetime(2024, 3, 2))


def test_the_clock_is_written_in_utc_whatever_zone_it_came_in() -> None:
    from datetime import timedelta, timezone

    out = render(
        [candidate("8.8.4.4")], now=datetime(2024, 3, 2, 10, tzinfo=timezone(timedelta(hours=10)))
    )
    assert out["generated_at"] == "2024-03-02T00:00:00+00:00"


# ------------------------------------------------------------ result cap


async def test_an_export_over_the_cap_is_the_structured_overflow_error_not_a_cut_list(
    faz, monkeypatch
) -> None:
    async def tool(**kw: Any) -> dict[str, Any]:
        return await run_skill("abuse_candidates", {"adom": "acme", "window": WINDOW, **kw})

    from fortianalyzer_mcp.result_cap import serialised_size

    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", 0)  # no self-trimming
    size = serialised_size(await tool(export="none", export_min_confidence="low"))
    server = MCPServer("t")
    install_result_cap(server, size + 100)
    capped = server.tool()(tool)
    out = await capped(export="list", export_min_confidence="low")
    assert out["error"] == "RESULT_TOO_LARGE" and "export" not in out
    assert out["cap_bytes"] == size + 100 and out["attempted_bytes"] > size + 100
    plain = await capped()  # the same run without an export fits
    assert plain["status"] == "success" and plain["result"]["export"] is None


# ------------------------------------------------------------ masking


def envelope(res: dict[str, Any]) -> dict[str, Any]:
    return {"status": "success", "skill": "abuse_candidates", "result": res}


async def test_with_masking_on_the_default_is_tokens_plus_instructions(faz, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "MASKING_ENABLED", True)
    monkeypatch.setattr(s, "FAZ_EXPORT_UNMASKED", False)
    assert s.FAZ_EXPORT_UNMASKED is False
    res = await run(export="fortios_cli")
    e = res["export"]
    assert e["masking"] == "masked" and "masking tokens" in e["export_text"]
    assert "FAZ_EXPORT_UNMASKED=true" in e["export_text"]
    masked = OutputMasker(FPEEngine(KEY)).mask_tool_result(envelope(res), "t")
    out = masked["result"]["export"]["export_text"]
    assert SCAN not in out and "masking tokens" in out and STATEMENT in out
    assert SCAN not in str(masked)
    assert "set subnet ip4-" in out  # tokens stand where addresses were: not appliable


async def test_the_unmasked_setting_lets_only_the_export_text_out(faz, monkeypatch) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "MASKING_ENABLED", True)
    monkeypatch.setattr(s, "FAZ_EXPORT_UNMASKED", True)
    res = await run(export="list")
    assert res["export"]["masking"] == "unmasked_by_setting"
    assert "masking tokens" not in res["export"]["export_text"]
    masked = OutputMasker(FPEEngine(KEY)).mask_tool_result(envelope(res), "t")
    assert body(masked["result"]["export"]["export_text"]) == [SCAN]
    assert masked["result"]["candidates"][0]["srcip"] != SCAN  # the rest stays masked
    assert SCAN not in str(masked["result"]["candidates"])


async def test_the_setting_alone_unmasks_nothing_else_and_nothing_with_masking_off(
    faz, monkeypatch
) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "MASKING_ENABLED", False)
    monkeypatch.setattr(s, "FAZ_EXPORT_UNMASKED", True)
    assert (await run(export="list"))["export"]["masking"] == "off"
    # a forged label with the setting off is masked like anything else
    monkeypatch.setattr(s, "FAZ_EXPORT_UNMASKED", False)
    forged = envelope({"export": {"masking": "unmasked_by_setting", "export_text": f"{SCAN}\n"}})
    masked = OutputMasker(FPEEngine(KEY)).mask_tool_result(forged, "t")
    assert SCAN not in str(masked)
    other = {"status": "success", "skill": "vpn_health", "result": forged["result"]}
    monkeypatch.setattr(s, "FAZ_EXPORT_UNMASKED", True)
    assert SCAN not in str(OutputMasker(FPEEngine(KEY)).mask_tool_result(other, "t"))


async def test_a_masked_candidate_list_round_trips_into_the_export(faz, monkeypatch) -> None:
    from fortianalyzer_mcp.masking.unmask import ArgUnmasker

    engine = FPEEngine(KEY)
    token = OutputMasker(engine, mask_device_identity=True).mask_result(
        {"candidates": [{"srcip": SCAN}]}
    )["candidates"][0]["srcip"]
    back = ArgUnmasker(engine).unmask_args({"sources": [token], "export": "list"})
    assert back["sources"] == [SCAN]
    res = await run(**back, top_n=1)
    assert body(res["export"]["export_text"]) == [SCAN]


# ------------------------------------------------------------ exclusion settings


def settings_with(**kw: Any) -> Settings:
    return Settings(FORTIANALYZER_HOST="x.local", **kw)


def test_the_canonical_names_stay_and_files_are_read_once_at_load(tmp_path) -> None:
    f = tmp_path / "own.txt"
    f.write_text("# own\n203.0.113.5/24  # host bits\n\n8.8.8.8\n2606:4700::1234/32\n")
    g = tmp_path / "acme.txt"
    g.write_text("9.9.9.0/24\n")
    s = settings_with(FAZ_ABUSE_OWN_RANGES=f"@{f}, 1.1.1.1", FAZ_ABUSE_CUSTOMER_RANGES=f"@{g},@{g}")
    assert s.FAZ_ABUSE_OWN_RANGES == [
        "203.0.113.0/24",
        "8.8.8.8/32",
        "2606:4700::/32",
        "1.1.1.1/32",
    ]
    assert s.FAZ_ABUSE_CUSTOMER_RANGES == ["9.9.9.0/24"]
    f.write_text("not read again\n")  # the loaded list does not follow the file
    assert "203.0.113.0/24" in s.FAZ_ABUSE_OWN_RANGES
    assert s.FAZ_ABUSE_PARTNER_RANGES == [] and s.FAZ_ABUSE_ALLOWLIST == []


def test_a_bad_line_names_the_setting_the_file_and_the_line(tmp_path) -> None:
    f = tmp_path / "p.txt"
    f.write_text("8.8.8.8\n\nnot-a-cidr\n")
    with pytest.raises(ValidationError) as err:
        settings_with(FAZ_ABUSE_PARTNER_RANGES=f"@{f}")
    msg = str(err.value)
    assert "FAZ_ABUSE_PARTNER_RANGES" in msg and f"{f} line 3" in msg and "'not-a-cidr'" in msg


def test_a_missing_file_is_a_clear_error(tmp_path) -> None:
    with pytest.raises(ValidationError, match=r"FAZ_ABUSE_ALLOWLIST: cannot read .*nope\.txt"):
        settings_with(FAZ_ABUSE_ALLOWLIST=f"@{tmp_path}/nope.txt")
    with pytest.raises(ValidationError, match="'@' must be followed by a file path"):
        settings_with(FAZ_ABUSE_ALLOWLIST="@")


def test_an_oversized_or_overlong_file_is_refused(tmp_path) -> None:
    big = tmp_path / "big.txt"
    big.write_text("# " + "x" * 1_100_000)
    with pytest.raises(
        ValidationError, match=r"FAZ_ABUSE_CDN_RANGES: .*big\.txt is \d+ bytes, over"
    ):
        settings_with(FAZ_ABUSE_CDN_RANGES=f"@{big}")
    many = tmp_path / "many.txt"
    many.write_text("\n".join(str(ipaddress.ip_address(0x08000000 + i)) for i in range(10001)))
    with pytest.raises(ValidationError, match="holds more than 10000 entries"):
        settings_with(FAZ_ABUSE_CDN_RANGES=f"@{many}")
    binary = tmp_path / "bin.txt"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ValidationError, match="not UTF-8 text"):
        settings_with(FAZ_ABUSE_CDN_RANGES=f"@{binary}")


def test_an_inline_bad_cidr_and_the_inline_cap_still_hold() -> None:
    with pytest.raises(ValidationError, match=r"FAZ_ABUSE_OWN_RANGES: '300.1.1.1' is not"):
        settings_with(FAZ_ABUSE_OWN_RANGES="1.1.1.1,300.1.1.1")
    with pytest.raises(ValidationError, match="lists more than 500 entries"):
        settings_with(
            FAZ_ABUSE_OWN_RANGES=",".join(f"8.8.{i // 250}.{i % 250}" for i in range(501))
        )


def test_ranges_from_a_file_reach_the_export_engine(tmp_path) -> None:
    f = tmp_path / "keep.txt"
    f.write_text("8.8.4.0/24\n")
    s = settings_with(FAZ_ABUSE_ALLOWLIST=f"@{f}")
    out = render([candidate("8.8.4.4"), candidate("1.1.1.1")], ac.build_rules(s, ac.Nets([])))
    assert body(out["export_text"]) == ["1.1.1.1"] and out["omitted"]["excluded"] == 1


def test_a_measured_zero_is_written_as_zero_and_a_missing_count_is_left_out() -> None:
    zero = candidate("8.8.4.4")
    zero.signals[0].value = {"denied_rows": 0}
    missing = candidate("1.1.1.1")
    missing.signals[0].available = False
    t = render([zero, missing], fmt="fortios_cli")["export_text"]
    assert "high score 80; denied 0;" in t
    assert t.count("denied ") == 1


async def test_the_unmasked_hold_needs_the_skills_own_label_and_the_setting(
    faz, monkeypatch
) -> None:
    monkeypatch.setattr(get_settings(), "FAZ_EXPORT_UNMASKED", True)
    res = envelope({"export": {"masking": "masked", "export_text": f"{SCAN}\n"}})
    assert SCAN not in str(OutputMasker(FPEEngine(KEY)).mask_tool_result(res, "t"))


async def test_an_export_is_never_trimmed_to_the_cap_but_a_plain_run_is(faz, monkeypatch) -> None:
    from fortianalyzer_mcp.result_cap import serialised_size

    base = await run(export="none", export_min_confidence="low")
    assert base["candidates_trimmed"] == 0 and len(base["candidates"]) > 1
    # a cap well under the plain result: the plain run trims candidates to fit
    monkeypatch.setattr(get_settings(), "FAZ_MAX_RESULT_BYTES", int(serialised_size(base) * 0.6))
    assert (await run())["candidates_trimmed"] > 0
    with_export = await run(export="list", export_min_confidence="low")
    assert with_export["candidates_trimmed"] == 0
    assert len(with_export["candidates"]) == len(base["candidates"])
    assert with_export["export"]["entries"] == len(base["candidates"])
