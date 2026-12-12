"""The offline kit: the network guard blocks, and the estate answers as described."""

import socket

import pytest

from fortianalyzer_mcp.tools import log_tools
from tests.estate import AFTER, AFTER_RANGE, BEFORE, GAP, SCANNER, epoch


def test_connect_is_refused() -> None:
    with socket.socket() as sock, pytest.raises(RuntimeError, match=r"socket\.connect\(\) to"):
        sock.connect(("203.0.113.5", 443))


def test_connect_ex_is_refused() -> None:
    with socket.socket() as sock, pytest.raises(RuntimeError, match=r"socket\.connect_ex\(\) to"):
        sock.connect_ex(("203.0.113.5", 443))


def test_dns_lookup_is_refused() -> None:
    with pytest.raises(RuntimeError, match=r"socket\.getaddrinfo\(\) DNS lookup of 'example\.com'"):
        socket.getaddrinfo("example.com", 443)


def test_loopback_is_allowed() -> None:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        socket.create_connection(server.getsockname(), timeout=1).close()


@pytest.mark.allow_network
def test_opt_out_marker_reaches_the_resolver() -> None:
    # An invalid name fails inside the real resolver, not in the guard.
    with pytest.raises(socket.gaierror):
        socket.getaddrinfo("name.invalid", 443)


async def test_log_search_filters_by_window_and_field(estate_faz) -> None:
    result = await log_tools.query_logs(
        adom="acme",
        logtype="traffic",
        time_range=AFTER_RANGE,
        filter=f"srcip=={SCANNER} and action==deny",
        limit=1000,
        fields=["*"],
    )
    rows = result["logs"]
    assert rows and {r["srcip"] for r in rows} == {SCANNER}
    assert all(epoch(AFTER["start"]) <= r["itime"] < epoch(AFTER["end"]) for r in rows)


def test_the_gap_and_the_two_windows(estate_faz) -> None:
    def count(dev: str) -> int:
        return sum(
            1 for r in estate_faz.rows if r["devname"] == dev and GAP[0] <= r["itime"] < GAP[1]
        )

    assert count("FGT-ACME-02") == 0
    assert count("FGT-ACME-01") > 0
    scanner = [
        r for r in estate_faz.rows if r.get("srcip") == SCANNER and r["logtype"] == "traffic"
    ]
    before = sum(1 for r in scanner if r["itime"] < epoch(BEFORE["end"]))
    assert len(scanner) - before > before


async def test_fortiview_top_sources_is_exact(estate_faz) -> None:
    start = await estate_faz.fortiview_run("acme", "top-sources", time_range=BEFORE)
    top = (await estate_faz.fortiview_fetch("acme", "top-sources", start["tid"]))["data"]
    assert sum(r["sessions"] for r in top) == len(
        estate_faz.select("acme", "traffic", None, BEFORE, None)
    )


async def test_a_missing_window_raises_naming_the_method(estate_faz) -> None:
    with pytest.raises(ValueError, match="fortiview_run"):
        await estate_faz.fortiview_run("acme", "top-sources")
    with pytest.raises(ValueError, match="logsearch_start"):
        await estate_faz.logsearch_start("acme", "traffic", None, {})


async def test_a_device_from_list_devices_scopes_the_search(estate_faz) -> None:
    dev = (await estate_faz.list_devices("acme"))[1]  # carries "name", not "devname"
    tid = (await estate_faz.logsearch_start("acme", "traffic", [dev], AFTER))["tid"]
    rows = (await estate_faz.logsearch_fetch("acme", tid, limit=10000))["data"]
    assert rows and {r["devname"] for r in rows} == {dev["name"]}
    tid = (await estate_faz.logsearch_start("acme", "traffic", [dev["name"]], AFTER))["tid"]
    assert (await estate_faz.logsearch_fetch("acme", tid, limit=10000))["data"] == rows
    stats = (await estate_faz.get_logstats("acme", [dev]))["data"]
    assert [s["devname"] for s in stats] == [dev["name"]]


async def test_an_unknown_device_matches_nothing(estate_faz) -> None:
    tid = (await estate_faz.logsearch_start("acme", "traffic", [{"devname": "NOPE"}], AFTER))["tid"]
    assert (await estate_faz.logsearch_fetch("acme", tid))["data"] == []


async def test_unknown_adom_tid_and_view_raise(estate_faz) -> None:
    with pytest.raises(ValueError, match="unknown ADOM"):
        await estate_faz.list_devices("nope")
    with pytest.raises(ValueError, match="unknown tid"):
        await estate_faz.logsearch_fetch("acme", 1)
    with pytest.raises(ValueError, match="unsupported view"):
        await estate_faz.fortiview_run("acme", "top-nothing", time_range=AFTER)
