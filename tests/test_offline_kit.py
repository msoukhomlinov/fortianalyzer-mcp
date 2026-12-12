"""The offline kit: the network guard blocks, and the estate answers as described."""

import socket

import pytest

from fortianalyzer_mcp.tools import log_tools
from tests.estate import AFTER, AFTER_RANGE, BEFORE, GAP, SCANNER, epoch


def test_connect_to_a_public_address_is_refused() -> None:
    with pytest.raises(RuntimeError, match="must not use the network"):
        socket.create_connection(("203.0.113.5", 443), timeout=1)


def test_dns_lookup_is_refused() -> None:
    with pytest.raises(RuntimeError, match="DNS lookup"):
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
