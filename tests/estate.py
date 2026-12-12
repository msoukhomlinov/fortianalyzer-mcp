"""The offline fixture kit: a synthetic estate and a fake FortiAnalyzer over it.

Everything here is deterministic and uses documentation address space only
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). ``EstateFaz`` is a duck-typed
stand-in for ``FortiAnalyzerClient`` (the ``estate_faz`` fixture in conftest.py
patches it in everywhere ``get_faz_client`` is imported). For HTTP-level
behaviour (pyFMG, login, bad replies) use ``tests/appliance_wire.py``'s ``wire``.

Scenario (all times UTC, ``itime`` is epoch seconds):

- ADOMs ``acme`` (FGT-ACME-01, FGT-ACME-02) and ``globex`` (FGT-GLX-01).
- Two windows: ``BEFORE`` 2024-03-01 00:00-12:00, ``AFTER`` 12:00-24:00.
- A config-change event on FGT-ACME-01 at 12:00 (policy 10 replaced by 11).
- A scanner (198.51.100.66) denied by policy 0 in both windows, more in AFTER.
- A CDN-like address (203.0.113.80) accepted on https in both windows.
- A logging gap: FGT-ACME-02 sends nothing 14:00-18:00 (inside AFTER).
- IPS (``attack``) and AV (``virus``) rows in AFTER only.
- VPN event rows (``logtype=event``, ``subtype=vpn``; see ``vpn_rows``): on FGT-ACME-01 a
  flapping site-to-site tunnel, a tunnel that goes down with phase 1 errors, a healthy one,
  an ADVPN shortcut, dial-up users with a failure spike in AFTER and an SSL-VPN login; on
  FGT-ACME-02 a flap-looking tunnel inside its logging gap (no finding may come from it).

VPN field names (``vpntunnel``, ``tunneltype``, ``xauthuser``, ``remip``, ``reason``) and the
``action``/``status`` values (``tunnel-up``, ``tunnel-down``, ``negotiate``, ``negotiate_error``,
``ssl-login-fail``) are NOT confirmed against a real appliance:
``docs/probes/2026-12-vpn-event-fields-PLAN.md``.

Authentication scenario (``auth_rows``, ADOM ``globex``, device FGT-GLX-01, issue #38): an XAuth password
spray (12 failures, 6 users, one source) followed by a success; half-open IKE (no user); EAP failures
against one user; SSL-VPN web and tunnel failures; failures below any threshold; admin logins from a
management and a non-management range; dial-up users with country history (``frank``, ``victim1``,
``hank``), one with none (``gina``) and one logging in from two sources at once (``ivy``). The
``srccountry`` field on VPN events and the ``ui``/``status`` values of admin logins are unconfirmed
(same probe plan, section for #38). Every address is documentation space, which the skills treat as
non-public; tests that need a public source rewrite them.

Field names come from ``src/fortianalyzer_mcp/query/fields.py`` and existing
tests. Not confirmed against a real appliance: ``itime`` as an epoch int on every
row, the ``sessions`` FortiView column (from conftest's MOCK_FORTIVIEW_RESULTS)
and the shape of ``logstats`` (the conftest shape is used).
"""

from __future__ import annotations

import calendar
import time
from typing import Any
from zoneinfo import ZoneInfo

from tests.conftest import MOCK_REPORT_STATE, MOCK_REPORT_TEMPLATES

BEFORE = {"start": "2024-03-01 00:00:00", "end": "2024-03-01 12:00:00"}
AFTER = {"start": "2024-03-01 12:00:00", "end": "2024-03-02 00:00:00"}
#: The ``start|end`` string form the tools accept.
BEFORE_RANGE = "|".join(BEFORE.values())
AFTER_RANGE = "|".join(AFTER.values())

SCANNER = "198.51.100.66"
CDN = "203.0.113.80"
CLIENTS = ("192.0.2.10", "192.0.2.11", "192.0.2.12")

DEVICES: dict[str, list[dict[str, Any]]] = {
    "acme": [
        {"name": "FGT-ACME-01", "sn": "FGT60F0000000001", "ip": "192.0.2.1", "conn_status": 1},
        {"name": "FGT-ACME-02", "sn": "FGT60F0000000002", "ip": "192.0.2.2", "conn_status": 1},
    ],
    "globex": [
        {"name": "FGT-GLX-01", "sn": "FGT60F0000000003", "ip": "198.51.100.1", "conn_status": 1},
    ],
}
ADOMS = [{"name": n, "oid": 100 + i, "state": 1} for i, n in enumerate(DEVICES)]


def epoch(value: str) -> int:
    return calendar.timegm(time.strptime(value, "%Y-%m-%d %H:%M:%S"))


GAP = (epoch("2024-03-01 14:00:00"), epoch("2024-03-01 18:00:00"))


def _row(t: int, adom: str, dev: str, logtype: str, **fields: Any) -> dict[str, Any]:
    return {"itime": t, "devname": dev, "adom": adom, "logtype": logtype, **fields}


def _traffic(
    t: int, adom: str, dev: str, src: str, dst: str, action: str, **kw: Any
) -> dict[str, Any]:
    kw.setdefault("policyid", 10 if t < epoch(AFTER["start"]) else 11)
    return _row(t, adom, dev, "traffic", srcip=src, dstip=dst, action=action, **kw)


def _vpn(t: str, dev: str, tunnel: str | None, action: str, **kw: Any) -> dict[str, Any]:
    fields = {"subtype": "vpn", "action": action, "tunneltype": "ipsec", "vpntunnel": tunnel}
    return _row(epoch(f"2024-03-01 {t}"), "acme", dev, "event", **{**fields, **kw})


def vpn_rows() -> list[dict[str, Any]]:
    """The VPN scenario, additive to the rest of the estate."""
    d1, d2 = "FGT-ACME-01", "FGT-ACME-02"
    rows = [
        # a site-to-site tunnel: one short outage BEFORE, then flapping AFTER (8 transitions)
        _vpn("01:00:00", d1, "to-branch1", "tunnel-up", remip="198.51.100.21"),
        _vpn("06:00:00", d1, "to-branch1", "tunnel-down", remip="198.51.100.21"),
        _vpn("06:10:00", d1, "to-branch1", "tunnel-up", remip="198.51.100.21"),
        # a tunnel that goes down in AFTER and keeps failing phase 1 until the window ends
        _vpn("12:30:00", d1, "to-branch2", "tunnel-up", remip="198.51.100.22"),
        _vpn("19:59:00", d1, "to-branch2", "dpd-failure", reason="dpd timeout", remip="198.51.100.22"),
        _vpn("20:00:00", d1, "to-branch2", "tunnel-down", remip="198.51.100.22"),
        # a healthy one
        _vpn("00:30:00", d1, "to-dc", "tunnel-up", remip="198.51.100.23"),
        _vpn("12:15:00", d1, "to-dc", "tunnel-up", remip="198.51.100.23"),
        # an ADVPN shortcut (named only by FAZ_VPN_ADVPN_TUNNEL_PATTERNS)
        _vpn("15:00:00", d1, "spoke_shortcut_1", "tunnel-up", remip="198.51.100.31"),
        _vpn("15:30:00", d1, "spoke_shortcut_1", "tunnel-down", remip="198.51.100.31"),
        _vpn("15:31:00", d1, "spoke_shortcut_1", "tunnel-up", remip="198.51.100.31"),
        # dial-up: BEFORE three sessions and one failure, AFTER two sessions and a failure spike
        *(
            _vpn(f"0{i}:00:00", d1, "dialup-ra", "tunnel-up", xauthuser=u, user=u, remip="198.51.100.50")
            for i, u in ((2, "alice"), (3, "bob"), (4, "carol"))
        ),
        _vpn("05:00:00", d1, "dialup-ra", "negotiate", status="failed", xauthuser="alice",
             reason="xauth authentication failed", remip="198.51.100.50"),
        _vpn("13:00:00", d1, "dialup-ra", "tunnel-up", xauthuser="alice", user="alice", remip="198.51.100.50"),
        _vpn("13:05:00", d1, "dialup-ra", "tunnel-up", xauthuser="bob", user="bob", remip="198.51.100.51"),
        # SSL-VPN, legacy
        _vpn("16:00:00", d1, None, "tunnel-up", tunneltype="ssl-tunnel", user="dave", remip="198.51.100.60"),
        _vpn("16:05:00", d1, None, "ssl-login-fail", tunneltype="ssl-web", user="eve", remip="198.51.100.61"),
    ]  # fmt: skip
    for i in range(40):  # the spike: 30 failures for mallory, 10 for bob
        user = "mallory" if i < 30 else "bob"
        rows.append(
            _vpn(
                f"14:{i // 2:02d}:{30 * (i % 2):02d}", d1, "dialup-ra", "negotiate",
                status="failed", xauthuser=user, reason="xauth authentication failed",
                remip="198.51.100.77",
            )
        )  # fmt: skip
    for i in range(8):  # alternating down/up every few minutes
        t = f"13:{i * 5:02d}:00"
        rows.append(_vpn(t, d1, "to-branch1", "tunnel-down" if i % 2 == 0 else "tunnel-up",
                         remip="198.51.100.21"))  # fmt: skip
    for i in range(4):  # phase 1 errors while the tunnel stays down
        rows.append(_vpn(f"20:{5 + i:02d}:00", d1, "to-branch2", "negotiate", status="negotiate_error",
                         reason="no proposal chosen", msg="progress IPsec phase 1",
                         remip="198.51.100.22"))  # fmt: skip
    # FGT-ACME-02 logs nothing 14:00-18:00: eight transitions here must not read as a flap
    rows.append(_vpn("02:00:00", d2, "to-branch3", "tunnel-up", remip="198.51.100.24"))
    for i in range(8):
        rows.append(_vpn(f"13:{i * 5:02d}:00", d2, "to-branch3",
                         "tunnel-down" if i % 2 == 0 else "tunnel-up", remip="198.51.100.24"))  # fmt: skip
    return rows


def _auth(t: str, action: str, **kw: Any) -> dict[str, Any]:
    fields = {"subtype": "vpn", "action": action, "tunneltype": "ipsec", "vpntunnel": "dialup-ra"}
    return _row(epoch(f"2024-03-01 {t}"), "globex", "FGT-GLX-01", "event", **{**fields, **kw})


def _fail(t: str, src: str, user: str | None, reason: str, **kw: Any) -> dict[str, Any]:
    extra = {"xauthuser": user, "user": user} if user else {}
    return _auth(t, "negotiate", status="failed", reason=reason, remip=src, **extra, **kw)


def _login(
    t: str, src: str, user: str, country: str, day_tunnel: str = "dialup-ra"
) -> dict[str, Any]:
    return _auth(
        t,
        "tunnel-up",
        xauthuser=user,
        user=user,
        remip=src,
        srccountry=country,
        vpntunnel=day_tunnel,
    )


def auth_rows() -> list[dict[str, Any]]:
    """The authentication scenario (see the module docstring); additive, on ADOM globex only."""
    rows: list[dict[str, Any]] = []
    sprayer = "198.51.100.90"
    for i, u in enumerate(["u1", "u2", "u3", "u4", "u5", "u6"] * 2):  # 12 failures, 6 users
        rows.append(_fail(f"13:{i:02d}:00", sprayer, u, "xauth authentication failed"))
    rows.append(_login("13:20:00", sprayer, "victim1", "Russian Federation"))
    for i in range(25):  # half-open IKE: failures with no user
        rows.append(
            _auth(
                f"14:{i:02d}:00",
                "negotiate",
                status="negotiate_error",
                remip="198.51.100.91",
                reason="no proposal chosen",
                msg="progress IPsec phase 1",
            )
        )
    for i in range(12):  # EAP failures against one user
        rows.append(_fail(f"15:{i:02d}:00", "198.51.100.92", "erin", "EAP authentication failed"))
    for i in range(11):  # SSL-VPN web failures
        rows.append(
            _auth(
                f"16:{i:02d}:00",
                "ssl-login-fail",
                tunneltype="ssl-web",
                vpntunnel=None,
                user="sam",
                remip="198.51.100.93",
                reason="sslvpn_login_permission_denied",
            )
        )
    for i in range(3):  # SSL-VPN tunnel failures, below any threshold
        rows.append(
            _auth(
                f"16:3{i}:00",
                "ssl-login-fail",
                tunneltype="ssl-tunnel",
                vpntunnel=None,
                user="tina",
                remip="198.51.100.94",
                reason="sslvpn_login_unknown_user",
            )
        )
    for i in range(3):  # IKE failures below the threshold
        rows.append(_fail(f"17:0{i}:00", "198.51.100.95", "uma", "xauth authentication failed"))
    # country history: three logins each in BEFORE, then AFTER
    for u in ("frank", "victim1", "hank"):
        for i in range(3):
            rows.append(_login(f"0{i + 1}:00:00", "198.51.100.110", u, "Australia"))
    rows.append(_login("15:00:00", "198.51.100.100", "frank", "Brazil"))  # new country
    rows.append(_login("15:30:00", "198.51.100.111", "hank", "Australia"))  # not new
    rows.append(_login("16:00:00", "198.51.100.112", "gina", "Japan"))  # no history at all
    # one user, two sources at once
    rows += [
        _login("18:00:00", "198.51.100.101", "ivy", "Australia"),
        _login("18:10:00", "198.51.100.102", "ivy", "Australia"),
    ]
    for src in ("198.51.100.101", "198.51.100.102"):
        rows.append(_auth("19:00:00", "tunnel-down", xauthuser="ivy", user="ivy", remip=src))
    # admin logins (subtype system, action login)
    adm = {"subtype": "system", "action": "login", "logid": "0100032001"}
    rows.append(
        _row(
            epoch("2024-03-01 20:00:00"),
            "globex",
            "FGT-GLX-01",
            "event",
            **adm,
            status="success",
            user="admin",
            srcip="192.0.2.50",
            ui="https(192.0.2.50)",
        )
    )
    rows.append(
        _row(
            epoch("2024-03-01 20:05:00"),
            "globex",
            "FGT-GLX-01",
            "event",
            **adm,
            status="success",
            user="admin",
            srcip="198.51.100.99",
            ui="https(198.51.100.99)",
        )
    )
    for i in range(4):
        rows.append(
            _row(
                epoch(f"2024-03-01 20:1{i}:00"),
                "globex",
                "FGT-GLX-01",
                "event",
                **adm,
                status="failed",
                user="root",
                srcip="198.51.100.98",
                ui="ssh(198.51.100.98)",
                reason="name_invalid",
            )
        )
    return rows


def build_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    start, end = epoch(BEFORE["start"]), epoch(AFTER["end"])
    for adom, devices in DEVICES.items():
        for dev in (d["name"] for d in devices):
            for t in range(start, end, 1800):
                if dev == "FGT-ACME-02" and GAP[0] <= t < GAP[1]:
                    continue
                after = t >= epoch(AFTER["start"])
                for i, src in enumerate(CLIENTS):
                    rows.append(
                        _traffic(t + i, adom, dev, src, CDN, "accept", app="HTTPS", dstport=443)
                    )
                for k in range(3 if after else 1):
                    rows.append(
                        _traffic(
                            t + 10 + k,
                            adom,
                            dev,
                            SCANNER,
                            f"192.0.2.{20 + k}",
                            "deny",
                            policyid=0,
                            app="SSH",
                            dstport=22,
                        )
                    )
    t = epoch(AFTER["start"]) + 60
    dev = "FGT-ACME-01"
    rows.append(
        _row(
            t,
            "acme",
            dev,
            "attack",
            srcip=SCANNER,
            dstip="192.0.2.20",
            action="dropped",
            attack="SSH.Brute.Force",
            severity="high",
            policyid=11,
        )
    )
    rows.append(
        _row(
            t + 5,
            "acme",
            dev,
            "virus",
            srcip=CDN,
            dstip=CLIENTS[0],
            action="blocked",
            virus="EICAR_TEST_FILE",
            severity="critical",
            policyid=11,
        )
    )
    rows.append(
        _row(
            epoch(AFTER["start"]),
            "acme",
            dev,
            "event",
            logid="0100044546",
            subtype="system",
            level="information",
            user="admin",
            action="Edit",
            cfgpath="firewall.policy",
            logdesc="Attribute configured",
        )
    )
    rows += vpn_rows()
    rows += auth_rows()
    return sorted(rows, key=lambda r: r["itime"])


ROWS = build_rows()

_VIEW_COLUMN = {
    "top-sources": "srcip",
    "top-destinations": "dstip",
    "top-applications": "app",
    "policy-line": "policyid",
    "policy-hits": "policyid",
    "top-countries": "dstcountry",
    "top-threats": "attack",
}


def _clause(row: dict[str, Any], clause: str) -> bool:
    for op in ("!=", "=="):
        if op in clause:
            field, value = (s.strip().strip("'\"") for s in clause.split(op, 1))
            return (str(row.get(field)) == value) == (op == "==")
    raise ValueError(f"EstateFaz filter not supported: {clause!r}")


def _matches(row: dict[str, Any], expr: str | None) -> bool:
    """``field==value`` and ``field!=value`` joined by `` and ``, each optionally one
    parenthesised group of `` or `` alternatives (what ``in`` compiles to); anything
    else raises."""
    for clause in (expr or "").split(" and "):
        clause = clause.strip()
        if clause.startswith("(") and clause.endswith(")"):
            clause = clause[1:-1]
        if clause and not any(_clause(row, alt.strip()) for alt in clause.split(" or ")):
            return False
    return True


def _device_names(device: Any) -> set[str]:
    """Device names from a filter: plain strings or dicts keyed ``devname``, ``name`` or
    ``devid`` (a serial resolves to its name; ``name[vdom]`` drops the vdom)."""
    serials = {d["sn"]: d["name"] for ds in DEVICES.values() for d in ds}
    names = set()
    for d in device or []:
        raw = d if isinstance(d, str) else d.get("devname") or d.get("name") or d.get("devid")
        raw = str(raw).split("[")[0]
        names.add(serials.get(raw, raw))
    return names


class EstateFaz:
    """Serves the estate through the client methods the tools call.

    Every call is recorded in ``calls`` as ``(method, kwargs)``. A search is one
    start plus one fetch that is already at 100 percent; for tid expiry, poll
    progress and paging quirks use ``tests/test_log_pagination.py``'s ``FakeFaz``.
    """

    is_connected = True
    is_reachable = True

    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        self.rows = ROWS if rows is None else rows
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._tasks: dict[int, Any] = {}

    def _task(self, method: str, tid: int, *, pop: bool = False) -> Any:
        if tid not in self._tasks:
            raise ValueError(f"EstateFaz.{method}: unknown tid {tid}")
        return self._tasks.pop(tid) if pop else self._tasks[tid]

    def _log(self, name: str, **kw: Any) -> None:
        self.calls.append((name, kw))

    async def ensure_connected(self) -> None:
        return None

    async def get_system_timezone(self) -> ZoneInfo:
        return ZoneInfo("UTC")

    async def list_adoms(self, **_kw: Any) -> list[dict[str, Any]]:
        return ADOMS

    async def list_devices(self, adom: str = "root", **_kw: Any) -> list[dict[str, Any]]:
        if adom not in DEVICES:
            raise ValueError(f"EstateFaz.list_devices: unknown ADOM {adom!r}")
        return DEVICES[adom]

    def select(
        self,
        adom: str,
        logtype: str | None,
        device: Any,
        time_range: dict[str, str] | None,
        filter: str | None,
        *,
        method: str = "select",
    ) -> list[dict[str, Any]]:
        """Rows in the window. A missing window or unknown ADOM raises; a device
        filter naming no known device matches nothing, so a scoping assertion
        cannot pass vacuously."""
        if not time_range or "start" not in time_range or "end" not in time_range:
            raise ValueError(f"EstateFaz.{method} needs time_range with start and end")
        if adom not in DEVICES:
            raise ValueError(f"EstateFaz.{method}: unknown ADOM {adom!r}")
        names = _device_names(device)
        everything = not names or any(n.startswith("All_") for n in names)
        known = {d["name"] for d in DEVICES[adom]}
        lo, hi = epoch(time_range["start"]), epoch(time_range["end"])
        return [
            r
            for r in self.rows
            if r["adom"] == adom
            and (logtype is None or r["logtype"] == logtype)
            and (everything or (r["devname"] in names and r["devname"] in known))
            and lo <= r["itime"] < hi
            and _matches(r, filter)
        ]

    async def logsearch_start(
        self,
        adom: str,
        logtype: str,
        device: Any,
        time_range: dict[str, str],
        filter: str | None = None,
        **kw: Any,
    ) -> dict[str, int]:
        self._log(
            "logsearch_start",
            adom=adom,
            logtype=logtype,
            device=device,
            time_range=time_range,
            filter=filter,
            **kw,
        )
        rows = sorted(
            self.select(adom, logtype, device, time_range, filter, method="logsearch_start"),
            key=lambda r: r["itime"],
            reverse=kw.get("time_order", "desc") == "desc",
        )
        tid = 1000 + len(self._tasks)
        self._tasks[tid] = rows
        return {"tid": tid}

    async def logsearch_fetch(
        self, adom: str, tid: int, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        self._log("logsearch_fetch", adom=adom, tid=tid, limit=limit, offset=offset)
        rows = self._task("logsearch_fetch", tid)
        page = rows[offset : offset + limit]
        return {
            "percentage": 100,
            "return-lines": len(page),
            "total-count": len(rows),
            "data": page,
            "tid": tid,
            "status": {"code": 0, "message": "succeeded"},
        }

    async def logsearch_cancel(self, adom: str, tid: int) -> dict[str, Any]:
        self._log("logsearch_cancel", adom=adom, tid=tid)
        self._tasks.pop(tid, None)
        return {"status": {"code": 0, "message": "ok"}}

    async def fortiview_run(
        self,
        adom: str,
        view_name: str,
        device: Any = None,
        time_range: dict[str, str] | None = None,
        filter: str | None = None,
        **kw: Any,
    ) -> dict[str, int]:
        self._log(
            "fortiview_run",
            adom=adom,
            view_name=view_name,
            device=device,
            time_range=time_range,
            filter=filter,
            **kw,
        )
        if view_name not in _VIEW_COLUMN:
            raise ValueError(f"EstateFaz.fortiview_run: unsupported view {view_name!r}")
        column = _VIEW_COLUMN[view_name]
        totals: dict[Any, int] = {}
        logtype = "attack" if view_name == "top-threats" else "traffic"
        for r in self.select(adom, logtype, device, time_range, filter, method="fortiview_run"):
            if column in r:  # the estate has no dstcountry: top-countries answers empty
                totals[r[column]] = totals.get(r[column], 0) + 1
        ranked = sorted(totals.items(), key=lambda kv: -kv[1])
        tid = 5000 + len(self._tasks)
        self._tasks[tid] = [{column: k, "sessions": n} for k, n in ranked][: kw.get("limit", 100)]
        return {"tid": tid}

    async def fortiview_fetch(self, adom: str, view_name: str, tid: int) -> dict[str, Any]:
        self._log("fortiview_fetch", adom=adom, view_name=view_name, tid=tid)
        return {"percentage": 100, "data": self._task("fortiview_fetch", tid, pop=True)}

    async def get_logfiles_state(self, adom: str, **_kw: Any) -> dict[str, Any]:
        """Newest log time per device: the coverage signal for a gap check."""
        newest = {d["name"]: 0 for d in await self.list_devices(adom)}
        for r in self.rows:
            if r["adom"] == adom:
                newest[r["devname"]] = max(newest[r["devname"]], r["itime"])
        return {"data": [{"devname": n, "etime": t} for n, t in newest.items()]}

    async def get_logstats(self, adom: str, device: Any = None) -> dict[str, Any]:
        wanted = _device_names(device)
        out = []
        for d in await self.list_devices(adom):
            if wanted and not any(n.startswith("All_") for n in wanted) and d["name"] not in wanted:
                continue
            times = [
                r["itime"] for r in self.rows if r["adom"] == adom and r["devname"] == d["name"]
            ]
            out.append(
                {"devid": d["sn"], "devname": d["name"], "last_log_time": max(times, default=0)}
            )
        return {"data": out}

    async def report_list_templates(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
        return MOCK_REPORT_TEMPLATES

    async def report_get_state(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
        return MOCK_REPORT_STATE


# -- a third ADOM, for the multi-ADOM tests (#22) ---------------------------------
# Additive: ``DEVICES``, ``ADOMS`` and ``ROWS`` above are untouched, so every existing test
# still sees two ADOMs. ``Estate3Faz`` serves ``initech`` as well once its devices are put in
# ``DEVICES`` (the ``estate3_faz`` fixture in tests/test_fanout.py does that per test).

EXTRA_ADOM = "initech"
EXTRA_DEVICES: list[dict[str, Any]] = [
    {"name": "FGT-INI-01", "sn": "FGT60F0000000004", "ip": "203.0.113.1", "conn_status": 1},
]


def extra_rows() -> list[dict[str, Any]]:
    """Traffic for ``initech``: the same client, CDN and scanner pattern as the other ADOMs."""
    rows: list[dict[str, Any]] = []
    for t in range(epoch(BEFORE["start"]), epoch(AFTER["end"]), 1800):
        rows.append(_traffic(t, EXTRA_ADOM, "FGT-INI-01", CLIENTS[0], CDN, "accept", app="HTTPS"))
        rows.append(
            _traffic(t + 10, EXTRA_ADOM, "FGT-INI-01", SCANNER, "192.0.2.20", "deny", policyid=0)
        )
    return rows


class Estate3Faz(EstateFaz):
    """``EstateFaz`` that also lists ``initech`` (see the note above)."""

    def __init__(self, rows: list[dict[str, Any]] | None = None) -> None:
        super().__init__([*(ROWS if rows is None else rows), *extra_rows()])

    async def list_adoms(self, **_kw: Any) -> list[dict[str, Any]]:
        return [*ADOMS, {"name": EXTRA_ADOM, "oid": 102, "state": 1}]
