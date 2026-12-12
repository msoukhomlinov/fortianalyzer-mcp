"""The one parser for addresses and CIDRs that come from outside (logs, params, settings, files).

``ipaddress`` accepts more than an address: on Python 3.13 an IPv6 scope id (``fe80::1%eth0``,
even ``2001:db8::1%a\\nend``) is kept in ``str()``, and the input may carry whitespace or
unicode digits. Text built from such a value can inject lines or commands into anything it is
pasted into. So every value is matched against a strict ASCII pattern first, parsed, and then
REBUILT from its integer value: what comes out never echoes input text.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

#: ASCII hex digits, colon, dot and an optional /prefix; nothing else (no %, no whitespace).
_ADDR = re.compile(r"[0-9A-Fa-f:.]{2,45}")
_NET = re.compile(r"[0-9A-Fa-f:.]{2,45}(?:/[0-9]{1,3})?")
UNPARSABLE = "<unparsable>"
_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")


def parse_address(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """A canonical address, or ValueError. Only plain spaces around the value are tolerated."""
    text = str(value).strip(" ")
    if not _ADDR.fullmatch(text):
        raise ValueError("not an IP address")
    ip = ipaddress.ip_address(text)
    if getattr(ip, "scope_id", None) is not None:
        raise ValueError("not an IP address")
    ip = type(ip)(int(ip))
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_network(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """A canonical network (host bits cleared), or ValueError."""
    text = str(value).strip(" ")
    if not _NET.fullmatch(text):
        raise ValueError("not an IP address or CIDR")
    net = ipaddress.ip_network(text, strict=False)
    net = type(net)((int(net.network_address), net.prefixlen))
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96 and _MAPPED.supernet_of(net):
        return ipaddress.IPv4Network(
            (net.network_address.ipv4_mapped, net.prefixlen - 96)  # type: ignore[arg-type]
        )
    return net


def safe_text(value: Any) -> str:
    """The canonical address text, or a fixed placeholder: safe to put in any output."""
    try:
        return str(parse_address(value))
    except ValueError:
        return UNPARSABLE
