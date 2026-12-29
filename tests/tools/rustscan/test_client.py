"""Snapshot of rustscan greppable output → record rows."""

from __future__ import annotations

from tools.rustscan.client import _parse_greppable, _translate_port_flags


def test_greppable_two_hosts_many_ports() -> None:
    out = """
1.2.3.4 -> [22,80,443,8080]
10.0.0.1 -> [3306]
""".strip()
    rows = list(_parse_greppable(out))
    assert len(rows) == 5
    assert {"ip": "1.2.3.4", "port": 22} in rows
    assert {"ip": "1.2.3.4", "port": 443} in rows
    assert {"ip": "10.0.0.1", "port": 3306} in rows


def test_malformed_lines_skipped() -> None:
    assert list(_parse_greppable("garbage line")) == []
    assert list(_parse_greppable("")) == []
    # Out-of-range ports are discarded
    assert list(_parse_greppable("1.2.3.4 -> [0, 99999]")) == []


def test_port_flag_translation() -> None:
    # naabu "-p 80,443" passes through
    assert _translate_port_flags(["-p", "80,443"]) == ["-p", "80,443"]
    # naabu "-top-ports 1000" becomes rustscan range
    assert _translate_port_flags(["-top-ports", "1000"]) == ["-r", "1-1000"]
    # unknown flags survive
    assert _translate_port_flags(["--foo", "bar"]) == ["--foo", "bar"]
