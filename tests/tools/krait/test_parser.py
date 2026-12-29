"""Snapshot of krait JSONL → Finding mapping."""

from __future__ import annotations

from tools.krait import parser


SAMPLE_JSONL = """
{"type":"SQLi","method":"error-based","url":"https://t.co/api?id=1","injected_url":"https://t.co/api?id=1'","payload":"'","severity":"High","confidence":0.92,"note":"MySQL error exposed","evidence":["error_in_body","marker_in_body"]}
{"type":"XSS","method":"reflected-GET","url":"https://t.co/s?q=","injected_url":"https://t.co/s?q=<svg/onload=1>","payload":"<svg/onload=1>","severity":"Medium","confidence":0.75,"note":"Reflection in body","evidence":["marker_in_body"]}
not-json
{"type":"CORS"}
""".strip()


def test_parse_jsonl_maps_rows() -> None:
    findings = parser.parse_jsonl(SAMPLE_JSONL)
    assert len(findings) == 2

    sqli = findings[0]
    assert sqli.scanner == "krait"
    assert sqli.template_id == "krait-sqli"
    assert sqli.template_name == "SQLi"
    assert sqli.severity == "high"
    assert sqli.matcher_name == "error-based"
    assert sqli.host == "t.co"
    assert sqli.scheme == "https"
    assert sqli.matched_at == "https://t.co/api?id=1'"
    assert "krait" in sqli.tags
    assert "sqli" in sqli.tags
    assert sqli.description == "MySQL error exposed"

    xss = findings[1]
    assert xss.template_id == "krait-xss"
    assert xss.severity == "medium"


def test_fingerprint_dedupes_same_row() -> None:
    row = {
        "type": "SQLi",
        "method": "error-based",
        "url": "https://t.co/a?x=1",
        "injected_url": "https://t.co/a?x=1'",
        "payload": "'",
        "severity": "High",
        "confidence": 0.9,
        "evidence": [],
    }
    a = parser.row_to_finding(row)
    b = parser.row_to_finding(row)
    assert a is not None and b is not None
    assert a.fingerprint == b.fingerprint


def test_malformed_rows_return_none() -> None:
    assert parser.row_to_finding({}) is None
    assert parser.row_to_finding({"type": "SQLi"}) is None
