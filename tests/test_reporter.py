"""
tests/test_reporter.py - Unit tests for the Reporter module.
"""

import json
import csv
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.detector import Finding
from src.reporter import Reporter


def _sample_findings() -> list[Finding]:
    return [
        Finding(
            rule_id="WEB_SQLI_ATTEMPT",
            severity="CRITICAL",
            description="SQL injection attempt",
            source_ip="1.2.3.4",
            affected_resource="/page.php",
            event_count=1,
            sample_raw='GET /page.php?id=1 UNION SELECT 1-- HTTP/1.1',
            timestamp="2024-06-12T08:02:10Z",
            tags=["sqli", "injection"],
        ),
        Finding(
            rule_id="AUTH_BRUTE_FORCE",
            severity="HIGH",
            description="Brute-force from 45.33.32.156",
            source_ip="45.33.32.156",
            event_count=5,
            tags=["brute-force"],
        ),
    ]


def test_text_report_contains_rule_ids():
    reporter = Reporter(_sample_findings(), color=False)
    text = reporter.to_text()
    assert "WEB_SQLI_ATTEMPT" in text
    assert "AUTH_BRUTE_FORCE" in text


def test_text_report_contains_severity():
    reporter = Reporter(_sample_findings(), color=False)
    text = reporter.to_text()
    assert "CRITICAL" in text
    assert "HIGH" in text


def test_json_report_structure():
    reporter = Reporter(_sample_findings())
    data = json.loads(reporter.to_json())
    assert "meta" in data
    assert "summary" in data
    assert "findings" in data
    assert len(data["findings"]) == 2
    assert data["summary"]["CRITICAL"] == 1
    assert data["summary"]["HIGH"] == 1


def test_json_findings_fields():
    reporter = Reporter(_sample_findings())
    data = json.loads(reporter.to_json())
    finding = data["findings"][0]
    assert finding["rule_id"] == "WEB_SQLI_ATTEMPT"
    assert finding["source_ip"] == "1.2.3.4"
    assert "sqli" in finding["tags"]


def test_csv_report_headers():
    reporter = Reporter(_sample_findings())
    reader = csv.DictReader(io.StringIO(reporter.to_csv()))
    headers = reader.fieldnames
    assert "rule_id" in headers
    assert "severity" in headers
    assert "source_ip" in headers


def test_csv_report_rows():
    reporter = Reporter(_sample_findings())
    reader = csv.DictReader(io.StringIO(reporter.to_csv()))
    rows = list(reader)
    assert len(rows) == 2
    rule_ids = {r["rule_id"] for r in rows}
    assert "WEB_SQLI_ATTEMPT" in rule_ids


def test_empty_findings_report():
    reporter = Reporter([], color=False)
    text = reporter.to_text()
    assert "No findings detected" in text
    data = json.loads(reporter.to_json())
    assert data["meta"]["total_findings"] == 0


def test_save_to_directory(tmp_path):
    reporter = Reporter(_sample_findings(), color=False)
    written = reporter.save(tmp_path, formats=["text", "json", "csv"])
    assert len(written) == 3
    extensions = {p.suffix for p in written}
    assert ".txt" in extensions
    assert ".json" in extensions
    assert ".csv" in extensions
    for p in written:
        assert p.exists()
        assert p.stat().st_size > 0
