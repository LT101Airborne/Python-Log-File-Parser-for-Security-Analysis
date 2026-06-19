"""
tests/test_detector.py - Unit tests for the ThreatDetector module.
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.detector import ThreatDetector, Finding


def _auth_event(msg: str, ip: str = "45.33.32.156") -> dict:
    return {
        "_format": "auth_log",
        "_raw": msg,
        "message": msg,
        "service": "sshd",
        "hostname": "server",
        "timestamp": "Jun 12 08:00:00",
    }


def _web_event(path: str, ip: str = "1.2.3.4", status: str = "200", agent: str = "Mozilla/5.0") -> dict:
    return {
        "_format": "apache_access",
        "_raw": f'{ip} - - [01/Jan/2024] "GET {path} HTTP/1.1" {status} 512',
        "ip": ip,
        "path": path,
        "status": status,
        "agent": agent,
        "method": "GET",
        "timestamp": "01/Jan/2024:00:00:00 +0000",
    }


# ---------------------------------------------------------------------------
# Brute-force detection
# ---------------------------------------------------------------------------

class TestBruteForce:

    def test_triggers_at_threshold(self):
        detector = ThreatDetector(brute_threshold=3)
        failures = [
            _auth_event("Failed password for root from 45.33.32.156 port 1000 ssh2")
            for _ in range(3)
        ]
        findings: list[Finding] = []
        for ev in failures:
            findings += detector.ingest(ev)

        rule_ids = [f.rule_id for f in findings]
        assert "AUTH_BRUTE_FORCE" in rule_ids

    def test_no_alert_below_threshold(self):
        detector = ThreatDetector(brute_threshold=5)
        for _ in range(4):
            findings = detector.ingest(
                _auth_event("Failed password for root from 10.0.0.1 port 22 ssh2")
            )
            assert not any(f.rule_id == "AUTH_BRUTE_FORCE" for f in findings)

    def test_different_ips_tracked_independently(self):
        detector = ThreatDetector(brute_threshold=3)
        ip_a = "1.1.1.1"
        ip_b = "2.2.2.2"
        # Feed 2 failures per IP — neither should trigger
        for ip in [ip_a, ip_b]:
            for _ in range(2):
                detector.ingest(_auth_event(f"Failed password for root from {ip} port 22 ssh2"))
        assert not any(f.rule_id == "AUTH_BRUTE_FORCE" for f in detector.findings)


# ---------------------------------------------------------------------------
# SQL injection detection
# ---------------------------------------------------------------------------

class TestSQLi:

    def test_classic_union_select(self):
        detector = ThreatDetector()
        ev = _web_event("/page.php?id=1+UNION+SELECT+username,password+FROM+users--")
        findings = detector.ingest(ev)
        assert any(f.rule_id == "WEB_SQLI_ATTEMPT" for f in findings)

    def test_sqli_severity_is_critical(self):
        detector = ThreatDetector()
        ev = _web_event("/items?id=1 OR 1=1")
        findings = detector.ingest(ev)
        sqli = [f for f in findings if f.rule_id == "WEB_SQLI_ATTEMPT"]
        assert sqli
        assert sqli[0].severity == "CRITICAL"

    def test_normal_request_no_sqli(self):
        detector = ThreatDetector()
        findings = detector.ingest(_web_event("/api/users?page=2&limit=10"))
        assert not any(f.rule_id == "WEB_SQLI_ATTEMPT" for f in findings)


# ---------------------------------------------------------------------------
# XSS detection
# ---------------------------------------------------------------------------

class TestXSS:

    def test_script_tag_in_path(self):
        detector = ThreatDetector()
        findings = detector.ingest(_web_event("/search?q=<script>alert(1)</script>"))
        assert any(f.rule_id == "WEB_XSS_ATTEMPT" for f in findings)


# ---------------------------------------------------------------------------
# Path traversal detection
# ---------------------------------------------------------------------------

class TestPathTraversal:

    def test_dotdot_traversal(self):
        detector = ThreatDetector()
        findings = detector.ingest(_web_event("/download?file=../../../etc/passwd"))
        assert any(f.rule_id == "WEB_PATH_TRAVERSAL" for f in findings)

    def test_url_encoded_traversal(self):
        detector = ThreatDetector()
        findings = detector.ingest(_web_event("/file?name=%2e%2e%2fetc%2fpasswd"))
        assert any(f.rule_id == "WEB_PATH_TRAVERSAL" for f in findings)


# ---------------------------------------------------------------------------
# Scanner UA detection
# ---------------------------------------------------------------------------

class TestScannerUA:

    def test_nikto_ua_flagged(self):
        detector = ThreatDetector()
        findings = detector.ingest(_web_event("/", agent="Nikto/2.1.6"))
        assert any(f.rule_id == "WEB_SCANNER_UA" for f in findings)

    def test_sqlmap_ua_flagged(self):
        detector = ThreatDetector()
        findings = detector.ingest(_web_event("/", agent="sqlmap/1.7.8#dev"))
        assert any(f.rule_id == "WEB_SCANNER_UA" for f in findings)

    def test_legitimate_ua_not_flagged(self):
        detector = ThreatDetector()
        findings = detector.ingest(_web_event("/", agent="Mozilla/5.0 (Windows NT 10.0)"))
        assert not any(f.rule_id == "WEB_SCANNER_UA" for f in findings)


# ---------------------------------------------------------------------------
# Privilege escalation
# ---------------------------------------------------------------------------

class TestPrivEsc:

    def test_sudo_command_detected(self):
        detector = ThreatDetector()
        findings = detector.ingest(
            _auth_event("alice : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/usr/bin/passwd root")
        )
        assert any(f.rule_id == "PRIV_ESCALATION" for f in findings)


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

class TestSummary:

    def test_summary_counts(self):
        detector = ThreatDetector(brute_threshold=2)
        # Trigger a brute-force
        for _ in range(2):
            detector.ingest(_auth_event("Failed password for root from 9.9.9.9 port 22 ssh2"))
        # Trigger SQLi
        detector.ingest(_web_event("/x?id=1 UNION SELECT 1--"))

        summary = detector.summary()
        assert summary["total_findings"] >= 2
        assert summary["by_severity"]["HIGH"] >= 1 or summary["by_severity"]["CRITICAL"] >= 1
