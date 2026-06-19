"""
tests/test_parser.py - Unit tests for the LogParser module.
"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.parser import LogParser


# ---------------------------------------------------------------------------
# Apache access log
# ---------------------------------------------------------------------------

APACHE_LINE = (
    '192.168.1.1 - frank [10/Oct/2023:13:55:36 -0700] '
    '"GET /index.html HTTP/1.1" 200 2326 '
    '"http://www.example.com/start.html" '
    '"Mozilla/5.0 (compatible; MSIE 10.0)"'
)

def test_apache_basic_parse():
    parser = LogParser(log_format="apache_access")
    events = parser.parse_lines([APACHE_LINE])
    assert len(events) == 1
    ev = events[0]
    assert ev["ip"] == "192.168.1.1"
    assert ev["user"] == "frank"
    assert ev["method"] == "GET"
    assert ev["path"] == "/index.html"
    assert ev["status"] == "200"


def test_apache_missing_referer_agent():
    line = '10.0.0.1 - - [01/Jan/2024:00:00:00 +0000] "POST /login HTTP/1.1" 401 64'
    parser = LogParser(log_format="apache_access")
    events = parser.parse_lines([line])
    assert len(events) == 1
    assert events[0]["method"] == "POST"
    assert events[0]["status"] == "401"


# ---------------------------------------------------------------------------
# Auth log
# ---------------------------------------------------------------------------

AUTH_FAILURE_LINE = (
    "Jun 12 08:01:00 webserver sshd[1235]: "
    "Failed password for root from 45.33.32.156 port 54321 ssh2"
)

AUTH_SUCCESS_LINE = (
    "Jun 12 08:00:01 webserver sshd[1234]: "
    "Accepted publickey for deploy from 10.0.0.5 port 51234 ssh2"
)

def test_auth_log_failure_parse():
    parser = LogParser(log_format="auth_log")
    events = parser.parse_lines([AUTH_FAILURE_LINE])
    assert len(events) == 1
    assert "Failed password" in events[0]["message"]
    assert events[0]["service"] == "sshd"


def test_auth_log_success_parse():
    parser = LogParser(log_format="auth_log")
    events = parser.parse_lines([AUTH_SUCCESS_LINE])
    assert len(events) == 1
    assert "Accepted publickey" in events[0]["message"]


# ---------------------------------------------------------------------------
# JSON log
# ---------------------------------------------------------------------------

def test_json_log_valid():
    import json
    record = {"timestamp": "2024-01-01T00:00:00Z", "level": "ERROR", "msg": "disk full"}
    parser = LogParser(log_format="json")
    events = parser.parse_lines([json.dumps(record)])
    assert len(events) == 1
    assert events[0]["level"] == "ERROR"


def test_json_log_invalid_line():
    parser = LogParser(log_format="json")
    events = parser.parse_lines(["not json at all"])
    assert len(events) == 0
    assert parser.stats["parse_errors"] == 1


# ---------------------------------------------------------------------------
# Empty / whitespace lines
# ---------------------------------------------------------------------------

def test_empty_lines_skipped():
    parser = LogParser(log_format="apache_access")
    events = parser.parse_lines(["", "   ", "\t"])
    assert events == []


# ---------------------------------------------------------------------------
# File parsing (integration)
# ---------------------------------------------------------------------------

def test_parse_sample_apache_file(tmp_path):
    log_file = tmp_path / "access.log"
    log_file.write_text(
        '127.0.0.1 - - [01/Jan/2024:00:00:01 +0000] "GET / HTTP/1.1" 200 512\n'
        '127.0.0.1 - - [01/Jan/2024:00:00:02 +0000] "GET /about HTTP/1.1" 200 256\n',
        encoding="utf-8",
    )
    parser = LogParser(log_format="apache_access")
    events = list(parser.parse_file(log_file))
    assert len(events) == 2
    assert all(e["ip"] == "127.0.0.1" for e in events)
    assert parser.stats["lines_processed"] == 2
    assert parser.stats["parse_errors"] == 0
