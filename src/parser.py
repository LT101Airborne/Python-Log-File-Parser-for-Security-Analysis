"""
parser.py - Core log parsing engine for security analysis.

Supports multiple log formats and extracts structured events
for downstream anomaly detection and threat correlation.
"""

import re
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Iterator

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Log format definitions
# ---------------------------------------------------------------------------

LOG_FORMATS = {
    "apache_access": re.compile(
        r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+'
        r'(?P<ident>\S+)\s+'
        r'(?P<user>\S+)\s+'
        r'\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>\w+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
        r'(?P<status>\d{3})\s+'
        r'(?P<size>\d+|-)'
        r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
    ),
    "nginx_error": re.compile(
        r'(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'\[(?P<level>\w+)\]\s+'
        r'(?P<pid>\d+)#\d+:\s+'
        r'(?:\*\d+\s+)?'
        r'(?P<message>.+?)(?:,\s+client:\s+(?P<client>\S+))?'
        r'(?:,\s+server:\s+(?P<server>[^,]+))?'
        r'(?:,\s+request:\s+"(?P<request>[^"]+)")?'
        r'(?:,\s+host:\s+"(?P<host>[^"]+)")?$'
    ),
    "auth_log": re.compile(
        r'(?P<timestamp>\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
        r'(?P<hostname>\S+)\s+'
        r'(?P<service>\S+?)(?:\[(?P<pid>\d+)\])?:\s+'
        r'(?P<message>.+)'
    ),
    "syslog": re.compile(
        r'(?P<timestamp>\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+'
        r'(?P<hostname>\S+)\s+'
        r'(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+'
        r'(?P<message>.+)'
    ),
    "json": None,  # handled separately
}


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class LogParser:
    """
    Multi-format log parser that yields structured event dictionaries.

    Parameters
    ----------
    log_format : str
        One of the keys in LOG_FORMATS, or ``"auto"`` to detect automatically.
    source : str
        A human-readable label for the log source (used in events).
    """

    def __init__(self, log_format: str = "auto", source: str = "unknown"):
        self.log_format = log_format
        self.source = source
        self._parse_errors = 0
        self._lines_processed = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def parse_file(self, path: str | Path) -> Iterator[dict]:
        """Yield parsed events from *path*."""
        path = Path(path)
        fmt = self.log_format if self.log_format != "auto" else self._detect_format(path)
        logger.info("Parsing %s as format=%s", path, fmt)

        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, start=1):
                line = line.rstrip("\n")
                self._lines_processed += 1
                event = self._parse_line(line, fmt, lineno=lineno)
                if event:
                    event["_source_file"] = str(path)
                    event["_source"] = self.source
                    yield event

    def parse_lines(self, lines: list[str], fmt: str | None = None) -> list[dict]:
        """Parse an in-memory list of lines and return all events."""
        fmt = fmt or self.log_format
        return [
            ev for raw in lines
            if (ev := self._parse_line(raw.rstrip("\n"), fmt)) is not None
        ]

    @property
    def stats(self) -> dict:
        return {
            "lines_processed": self._lines_processed,
            "parse_errors": self._parse_errors,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _parse_line(self, line: str, fmt: str, lineno: int = 0) -> dict | None:
        if not line.strip():
            return None

        if fmt == "json":
            return self._parse_json(line, lineno)

        pattern = LOG_FORMATS.get(fmt)
        if pattern is None:
            logger.warning("Unknown format %r at line %d", fmt, lineno)
            self._parse_errors += 1
            return None

        match = pattern.match(line)
        if not match:
            self._parse_errors += 1
            logger.debug("No match (fmt=%s) line %d: %s", fmt, lineno, line[:120])
            return None

        event = {k: v for k, v in match.groupdict().items() if v is not None}
        event["_format"] = fmt
        event["_lineno"] = lineno
        event["_raw"] = line
        return event

    def _parse_json(self, line: str, lineno: int) -> dict | None:
        try:
            event = json.loads(line)
            event.setdefault("_format", "json")
            event.setdefault("_lineno", lineno)
            event["_raw"] = line
            return event
        except json.JSONDecodeError as exc:
            self._parse_errors += 1
            logger.debug("JSON parse error at line %d: %s", lineno, exc)
            return None

    @staticmethod
    def _detect_format(path: Path) -> str:
        """
        Heuristic: inspect the first non-empty line to guess the format.
        Falls back to ``"syslog"`` if detection fails.
        """
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("{"):
                    return "json"
                if re.match(r'\d{1,3}(?:\.\d{1,3}){3}', line):
                    return "apache_access"
                if re.match(r'\d{4}/\d{2}/\d{2}', line):
                    return "nginx_error"
                if re.match(r'\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}.*(?:sshd|sudo|su)\b', line):
                    return "auth_log"
                return "syslog"
        return "syslog"
