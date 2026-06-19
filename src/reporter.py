"""
reporter.py - Formats findings into human-readable and machine-readable reports.

Supports plain-text, JSON, and CSV output.
"""

import csv
import json
import io
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

from .detector import Finding, SEVERITY_LEVELS


# Severity → ANSI color (gracefully degraded in non-TTY)
_ANSI = {
    "CRITICAL": "\033[1;31m",   # bold red
    "HIGH":     "\033[31m",      # red
    "MEDIUM":   "\033[33m",      # yellow
    "LOW":      "\033[36m",      # cyan
    "INFO":     "\033[37m",      # white
    "RESET":    "\033[0m",
}


def _color(severity: str, text: str, use_color: bool = True) -> str:
    if not use_color:
        return text
    return f"{_ANSI.get(severity, '')}{text}{_ANSI['RESET']}"


class Reporter:
    """
    Renders a list of Finding objects to various output formats.

    Parameters
    ----------
    findings : list[Finding]
    source_files : list[str]
        Paths of the log files that were analysed.
    color : bool
        Whether to emit ANSI color codes in text output.
    """

    def __init__(
        self,
        findings: list[Finding],
        source_files: list[str] | None = None,
        color: bool = True,
    ):
        self.findings = findings
        self.source_files = source_files or []
        self.color = color
        self._generated_at = datetime.now(timezone.utc).isoformat()

    # ------------------------------------------------------------------
    # Text / console report
    # ------------------------------------------------------------------

    def to_text(self) -> str:
        lines: list[str] = []
        sep = "=" * 70

        lines.append(sep)
        lines.append("  SECURITY LOG ANALYSIS REPORT")
        lines.append(f"  Generated : {self._generated_at}")
        if self.source_files:
            lines.append(f"  Sources   : {', '.join(self.source_files)}")
        lines.append(sep)
        lines.append("")

        # Summary table
        from collections import Counter
        counts = Counter(f.severity for f in self.findings)
        lines.append("SUMMARY")
        lines.append("-" * 30)
        for sev in reversed(SEVERITY_LEVELS):
            count = counts.get(sev, 0)
            label = _color(sev, f"{sev:<10}", self.color)
            lines.append(f"  {label}  {count}")
        lines.append(f"  {'TOTAL':<10}  {len(self.findings)}")
        lines.append("")

        if not self.findings:
            lines.append("  No findings detected.")
            return "\n".join(lines)

        # Findings grouped by severity (highest first)
        lines.append("FINDINGS")
        lines.append("-" * 30)
        severity_order = {s: i for i, s in enumerate(reversed(SEVERITY_LEVELS))}
        sorted_findings = sorted(
            self.findings,
            key=lambda f: (severity_order.get(f.severity, 99), f.rule_id),
        )

        for idx, f in enumerate(sorted_findings, start=1):
            sev_label = _color(f.severity, f"[{f.severity}]", self.color)
            lines.append(f"\n[{idx:03d}] {sev_label}  {f.rule_id}")
            lines.append(f"      Description : {f.description}")
            if f.source_ip:
                lines.append(f"      Source IP   : {f.source_ip}")
            if f.affected_resource:
                lines.append(f"      Resource    : {f.affected_resource}")
            if f.event_count > 1:
                lines.append(f"      Event count : {f.event_count}")
            if f.timestamp:
                lines.append(f"      Timestamp   : {f.timestamp}")
            if f.tags:
                lines.append(f"      Tags        : {', '.join(f.tags)}")
            if f.sample_raw:
                truncated = textwrap.shorten(f.sample_raw, width=100, placeholder="…")
                lines.append(f"      Sample      : {truncated}")

        lines.append("")
        lines.append(sep)
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # JSON report
    # ------------------------------------------------------------------

    def to_json(self, indent: int = 2) -> str:
        payload = {
            "meta": {
                "generated_at": self._generated_at,
                "source_files": self.source_files,
                "total_findings": len(self.findings),
            },
            "summary": {
                sev: sum(1 for f in self.findings if f.severity == sev)
                for sev in SEVERITY_LEVELS
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        return json.dumps(payload, indent=indent, ensure_ascii=False)

    # ------------------------------------------------------------------
    # CSV report
    # ------------------------------------------------------------------

    def to_csv(self) -> str:
        buf = io.StringIO()
        fieldnames = [
            "rule_id", "severity", "description", "source_ip",
            "affected_resource", "event_count", "timestamp", "tags", "sample_raw",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for f in self.findings:
            row = f.to_dict()
            row["tags"] = "|".join(row.get("tags", []))
            writer.writerow(row)
        return buf.getvalue()

    # ------------------------------------------------------------------
    # File helpers
    # ------------------------------------------------------------------

    def save(self, output_dir: str | Path, formats: list[str] | None = None) -> list[Path]:
        """
        Write report files to *output_dir*.

        Parameters
        ----------
        formats : list of "text", "json", "csv"  (default: all three)
        """
        formats = formats or ["text", "json", "csv"]
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        written: list[Path] = []

        dispatch = {
            "text": (f"report_{ts}.txt",  self.to_text),
            "json": (f"report_{ts}.json", self.to_json),
            "csv":  (f"report_{ts}.csv",  self.to_csv),
        }
        for fmt in formats:
            if fmt not in dispatch:
                continue
            filename, render = dispatch[fmt]
            path = output_dir / filename
            path.write_text(render(), encoding="utf-8")
            written.append(path)

        return written
