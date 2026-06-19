#!/usr/bin/env python3
"""
main.py - CLI entry point for the Security Log Parser.

Usage examples
--------------
  # Auto-detect format, print text report
  python main.py /var/log/auth.log

  # Specify format, output JSON + CSV to ./reports/
  python main.py /var/log/apache2/access.log --format apache_access \\
                 --output reports/ --report-format json csv

  # Scan multiple files
  python main.py logs/*.log --format auto --output reports/

  # Adjust thresholds
  python main.py auth.log --brute-threshold 3 --scan-threshold 50
"""

import argparse
import logging
import sys
from pathlib import Path

# Allow running from project root without installing the package
sys.path.insert(0, str(Path(__file__).parent))

from src.parser import LogParser, LOG_FORMATS
from src.detector import ThreatDetector
from src.reporter import Reporter


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Security Log Parser — detect threats in server and application logs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "log_files",
        nargs="+",
        metavar="LOG_FILE",
        help="One or more log files to analyse (glob patterns supported).",
    )
    p.add_argument(
        "--format", "-f",
        default="auto",
        choices=list(LOG_FORMATS.keys()) + ["auto"],
        help="Log format (default: auto-detect).",
    )
    p.add_argument(
        "--output", "-o",
        default=None,
        metavar="DIR",
        help="Directory to write report files. If omitted, prints to stdout.",
    )
    p.add_argument(
        "--report-format",
        nargs="+",
        default=["text"],
        choices=["text", "json", "csv"],
        help="Report format(s) when --output is set (default: text).",
    )
    p.add_argument(
        "--brute-threshold",
        type=int,
        default=5,
        metavar="N",
        help="Failed login count before raising brute-force alert (default: 5).",
    )
    p.add_argument(
        "--scan-threshold",
        type=int,
        default=100,
        metavar="N",
        help="Request count per IP before raising scan alert (default: 100).",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in text output.",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable debug logging.",
    )
    return p


def main() -> int:
    args = build_arg_parser().parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    # Resolve glob patterns
    log_paths: list[Path] = []
    for pattern in args.log_files:
        matched = list(Path(".").glob(pattern)) or [Path(pattern)]
        log_paths.extend(matched)

    # Deduplicate while preserving order
    seen: set[Path] = set()
    unique_paths: list[Path] = []
    for p in log_paths:
        if p not in seen:
            seen.add(p)
            unique_paths.append(p)

    missing = [str(p) for p in unique_paths if not p.exists()]
    if missing:
        print(f"[ERROR] File(s) not found: {', '.join(missing)}", file=sys.stderr)
        return 1

    parser = LogParser(log_format=args.format)
    detector = ThreatDetector(
        brute_threshold=args.brute_threshold,
        scan_threshold=args.scan_threshold,
    )

    print(f"Analysing {len(unique_paths)} file(s)…", file=sys.stderr)

    for path in unique_paths:
        for event in parser.parse_file(path):
            detector.ingest(event)

    stats = parser.stats
    print(
        f"Processed {stats['lines_processed']} lines "
        f"({stats['parse_errors']} parse errors).",
        file=sys.stderr,
    )

    reporter = Reporter(
        findings=detector.findings,
        source_files=[str(p) for p in unique_paths],
        color=not args.no_color,
    )

    if args.output:
        written = reporter.save(args.output, formats=args.report_format)
        for path in written:
            print(f"Report written: {path}", file=sys.stderr)
    else:
        print(reporter.to_text())

    summary = detector.summary()
    critical = summary["by_severity"].get("CRITICAL", 0)
    high     = summary["by_severity"].get("HIGH", 0)
    return 2 if critical > 0 else (1 if high > 0 else 0)


if __name__ == "__main__":
    sys.exit(main())
