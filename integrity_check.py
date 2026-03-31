#!/usr/bin/env python3
"""
The Evidence Protector: Automated Log Integrity Monitor
Detects suspicious time gaps in log files that may indicate tampering.
"""

import argparse
import sys
import json
import csv
import re
from datetime import datetime, timedelta
from collections import namedtuple

# ─────────────────────────────────────────────
# Data Structures
# ─────────────────────────────────────────────

Gap = namedtuple("Gap", ["start", "end", "duration_seconds", "severity", "start_line", "end_line"])

SEVERITY_LEVELS = [
    (3600, "CRITICAL"),   # > 1 hour
    (900,  "HIGH"),       # > 15 minutes
    (300,  "MEDIUM"),     # > 5 minutes
    (0,    "LOW"),        # anything above threshold
]

# ─────────────────────────────────────────────
# Input Layer: Timestamp Format Registry
# ─────────────────────────────────────────────

TIMESTAMP_PATTERNS = [
    # Format from problem spec: 081109 203615  →  %y%m%d %H%M%S
    (re.compile(r"^(\d{6} \d{6})"), "%y%m%d %H%M%S"),
    # ISO 8601: 2024-01-15T20:36:17
    (re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"), "%Y-%m-%dT%H:%M:%S"),
    # Common syslog: Jan 15 20:36:17
    (re.compile(r"([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})"), "%b %d %H:%M:%S"),
    # Apache/nginx: 15/Jan/2024:20:36:17
    (re.compile(r"(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2})"), "%d/%b/%Y:%H:%M:%S"),
    # Simple date-time: 2024-01-15 20:36:17
    (re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"), "%Y-%m-%d %H:%M:%S"),
]


# ─────────────────────────────────────────────
# Parsing Layer
# ─────────────────────────────────────────────

def extract_timestamp(line, patterns=TIMESTAMP_PATTERNS):
    """
    Attempt to extract a datetime from a log line using known patterns.
    Returns datetime or None if no pattern matches (malformed line).
    Tries all registered patterns; first match wins.
    """
    for pattern, fmt in patterns:
        match = pattern.search(line)
        if match:
            raw = match.group(1)
            try:
                return datetime.strptime(raw, fmt)
            except ValueError:
                continue
    return None


def parse_log_file(filepath):
    """
    Generator that yields (line_number, datetime) for each parseable line.
    Skips malformed lines without crashing (error-tolerant).
    Processes line-by-line for memory efficiency (no full file load).
    """
    skipped = 0
    parsed = 0
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line_number, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                ts = extract_timestamp(line)
                if ts is not None:
                    parsed += 1
                    yield line_number, ts
                else:
                    skipped += 1
    except FileNotFoundError:
        print(f"[ERROR] File not found: {filepath}", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"[ERROR] Permission denied: {filepath}", file=sys.stderr)
        sys.exit(1)

    return parsed, skipped


# ─────────────────────────────────────────────
# Detection Engine
# ─────────────────────────────────────────────

def classify_severity(duration_seconds):
    """Assign a severity level based on gap duration."""
    for threshold, label in SEVERITY_LEVELS:
        if duration_seconds > threshold:
            return label
    return "LOW"


def detect_gaps(log_parser, threshold_seconds):
    """
    Core detection logic.
    Iterates through parsed timestamps sequentially.
    Flags pairs where delta > threshold as suspicious gaps.
    Returns list of Gap namedtuples and statistics.
    """
    gaps = []
    prev_ts = None
    prev_line = None
    total_lines = 0
    skipped_lines = 0
    out_of_order = 0

    for line_number, ts in log_parser:
        total_lines += 1

        if prev_ts is None:
            prev_ts = ts
            prev_line = line_number
            continue

        delta = (ts - prev_ts).total_seconds()

        if delta < 0:
            # Out-of-order entries: skip gap check but warn
            out_of_order += 1
            prev_ts = ts
            prev_line = line_number
            continue

        if delta > threshold_seconds:
            severity = classify_severity(delta)
            gaps.append(Gap(
                start=prev_ts,
                end=ts,
                duration_seconds=int(delta),
                severity=severity,
                start_line=prev_line,
                end_line=line_number,
            ))

        prev_ts = ts
        prev_line = line_number

    stats = {
        "total_parsed_lines": total_lines,
        "out_of_order_entries": out_of_order,
        "total_gaps": len(gaps),
    }
    return gaps, stats


# ─────────────────────────────────────────────
# Reporting Layer
# ─────────────────────────────────────────────

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}

def format_duration(seconds):
    """Human-readable duration string."""
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    parts = []
    if h: parts.append(f"{h}h")
    if m: parts.append(f"{m}m")
    parts.append(f"{s}s")
    return " ".join(parts)


def print_report(gaps, stats, threshold_seconds, filepath):
    """Console report — clear, analyst-friendly output."""
    BORDER = "═" * 60

    print(f"\n{BORDER}")
    print("  🔍  THE EVIDENCE PROTECTOR — Log Integrity Report")
    print(BORDER)
    print(f"  File      : {filepath}")
    print(f"  Threshold : {threshold_seconds}s ({format_duration(threshold_seconds)})")
    print(f"  Scanned   : {stats['total_parsed_lines']} log entries")
    if stats["out_of_order_entries"]:
        print(f"  ⚠ Warning : {stats['out_of_order_entries']} out-of-order entries skipped")
    print(BORDER)

    if not gaps:
        print("\n  ✅  No suspicious gaps detected. Log appears intact.\n")
        return

    print(f"\n  ⚠  {len(gaps)} suspicious gap(s) detected:\n")

    for i, gap in enumerate(gaps, 1):
        icon = SEVERITY_ICONS.get(gap.severity, "⚪")
        print(f"  Gap #{i}  {icon} {gap.severity}")
        print(f"  ├─ Start    : {gap.start.strftime('%Y-%m-%d %H:%M:%S')}  (line {gap.start_line})")
        print(f"  ├─ End      : {gap.end.strftime('%Y-%m-%d %H:%M:%S')}  (line {gap.end_line})")
        print(f"  └─ Duration : {format_duration(gap.duration_seconds)}  ({gap.duration_seconds}s)")
        print()

    # Summary insight
    critical = sum(1 for g in gaps if g.severity == "CRITICAL")
    high     = sum(1 for g in gaps if g.severity == "HIGH")
    longest  = max(gaps, key=lambda g: g.duration_seconds)

    print(BORDER)
    print("  📊  Summary")
    print(BORDER)
    print(f"  Total Gaps    : {len(gaps)}")
    print(f"  Critical      : {critical}   High: {high}")
    print(f"  Longest Gap   : {format_duration(longest.duration_seconds)} at {longest.start.strftime('%H:%M:%S')}")

    # Visual timeline
    print_timeline(gaps)
    print()


def print_timeline(gaps):
    """ASCII visual timeline showing where gaps fall across the log span."""
    if not gaps:
        return

    WIDTH = 50
    all_times = [g.start for g in gaps] + [g.end for g in gaps]
    t_min = min(all_times)
    t_max = max(all_times)
    span = (t_max - t_min).total_seconds()

    if span == 0:
        return

    print(f"\n  ⏱  Timeline  [{t_min.strftime('%H:%M:%S')} → {t_max.strftime('%H:%M:%S')}]")
    bar = ["-"] * WIDTH

    for gap in gaps:
        start_pos = int((gap.start - t_min).total_seconds() / span * (WIDTH - 1))
        end_pos   = int((gap.end   - t_min).total_seconds() / span * (WIDTH - 1))
        for p in range(start_pos, min(end_pos + 1, WIDTH)):
            bar[p] = "█" if gap.severity in ("CRITICAL", "HIGH") else "▒"

    print(f"  |{''.join(bar)}|")
    print(f"  Legend: █=Critical/High  ▒=Medium/Low  -=Normal")


# ─────────────────────────────────────────────
# Export Layer
# ─────────────────────────────────────────────

def export_json(gaps, stats, filepath):
    """Export gaps to JSON for downstream tooling."""
    out = {
        "source_file": filepath,
        "statistics": stats,
        "gaps": [
            {
                "gap_number": i + 1,
                "start": g.start.isoformat(),
                "end": g.end.isoformat(),
                "duration_seconds": g.duration_seconds,
                "severity": g.severity,
                "start_line": g.start_line,
                "end_line": g.end_line,
            }
            for i, g in enumerate(gaps)
        ],
    }
    outfile = filepath + "_gaps.json"
    with open(outfile, "w") as f:
        json.dump(out, f, indent=2)
    print(f"  📄  JSON report saved → {outfile}")
    return outfile


def export_csv(gaps, filepath):
    """Export gaps to CSV for spreadsheet analysis."""
    outfile = filepath + "_gaps.csv"
    with open(outfile, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["gap_number","start","end","duration_seconds","severity","start_line","end_line"])
        for i, g in enumerate(gaps, 1):
            writer.writerow([i, g.start.isoformat(), g.end.isoformat(),
                             g.duration_seconds, g.severity, g.start_line, g.end_line])
    print(f"  📄  CSV report saved  → {outfile}")
    return outfile


# ─────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="integrity_check.py",
        description="The Evidence Protector — Detect suspicious time gaps in log files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python integrity_check.py server.log
  python integrity_check.py server.log --threshold 120
  python integrity_check.py server.log --threshold 60 --export json
  python integrity_check.py server.log --threshold 60 --export csv
  python integrity_check.py server.log --min-severity HIGH
        """,
    )
    parser.add_argument("logfile", help="Path to the log file to analyze")
    parser.add_argument(
        "--threshold", "-t", type=int, default=60,
        help="Minimum gap duration (seconds) to flag as suspicious (default: 60)"
    )
    parser.add_argument(
        "--export", "-e", choices=["json", "csv"], default=None,
        help="Export report to JSON or CSV"
    )
    parser.add_argument(
        "--min-severity", "-s",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default="LOW",
        help="Only show gaps at or above this severity (default: LOW)"
    )
    parser.add_argument(
        "--quiet", "-q", action="store_true",
        help="Suppress visual report; useful when exporting only"
    )
    return parser


SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

def main():
    parser = build_parser()
    args = parser.parse_args()

    # Run the pipeline
    log_gen = parse_log_file(args.logfile)
    gaps, stats = detect_gaps(log_gen, args.threshold)

    # Filter by minimum severity
    min_level = SEVERITY_ORDER[args.min_severity]
    filtered_gaps = [g for g in gaps if SEVERITY_ORDER[g.severity] >= min_level]

    # Report
    if not args.quiet:
        print_report(filtered_gaps, stats, args.threshold, args.logfile)

    # Export
    if args.export == "json":
        export_json(filtered_gaps, stats, args.logfile)
    elif args.export == "csv":
        export_csv(filtered_gaps, args.logfile)

    # Exit code: 1 if gaps found (useful for CI/scripting pipelines)
    sys.exit(1 if filtered_gaps else 0)


if __name__ == "__main__":
    main()
