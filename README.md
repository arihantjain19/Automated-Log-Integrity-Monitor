# 🔍 The Evidence Protector — Automated Log Integrity Monitor

Detect suspicious time gaps in log files that may indicate **log tampering**.

---

## Quick Start

```bash
python integrity_check.py logfile.log --threshold 60
```

---

## Usage

```
python integrity_check.py <logfile> [options]

Arguments:
  logfile               Path to the log file to analyze

Options:
  --threshold, -t INT   Gap threshold in seconds (default: 60)
  --export, -e          Export results: json or csv
  --min-severity, -s    Filter: LOW | MEDIUM | HIGH | CRITICAL
  --quiet, -q           Suppress console output (useful with --export)
```

### Examples

```bash
# Basic scan with 60s threshold
python integrity_check.py server.log --threshold 60

# Only show HIGH and CRITICAL gaps
python integrity_check.py server.log --min-severity HIGH

# Export to JSON for SIEM ingestion
python integrity_check.py server.log --export json

# Export to CSV for spreadsheet analysis
python integrity_check.py server.log --threshold 120 --export csv

# Quiet export (no console output)
python integrity_check.py server.log --export json --quiet
```

### Sample Output

```
════════════════════════════════════════════════════════════
  🔍  THE EVIDENCE PROTECTOR — Log Integrity Report
════════════════════════════════════════════════════════════
  File      : server.log
  Threshold : 60s (1m 0s)
  Scanned   : 24 log entries

  ⚠  3 suspicious gap(s) detected:

  Gap #1  🟡 MEDIUM
  ├─ Start    : 2008-11-09 20:36:17  (line 7)
  ├─ End      : 2008-11-09 20:45:00  (line 8)
  └─ Duration : 8m 43s  (523s)

  📊  Summary
  Total Gaps    : 3   Critical: 0   High: 1
  Longest Gap   : 34m 25s at 21:00:35

  ⏱  Timeline  [20:36:17 → 21:35:00]
  |▒▒▒▒▒▒▒▒▒██████████████████████████████████████|
```

---

## Architecture

```
integrity_check.py
│
├── Input Layer          argparse CLI — file path, threshold, export mode
│
├── Parsing Layer        parse_log_file()
│   ├── Line-by-line generator (memory efficient, no full file load)
│   ├── extract_timestamp() — multi-format regex pattern matching
│   └── Malformed lines silently skipped (error tolerant)
│
├── Detection Engine     detect_gaps()
│   ├── Sequential comparison of adjacent timestamps
│   ├── delta = ts_current - ts_previous
│   ├── Flag if delta > threshold
│   ├── classify_severity() — LOW / MEDIUM / HIGH / CRITICAL
│   └── Out-of-order entries counted and skipped
│
├── Reporting Layer      print_report()
│   ├── Console report with severity icons
│   ├── ASCII visual timeline
│   └── Summary insights
│
└── Export Layer         export_json() / export_csv()
    ├── JSON — machine-readable, SIEM-compatible
    └── CSV — analyst-friendly, spreadsheet-ready
```

### Data Flow

```
logfile.log
    ↓  (line-by-line generator)
parse_log_file()
    ↓  (datetime objects)
detect_gaps()
    ↓  (list of Gap namedtuples)
print_report() + export_json/csv()
    ↓
Console output / .json / .csv
```

### Supported Log Formats

| Format | Example |
|--------|---------|
| HDFS / problem spec | `081109 203615 148 INFO ...` |
| ISO 8601 | `2024-01-15T20:36:17 ...` |
| Syslog | `Jan 15 20:36:17 ...` |
| Apache / nginx | `15/Jan/2024:20:36:17 ...` |
| Generic datetime | `2024-01-15 20:36:17 ...` |

---

## Design Rationale

### Why line-by-line generator?
Memory constraint: large production logs can be GBs. Loading the entire file would crash on memory-constrained forensic workstations. The generator reads one line at a time, keeping memory usage O(1) regardless of file size.

### Why regex over fixed splitting?
Log formats vary across systems. Hardcoding column splits (e.g., `line.split()[0]`) fails on Apache, syslog, or custom formats. A pattern registry lets the tool support multiple formats without code changes — just add a new tuple to `TIMESTAMP_PATTERNS`.

### Why namedtuples for Gap?
Immutable, lightweight, and self-documenting. Each gap carries all context needed for a forensic report (timestamps, line numbers, severity) without needing a full class. Makes the detection and reporting layers loosely coupled.

### Why severity scoring?
Not all gaps are equal. A 2-minute gap during a busy server is different from a 2-hour gap. Severity levels allow analysts to triage quickly. Thresholds (5m/15m/1h) map to real-world incident response priorities.

### Why exit code 1 on gaps found?
The tool can be wired into CI/CD pipelines, monitoring scripts, or cron jobs. A non-zero exit when gaps are found allows automation to trigger alerts without parsing output.

### Tradeoffs

| Decision | Chosen | Tradeoff |
|----------|--------|----------|
| Parsing | Regex patterns | Flexible, but regex can be slow on huge files |
| Memory | Generator | Efficient, but no random access to earlier lines |
| Output | Console + JSON/CSV | Covers human and machine consumers |
| Format support | 5 built-in patterns | Easy to extend; won't cover every custom format |
| Gap detection | Threshold-based | Simple, fast; misses distributed tampering patterns |

### Extending to a New Log Format
1. Add a new `(compiled_regex, strftime_format)` tuple to `TIMESTAMP_PATTERNS`
2. No other changes required — the parser tries all patterns automatically

---

## Requirements

- Python 3.7+
- No third-party libraries (standard library only: `re`, `datetime`, `argparse`, `json`, `csv`, `sys`)

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | No gaps found — log appears intact |
| 1 | Suspicious gaps detected |
