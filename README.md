English | [Türkçe](README.tr.md)

# Access Log Anomaly Engine

Offline anomaly detection for Apache/Nginx Combined Log Format files. Python standard library only (re, sqlite3, ipaddress, datetime, dataclasses, unittest).

## Problem & Design Rationale

- **Sliding window instead of fixed per-minute buckets.** A burst that straddles a minute boundary is split across two buckets and each half stays under the threshold. The detector evaluates a window ending at every event, based on event time (`timestamp_utc`), so the split does not matter.
- **Idempotency by file and line.** Every row is keyed by `(source_id, line_number)` with a UNIQUE constraint and `INSERT OR IGNORE`. Loading the same file twice adds nothing, while two distinct lines in the same second are both kept.
- **Quarantine instead of silent dropping.** Malformed lines, invalid IPs and timestamps without a timezone offset are stored in `quarantined_rows` with the line number, raw line and a reason. Whitespace-only lines are skipped.
- Timestamps must carry a timezone offset and are normalized to UTC (`YYYY-MM-DDTHH:MM:SSZ`).

## Example Trace

IP `198.51.100.7` requests 10 distinct missing paths: 5 at 12:00:55 and 5 at 12:01:05. Threshold is 10 distinct 404 paths.

| Method | 12:00 bucket / window | 12:01 bucket / window | Result |
|---|---|---|---|
| Fixed per-minute count | 5 | 5 | Missed (5 < 10 in both) |
| 60-second sliding window ending 12:01:05 | covers 12:00:55 - 12:01:05 | | 10 distinct paths in 10 seconds: `PATH_ENUMERATION` |

## Detection Rules & Quarantine

Defaults (per IP, `RuleParams(window_seconds, threshold)`, overridable in `detect()`):

| Rule | Condition | Window | Threshold |
|---|---|---|---|
| `PATH_ENUMERATION` | distinct paths answered with 404 | 60 s | >= 10 |
| `CREDENTIAL_BRUTE_FORCE` | 401/403 on `/login`, `/admin`, `/wp-login.php`, `/api/auth` | 60 s | >= 5 |
| `RATE_SPIKE` | total requests | 60 s | > 100 |

Each `AnomalyEvent` has `rule, ip, window_start_utc, window_end_utc, count, evidence` (up to 5 sample paths, sorted).

Quarantine reasons: `malformed line`, `invalid ip`, `invalid timestamp or missing timezone offset`, `malformed request`.

## Running Tests & CLI

```
python -m unittest discover -s tests

# bash
PYTHONPATH=src python -m log_engine examples/sample_access.log --db :memory:
# PowerShell
$env:PYTHONPATH="src"; python -m log_engine examples/sample_access.log --db :memory:
```

The CLI prints accepted lines, skipped duplicates, quarantined lines and the detected anomalies. Use a file path for `--db` to keep data between runs; re-running the same file then reports its lines as skipped duplicates.

## Current Limitations

- After a threshold is reached the window is reset, so a sustained attack yields a new alert for every threshold-sized chunk of requests.
- Offline file analysis only; there is no real-time stream processing.
- Deterministic rules only; no machine learning.
- Detection groups all stored entries by IP in memory.
