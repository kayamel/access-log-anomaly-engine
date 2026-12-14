English | [TÃ¼rkÃ§e](README.tr.md)

# Access Log Anomaly Engine

Offline anomaly detection for Apache/Nginx Combined Log Format files. Python standard library only (re, sqlite3, ipaddress, datetime, dataclasses, unittest).

## Problem & Design Rationale

- **Sliding window instead of fixed per-minute buckets.** A burst that straddles a minute boundary is split across two buckets and each half stays under the threshold. The detector evaluates a window ending at every event, based on event time (`timestamp_utc`), so the split does not matter.
- **Idempotency by file and line.** Every row is keyed by `(source_id, line_number)` with a UNIQUE constraint and `INSERT OR IGNORE`. Loading the same file twice adds nothing, while two distinct lines in the same second are both kept.
- **Quarantine instead of silent dropping.** Malformed lines, invalid IPs and timestamps without a timezone offset are stored in `quarantined_rows` with the line number, raw line and a reason. Whitespace-only lines are skipped.
- **Content-based source id.** The CLI uses the SHA-256 digest of the file content as `source_id`: the same content under another name or path is not inserted again, and new content written to the same path is not skipped because of old line numbers.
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

`PATH_ENUMERATION` strips the query string (`/urun?page=1` and `/urun?page=2` are one path `/urun`) when counting distinct paths and listing evidence; the raw path is kept in the database. Repeated requests to the same path are covered by `RATE_SPIKE`.

Each `AnomalyEvent` has `rule, ip, window_start_utc, window_end_utc, count, evidence` (up to 5 sample paths, sorted).

Quarantine reasons: `malformed line`, `invalid ip`, `invalid timestamp or missing timezone offset`, `malformed request`.

## Running Tests & CLI

```
python -m unittest discover -s tests

# bash
PYTHONPATH=src python -m log_engine examples/sample_access.log --db run.db
# PowerShell
$env:PYTHONPATH="src"; python -m log_engine examples/sample_access.log --db run.db
```

First run:

```
valid: 17, inserted: 17, duplicates: 0, quarantined: 1
anomalies: 2
  PATH_ENUMERATION ip=198.51.100.7 2023-10-10T12:00:55Z -> 2023-10-10T12:01:05Z count=10 evidence=/hidden0, /hidden1, /hidden2, /hidden3, /hidden4
  CREDENTIAL_BRUTE_FORCE ip=203.0.113.5 2023-10-10T12:01:00Z -> 2023-10-10T12:01:04Z count=5 evidence=/login
```

Second run against the same database (idempotent):

```
valid: 17, inserted: 0, duplicates: 17, quarantined: 1
anomalies: 2
  PATH_ENUMERATION ip=198.51.100.7 2023-10-10T12:00:55Z -> 2023-10-10T12:01:05Z count=10 evidence=/hidden0, /hidden1, /hidden2, /hidden3, /hidden4
  CREDENTIAL_BRUTE_FORCE ip=203.0.113.5 2023-10-10T12:01:00Z -> 2023-10-10T12:01:04Z count=5 evidence=/login
```

`--db` defaults to `:memory:`; use a file path to keep data between runs.

Tests cover:

- sliding window across a minute boundary (5 requests at 12:00:55 + 5 at 12:01:05), and no match when events are exactly one window apart
- identical alerts for shuffled (out-of-order) input
- UTC normalization of timezone offsets
- brute-force and rate-spike rules, including the strict "exceeds" threshold of the latter
- quarantine of malformed lines, invalid IPs and missing timezone offsets; blank lines skipped
- idempotent re-ingest, same-second lines kept, store to detector end to end
- query strings collapsed into one path for `PATH_ENUMERATION`
- CLI: same content under two file names inserts nothing; same path with new content inserts all new rows

## Current Limitations

- After a threshold is reached the window is reset, so a sustained attack yields a new alert for every threshold-sized chunk of requests.
- Offline file analysis only; there is no real-time stream processing.
- Deterministic rules only; no machine learning.
- Detection groups all stored entries by IP in memory.
- `RATE_SPIKE` uses a fixed threshold; there is no per-IP dynamic baseline.
- The in-memory IP grouping could be replaced by SQL range queries over the `(ip, timestamp_utc)` index for large datasets.
- The SHA-256 content hash is meant for completed, static log files; if lines are appended to the same file later (append-only growth), the hash changes and the file is processed as a new source.
- `PATH_ENUMERATION` counts only the URL path before the query string (`?`); scans of the same path with different query parameters fall under the `RATE_SPIKE` rule.
