import argparse
import hashlib
from collections import Counter

from .detector import detect
from .parser import AccessLogEntry, parse_lines
from .store import LogStore


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="log_engine")
    ap.add_argument("log_file")
    ap.add_argument("--db", default=":memory:")
    args = ap.parse_args(argv)

    store = LogStore(args.db)
    seen = Counter()

    def stream(f):
        for r in parse_lines(f):
            seen["accepted" if isinstance(r, AccessLogEntry) else "quarantined"] += 1
            yield r

    def total(table):
        return store.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    with open(args.log_file, "rb") as f:
        source_id = hashlib.file_digest(f, "sha256").hexdigest()

    before = total("access_logs")
    with open(args.log_file, encoding="utf-8", errors="replace") as f:
        store.ingest(source_id, stream(f))
    inserted = total("access_logs") - before

    print(f"valid: {seen['accepted']}, inserted: {inserted}, "
          f"duplicates: {seen['accepted'] - inserted}, quarantined: {seen['quarantined']}")
    events = detect(store.iter_entries())
    store.db.close()
    print(f"anomalies: {len(events)}")
    for e in events:
        print(f"  {e.rule} ip={e.ip} {e.window_start_utc} -> {e.window_end_utc} "
              f"count={e.count} evidence={', '.join(e.evidence)}")


if __name__ == "__main__":
    main()
