import argparse
from collections import Counter

from .detector import detect
from .parser import AccessLogEntry, parse_lines
from .store import LogStore


def main() -> None:
    ap = argparse.ArgumentParser(prog="log_engine")
    ap.add_argument("log_file")
    ap.add_argument("--db", default=":memory:")
    args = ap.parse_args()

    store = LogStore(args.db)
    seen = Counter()

    def stream(f):
        for r in parse_lines(f):
            seen["accepted" if isinstance(r, AccessLogEntry) else "quarantined"] += 1
            yield r

    def total(table):
        return store.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    before = total("access_logs")
    with open(args.log_file, encoding="utf-8", errors="replace") as f:
        store.ingest(args.log_file, stream(f))
    inserted = total("access_logs") - before

    print(f"accepted: {seen['accepted']}")
    print(f"skipped duplicates: {seen['accepted'] - inserted}")
    print(f"quarantined: {seen['quarantined']}")
    events = detect(store.iter_entries())
    print(f"anomalies: {len(events)}")
    for e in events:
        print(f"  {e.rule} ip={e.ip} {e.window_start_utc} -> {e.window_end_utc} "
              f"count={e.count} evidence={', '.join(e.evidence)}")


main()
