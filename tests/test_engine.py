import contextlib
import io
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from log_engine.__main__ import main
from log_engine.detector import RuleParams, detect
from log_engine.parser import AccessLogEntry, QuarantineRecord, parse_lines
from log_engine.store import LogStore

ATTACKER = "198.51.100.7"


def line(ip, ts, path, status, tz="+0000"):
    return f'{ip} - - [10/Oct/2023:{ts} {tz}] "GET {path} HTTP/1.1" {status} 512 "-" "curl/8.0"'


def entries(lines):
    return [r for r in parse_lines(lines) if isinstance(r, AccessLogEntry)]


def enumeration_lines():
    return (
        [line(ATTACKER, "12:00:55", f"/a{i}", 404) for i in range(5)]
        + [line(ATTACKER, "12:01:05", f"/b{i}", 404) for i in range(5)]
    )


class SlidingWindowTest(unittest.TestCase):
    def test_window_crossing_minute_boundary_is_caught(self):
        events = detect(entries(enumeration_lines()))
        self.assertEqual([e.rule for e in events], ["PATH_ENUMERATION"])
        self.assertEqual(events[0].count, 10)
        self.assertEqual(events[0].window_start_utc, "2023-10-10T12:00:55Z")
        self.assertEqual(events[0].window_end_utc, "2023-10-10T12:01:05Z")
        self.assertEqual(events[0].evidence, ("/a0", "/a1", "/a2", "/a3", "/a4"))

    def test_events_exactly_window_apart_are_not_combined(self):
        lines = [line(ATTACKER, "12:00:55", f"/a{i}", 404) for i in range(5)] + [
            line(ATTACKER, "12:01:55", f"/b{i}", 404) for i in range(5)
        ]
        self.assertEqual(detect(entries(lines)), [])

    def test_out_of_order_input_is_deterministic(self):
        lines = enumeration_lines()
        shuffled = lines[:]
        random.Random(1).shuffle(shuffled)
        self.assertEqual(detect(entries(lines)), detect(entries(shuffled)))
        self.assertEqual(len(detect(entries(shuffled))), 1)

    def test_timezone_offset_normalized_to_utc(self):
        (e,) = entries([line("192.0.2.1", "14:00:00", "/", 200, tz="+0200")])
        self.assertEqual(e.timestamp_utc, "2023-10-10T12:00:00Z")


class RuleTest(unittest.TestCase):
    def test_credential_brute_force(self):
        lines = [line(ATTACKER, f"12:00:0{i}", "/login", 401) for i in range(5)]
        lines += [line("203.0.113.9", f"12:00:0{i}", "/index", 401) for i in range(5)]
        events = detect(entries(lines))
        self.assertEqual([(e.rule, e.ip, e.count) for e in events],
                         [("CREDENTIAL_BRUTE_FORCE", ATTACKER, 5)])

    def test_rate_spike_requires_exceeding_threshold(self):
        lines = [line(ATTACKER, f"12:00:0{i}", "/", 200) for i in range(6)]
        params = RuleParams(60, 5)
        self.assertEqual([e.rule for e in detect(entries(lines), rate_spike=params)], ["RATE_SPIKE"])
        self.assertEqual(detect(entries(lines[:5]), rate_spike=params), [])


class PathNormalizationTest(unittest.TestCase):
    def test_query_variants_count_as_one_path(self):
        same = [line(ATTACKER, f"12:00:0{i % 10}", f"/urun?page={i}", 404) for i in range(1, 11)]
        self.assertEqual(detect(entries(same)), [])
        distinct = [line(ATTACKER, f"12:00:0{i % 10}", f"/urun{i}", 404) for i in range(1, 11)]
        self.assertEqual([e.rule for e in detect(entries(distinct))], ["PATH_ENUMERATION"])


class CliSourceIdTest(unittest.TestCase):
    def run_cli(self, path, db):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main([str(path), "--db", str(db)])
        return out.getvalue()

    def count(self, db):
        import sqlite3
        con = sqlite3.connect(db)
        try:
            return con.execute("SELECT COUNT(*) FROM access_logs").fetchone()[0]
        finally:
            con.close()

    def test_same_content_under_different_names_is_not_reinserted(self):
        content = "\n".join(line("192.0.2.1", f"12:00:0{i}", "/", 200) for i in range(3)) + "\n"
        with tempfile.TemporaryDirectory() as d:
            a, b, db = Path(d, "a.log"), Path(d, "b.log"), Path(d, "x.db")
            a.write_text(content)
            b.write_text(content)
            self.assertIn("valid: 3, inserted: 3, duplicates: 0", self.run_cli(a, db))
            self.assertIn("valid: 3, inserted: 0, duplicates: 3", self.run_cli(b, db))
            self.assertEqual(self.count(db), 3)

    def test_same_path_with_new_content_is_inserted(self):
        with tempfile.TemporaryDirectory() as d:
            log, db = Path(d, "a.log"), Path(d, "x.db")
            for name in ("/one", "/two"):
                log.write_text("\n".join(line("192.0.2.1", f"12:00:0{i}", name, 200) for i in range(3)) + "\n")
                self.assertIn("valid: 3, inserted: 3, duplicates: 0", self.run_cli(log, db))
            self.assertEqual(self.count(db), 6)


class StoreAndQuarantineTest(unittest.TestCase):
    LINES = [
        line("192.0.2.1", "12:00:00", "/", 200),
        line("192.0.2.1", "12:00:00", "/", 200),
        "garbage",
    ]

    def counts(self, store):
        return tuple(
            store.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("access_logs", "quarantined_rows")
        )

    def test_reingest_is_idempotent_and_same_second_rows_kept(self):
        store = LogStore()
        store.ingest("a.log", parse_lines(self.LINES), batch_size=2)
        self.assertEqual(self.counts(store), (2, 1))
        store.ingest("a.log", parse_lines(self.LINES), batch_size=2)
        self.assertEqual(self.counts(store), (2, 1))
        store.ingest("b.log", parse_lines(self.LINES))
        self.assertEqual(self.counts(store), (4, 2))
        self.assertEqual(len(list(store.iter_entries())), 4)

    def test_blank_lines_are_skipped_but_line_numbers_kept(self):
        records = list(parse_lines(["", line("192.0.2.1", "12:00:00", "/", 200), "  \n", "\n"]))
        self.assertEqual([r.line_number for r in records], [2])

    def test_store_to_detect_end_to_end(self):
        store = LogStore()
        lines = enumeration_lines()
        random.Random(2).shuffle(lines)
        store.ingest("a.log", parse_lines(lines))
        stored = list(store.iter_entries())
        self.assertEqual([e.timestamp_utc for e in stored], sorted(e.timestamp_utc for e in stored))
        self.assertEqual([(e.rule, e.count) for e in detect(stored)], [("PATH_ENUMERATION", 10)])

    def test_bad_lines_are_quarantined_with_reason(self):
        lines = [
            "not a log line",
            line("999.0.2.1", "12:00:00", "/", 200),
            '192.0.2.1 - - [10/Oct/2023:12:00:00] "GET / HTTP/1.1" 200 5 "-" "-"',
            line("192.0.2.1", "12:00:00", "/", 200),
        ]
        records = list(parse_lines(lines))
        bad = [r for r in records if isinstance(r, QuarantineRecord)]
        self.assertEqual([(r.line_number, r.raw_line) for r in bad],
                         [(1, lines[0]), (2, lines[1]), (3, lines[2])])
        self.assertEqual([r.reason for r in bad][1:],
                         ["invalid ip", "invalid timestamp or missing timezone offset"])
        self.assertIsInstance(records[3], AccessLogEntry)


if __name__ == "__main__":
    unittest.main()
