import sqlite3
from dataclasses import astuple
from itertools import islice
from typing import Iterable, Iterator, Union

from .parser import AccessLogEntry, QuarantineRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS access_logs (
    id INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    ip TEXT NOT NULL,
    ident TEXT NOT NULL,
    user TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    protocol TEXT NOT NULL,
    status INTEGER NOT NULL,
    size INTEGER,
    referer TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    UNIQUE (source_id, line_number)
);
CREATE INDEX IF NOT EXISTS idx_access_logs_ip_ts ON access_logs (ip, timestamp_utc);
CREATE TABLE IF NOT EXISTS quarantined_rows (
    id INTEGER PRIMARY KEY,
    source_id TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    raw_line TEXT NOT NULL,
    reason TEXT NOT NULL,
    UNIQUE (source_id, line_number)
);
"""

_ENTRY_COLS = (
    "line_number, ip, ident, user, timestamp_utc, method, path, protocol, "
    "status, size, referer, user_agent"
)


class LogStore:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path)
        self.db.executescript(_SCHEMA)

    def ingest(
        self,
        source_id: str,
        records: Iterable[Union[AccessLogEntry, QuarantineRecord]],
        batch_size: int = 1000,
    ) -> None:
        it = iter(records)
        while batch := list(islice(it, batch_size)):
            entries = [(source_id, *astuple(r)) for r in batch if isinstance(r, AccessLogEntry)]
            bad = [(source_id, *astuple(r)) for r in batch if isinstance(r, QuarantineRecord)]
            with self.db:
                self.db.executemany(
                    f"INSERT OR IGNORE INTO access_logs (source_id, {_ENTRY_COLS}) "
                    f"VALUES ({','.join('?' * 13)})",
                    entries,
                )
                self.db.executemany(
                    "INSERT OR IGNORE INTO quarantined_rows "
                    "(source_id, line_number, raw_line, reason) VALUES (?, ?, ?, ?)",
                    bad,
                )

    def iter_entries(self) -> Iterator[AccessLogEntry]:
        cur = self.db.execute(
            f"SELECT {_ENTRY_COLS} FROM access_logs ORDER BY timestamp_utc, source_id, line_number"
        )
        for row in cur:
            yield AccessLogEntry(*row)
