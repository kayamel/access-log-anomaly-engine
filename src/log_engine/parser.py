import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional, Union

_LINE = re.compile(
    r'^(\S+) (\S+) (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
)


@dataclass(frozen=True)
class AccessLogEntry:
    line_number: int
    ip: str
    ident: str
    user: str
    timestamp_utc: str
    method: str
    path: str
    protocol: str
    status: int
    size: Optional[int]
    referer: str
    user_agent: str


@dataclass(frozen=True)
class QuarantineRecord:
    line_number: int
    raw_line: str
    reason: str


def parse_line(line_number: int, raw: str) -> Union[AccessLogEntry, QuarantineRecord]:
    m = _LINE.match(raw)
    if not m:
        return QuarantineRecord(line_number, raw, "malformed line")
    ip, ident, user, ts, request, status, size, referer, agent = m.groups()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return QuarantineRecord(line_number, raw, "invalid ip")
    try:
        dt = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return QuarantineRecord(line_number, raw, "invalid timestamp or missing timezone offset")
    parts = request.split(" ")
    if len(parts) != 3:
        return QuarantineRecord(line_number, raw, "malformed request")
    return AccessLogEntry(
        line_number, ip, ident, user,
        dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        parts[0], parts[1], parts[2], int(status),
        None if size == "-" else int(size), referer, agent,
    )


def parse_lines(lines: Iterable[str]) -> Iterator[Union[AccessLogEntry, QuarantineRecord]]:
    for n, raw in enumerate(lines, 1):
        if raw.strip():
            yield parse_line(n, raw.rstrip("\r\n"))
