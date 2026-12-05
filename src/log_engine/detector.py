from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Iterable, List, Tuple

from .parser import AccessLogEntry

SENSITIVE_PATHS = frozenset({"/login", "/admin", "/wp-login.php", "/api/auth"})
_FMT = "%Y-%m-%dT%H:%M:%SZ"


@dataclass(frozen=True)
class RuleParams:
    window_seconds: int
    threshold: int


@dataclass(frozen=True)
class AnomalyEvent:
    rule: str
    ip: str
    window_start_utc: str
    window_end_utc: str
    count: int
    evidence: Tuple[str, ...]


def _scan(rule, ip, events, params, distinct):
    # Sliding window anchored at each event: keeps events with end - ts < window_seconds.
    win = deque()
    paths = Counter()
    out = []
    for e in events:
        t = datetime.strptime(e.timestamp_utc, _FMT)
        while win and (t - win[0][0]).total_seconds() >= params.window_seconds:
            _, p = win.popleft()
            paths[p] -= 1
            if not paths[p]:
                del paths[p]
        p = e.path.split("?", 1)[0] if distinct else e.path
        win.append((t, p))
        paths[p] += 1
        n = len(paths) if distinct else len(win)
        if n >= params.threshold:
            out.append(AnomalyEvent(
                rule, ip, win[0][0].strftime(_FMT), e.timestamp_utc, n,
                tuple(sorted(paths)[:5]),
            ))
            win.clear()
            paths.clear()
    return out


def detect(
    entries: Iterable[AccessLogEntry],
    path_enumeration: RuleParams = RuleParams(60, 10),
    credential_brute_force: RuleParams = RuleParams(60, 5),
    rate_spike: RuleParams = RuleParams(60, 100),
) -> List[AnomalyEvent]:
    by_ip = defaultdict(list)
    for e in entries:
        by_ip[e.ip].append(e)

    # RATE_SPIKE fires when the count exceeds the threshold, so it triggers at threshold + 1.
    rules: List[Tuple[str, RuleParams, bool, Callable[[AccessLogEntry], bool]]] = [
        ("PATH_ENUMERATION", path_enumeration, True, lambda e: e.status == 404),
        ("CREDENTIAL_BRUTE_FORCE", credential_brute_force, False,
         lambda e: e.status in (401, 403) and e.path.split("?")[0] in SENSITIVE_PATHS),
        ("RATE_SPIKE", RuleParams(rate_spike.window_seconds, rate_spike.threshold + 1),
         False, lambda e: True),
    ]

    result = []
    for ip, items in by_ip.items():
        items.sort(key=lambda e: (e.timestamp_utc, e.path, e.status, e.line_number))
        for rule, params, distinct, match in rules:
            result += _scan(rule, ip, [e for e in items if match(e)], params, distinct)
    result.sort(key=lambda a: (a.window_start_utc, a.rule, a.ip))
    return result
