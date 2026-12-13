from __future__ import annotations

import json
import re
from datetime import datetime

from app.models import NormalizedEvent
from app.parsers.auth_parser import parse_auth_line
from app.parsers.common import to_utc
from app.parsers.syslog_parser import parse_cef_line, parse_syslog_line
from app.parsers.windows_parser import (
    _build_windows_event,
    looks_like_windows_csv,
    parse_windows_csv,
    parse_windows_json,
    parse_windows_xml,
)

XML_EVENT_RE = re.compile(r"<Event\b[^>]*>.*?</Event>", re.S)


def parse_logs(
    raw_text: str,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> tuple[list[NormalizedEvent], list[str]]:
    events: list[NormalizedEvent] = []
    warnings: list[str] = []
    stripped = raw_text.strip()
    if not stripped:
        return events, warnings

    start_utc = to_utc(start_time) if start_time else None
    end_utc = to_utc(end_time) if end_time else None

    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"evt-{counter:05d}"

    # Support full JSON array payloads (e.g., exported SIEM / EVTX JSON arrays)
    if stripped.startswith("["):
        try:
            items = json.loads(stripped)
            if isinstance(items, list):
                for idx, item in enumerate(items, start=1):
                    if isinstance(item, dict):
                        ev = _build_windows_event(item, json.dumps(item), next_id())
                        if ev:
                            events.append(ev)
                        else:
                            warnings.append(f"Item #{idx}: missing timestamp or unrecognized JSON schema")
                return _filter_window(events, start_utc, end_utc), warnings
        except json.JSONDecodeError:
            pass

    # Support EVTX / SIEM exported CSV payloads
    first_line = stripped.splitlines()[0].strip()
    if looks_like_windows_csv(first_line):
        csv_events, csv_warnings = parse_windows_csv(stripped, next_id)
        csv_events.sort(key=lambda e: e.timestamp)
        return _filter_window(csv_events, start_utc, end_utc), csv_warnings

    # Extract multi-line XML <Event> blocks if present, leaving remaining lines
    remaining = raw_text
    if "<Event" in remaining:
        def _consume_xml(match: re.Match[str]) -> str:
            block = match.group(0)
            ev = parse_windows_xml(block, next_id())
            if ev:
                events.append(ev)
            else:
                warnings.append("Skipped malformed XML <Event> block")
            return ""

        remaining = XML_EVENT_RE.sub(_consume_xml, remaining)

    for line_no, raw_line in enumerate(remaining.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        ev: NormalizedEvent | None = None
        if line.startswith("{"):
            ev = parse_windows_json(line, next_id())
        elif line.startswith("CEF:"):
            ev = parse_cef_line(line, next_id())
        else:
            ev = parse_auth_line(line, next_id())
            if ev is None:
                ev = parse_syslog_line(line, next_id())

        if ev is None:
            warnings.append(f"Line {line_no}: unrecognized log format ({line[:60]})")
            continue
        events.append(ev)

    events.sort(key=lambda e: e.timestamp)
    return _filter_window(events, start_utc, end_utc), warnings


def _filter_window(
    events: list[NormalizedEvent],
    start_utc: datetime | None,
    end_utc: datetime | None,
) -> list[NormalizedEvent]:
    if not start_utc and not end_utc:
        return events
    filtered: list[NormalizedEvent] = []
    for ev in events:
        if start_utc and ev.timestamp < start_utc:
            continue
        if end_utc and ev.timestamp > end_utc:
            continue
        filtered.append(ev)
    return filtered
