from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any

from app.models import NormalizedEvent
from app.parsers.common import parse_timestamp, tag_command_signals

HIGH_SIGNAL_WINDOWS_CODES = {
    "4624": "AUTH_SUCCESS",
    "4625": "AUTH_FAIL",
    "4672": "PRIV_ESC",
    "4688": "PROCESS_CREATE",
    "4698": "PERSISTENCE",
    "4720": "ACCOUNT_CREATED",
    "4728": "PRIV_GROUP_ADD",
    "4732": "PRIV_GROUP_ADD",
    "1102": "LOG_CLEARED",
    "7045": "SERVICE_INSTALL",
    "1": "PROCESS_CREATE",
    "3": "NETWORK_CONNECT",
}

NOISE_WINDOWS_CODES = {"4634", "4647", "5156", "5158"}


def _build_windows_event(data: dict[str, Any], raw_line: str, event_id: str) -> NormalizedEvent | None:
    ts_raw = (
        data.get("TimeCreated")
        or data.get("timestamp")
        or data.get("@timestamp")
        or data.get("UtcTime")
    )
    if not ts_raw:
        return None
    ts = parse_timestamp(str(ts_raw))
    if ts is None:
        return None

    code_val = data.get("EventID") or data.get("event_id") or data.get("Id")
    event_code = str(code_val) if code_val is not None else None
    host = str(data.get("Computer") or data.get("host") or "unknown")
    user = data.get("TargetUserName") or data.get("SubjectUserName") or data.get("User")
    src_ip = data.get("IpAddress") or data.get("SourceIp") or data.get("src_ip")
    dst_ip = data.get("DestinationIp") or data.get("dst_ip")
    proc = data.get("NewProcessName") or data.get("Image")
    cmd = data.get("CommandLine")
    logon_type = str(data.get("LogonType") or "")

    action = HIGH_SIGNAL_WINDOWS_CODES.get(event_code or "", "WINDOWS_EVENT")
    tags = tag_command_signals(str(cmd) if cmd else None)
    is_noise = event_code in NOISE_WINDOWS_CODES
    noise_reason = f"routine_windows_event_{event_code}" if is_noise else None

    if event_code == "4625":
        tags.append("win_auth_failure")
    elif event_code == "4624":
        user_str = str(user or "")
        if user_str.endswith("$") or user_str.upper() in {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"}:
            is_noise = True
            noise_reason = "machine_or_service_logon"
        else:
            tags.append("win_auth_success")
            if logon_type in {"3", "10"}:
                tags.append("remote_logon")
    elif event_code == "4672":
        user_str = str(user or "")
        if user_str.endswith("$") or user_str.upper() == "SYSTEM":
            is_noise = True
            noise_reason = "system_special_privilege_routine"
        else:
            tags.append("special_privileges")
    elif event_code == "4698":
        tags.append("scheduled_task")
    elif event_code == "7045":
        tags.append("service_install")
    elif event_code in {"4720", "4728", "4732"}:
        tags.append("account_privilege_change")
    elif event_code == "1102":
        tags.append("audit_log_cleared")

    msg = str(data.get("Message") or data.get("TaskName") or cmd or f"Windows Event {event_code}")
    return NormalizedEvent(
        event_id=event_id,
        timestamp=ts,
        source="windows",
        host=host,
        program=str(data.get("Provider") or "Microsoft-Windows-Security-Auditing"),
        event_code=event_code,
        src_ip=str(src_ip) if src_ip and str(src_ip) not in {"-", "::1", "127.0.0.1"} else None,
        dst_ip=str(dst_ip) if dst_ip else None,
        user=str(user) if user and str(user) != "-" else None,
        action=action,
        process_name=str(proc) if proc else None,
        command_line=str(cmd) if cmd else None,
        message=msg,
        raw_line=raw_line,
        is_noise_candidate=is_noise,
        noise_reason=noise_reason,
        signal_tags=tags,
    )


def parse_windows_json(line: str, event_id: str) -> NormalizedEvent | None:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    return _build_windows_event(obj, line, event_id)


def parse_windows_xml(xml_text: str, event_id: str) -> NormalizedEvent | None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    # Handle optional XML namespace cleanly
    def local(tag: str) -> str:
        return tag.split("}", 1)[-1]

    data: dict[str, Any] = {}
    for elem in root.iter():
        name = local(elem.tag)
        if name == "EventID" and elem.text:
            data["EventID"] = elem.text.strip()
        elif name == "Computer" and elem.text:
            data["Computer"] = elem.text.strip()
        elif name == "TimeCreated":
            st = elem.attrib.get("SystemTime")
            if st:
                data["TimeCreated"] = st
        elif name == "Data":
            key = elem.attrib.get("Name")
            if key and elem.text:
                data[key] = elem.text.strip()

    return _build_windows_event(data, xml_text.strip(), event_id)
