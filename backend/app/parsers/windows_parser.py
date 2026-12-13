from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable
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
    "4769": "KERBEROS_TGS",
    "4104": "POWERSHELL_SCRIPT",
    "1102": "LOG_CLEARED",
    "7045": "SERVICE_INSTALL",
    "1": "PROCESS_CREATE",
    "3": "NETWORK_CONNECT",
    "10": "PROCESS_ACCESS",
    "11": "FILE_CREATE",
    "22": "DNS_QUERY",
}

NOISE_WINDOWS_CODES = {"4634", "4647", "5156", "5158"}
BENIGN_DNS_SUFFIXES = (
    ".local",
    ".lan",
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "office.com",
    "digicert.com",
)
MSG_FIELD_PATTERNS = {
    "TargetUserName": re.compile(r"Account Name:\s*([^\r\n\t]+)", re.I),
    "IpAddress": re.compile(r"Source Network Address:\s*([^\r\n\t]+)", re.I),
    "LogonType": re.compile(r"Logon Type:\s*(\d+)", re.I),
    "CommandLine": re.compile(r"Process Command Line:\s*([^\r\n]+)", re.I),
    "NewProcessName": re.compile(r"New Process Name:\s*([^\r\n]+)", re.I),
}


def _build_windows_event(data: dict[str, Any], raw_line: str, event_id: str) -> NormalizedEvent | None:
    ts_raw = (
        data.get("TimeCreated")
        or data.get("Date and Time")
        or data.get("timestamp")
        or data.get("@timestamp")
        or data.get("UtcTime")
    )
    if not ts_raw:
        return None
    ts = parse_timestamp(str(ts_raw))
    if ts is None:
        return None

    raw_msg = str(data.get("Message") or "")
    if raw_msg:
        for field_key, pattern in MSG_FIELD_PATTERNS.items():
            if not data.get(field_key):
                matches = pattern.findall(raw_msg)
                if matches:
                    val = matches[-1].strip()
                    if val and val != "-":
                        data[field_key] = val

    code_val = (
        data.get("EventID")
        or data.get("Event ID")
        or data.get("event_id")
        or data.get("Id")
    )
    event_code = str(code_val).strip() if code_val is not None and str(code_val).strip() else None
    host = str(data.get("Computer") or data.get("MachineName") or data.get("host") or "unknown").strip()
    user = (
        data.get("TargetUserName")
        or data.get("SubjectUserName")
        or data.get("AccountName")
        or data.get("User")
    )
    src_ip = data.get("IpAddress") or data.get("SourceIp") or data.get("ClientAddress") or data.get("src_ip")
    dst_ip = data.get("DestinationIp") or data.get("dst_ip")
    proc = data.get("NewProcessName") or data.get("Image") or data.get("SourceImage")
    cmd = data.get("CommandLine") or data.get("ScriptBlockText")
    logon_type = str(data.get("LogonType") or "").strip()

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
            if logon_type == "10":
                tags.extend(["remote_logon", "rdp_logon"])
            elif logon_type == "3":
                tags.extend(["remote_logon", "smb_network_logon"])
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
    elif event_code == "4720":
        tags.append("account_create")
    elif event_code in {"4728", "4732"}:
        tags.append("priv_group_modify")
    elif event_code == "4769":
        enc = str(data.get("TicketEncryptionType") or "").lower()
        svc = str(data.get("ServiceName") or "")
        if enc in {"0x17", "0x18", "23", "24"} and not svc.endswith("$") and svc.lower() != "krbtgt":
            tags.append("kerberoasting")
        else:
            is_noise = True
            noise_reason = "routine_kerberos_tgs"
    elif event_code == "4104":
        script_low = str(cmd or raw_msg).lower()
        if any(
            k in script_low
            for k in ("frombase64string", "invoke-mimikatz", "downloadstring", "net.webclient", "iex ", "sekurlsa")
        ):
            if "encoded_powershell" not in tags:
                tags.append("encoded_powershell")
        elif not tags:
            is_noise = True
            noise_reason = "benign_powershell_scriptblock"
    elif event_code == "10":
        target_img = str(data.get("TargetImage") or "").lower()
        if "lsass.exe" in target_img:
            tags.append("credential_dump")
        else:
            is_noise = True
            noise_reason = "benign_process_access"
    elif event_code == "11":
        target_file = str(data.get("TargetFilename") or "").lower()
        if any(
            tok in target_file
            for tok in (".kness_locked", ".encrypted", ".locked", "readme_restore", "decrypt_instructions")
        ):
            tags.append("ransomware_encrypt")
        elif target_file.endswith((".7z", ".rar", ".zip", ".tar.gz")):
            tags.append("archive_collection")
        elif target_file.endswith((".ps1", ".hta", ".bat", ".vbs", ".exe", ".dll")) and any(
            p in target_file for p in ("\\temp\\", "\\users\\public\\", "\\programdata\\", "/tmp/")
        ):
            tags.append("ingress_transfer")
        else:
            is_noise = True
            noise_reason = "routine_file_create"
    elif event_code == "22":
        qname = str(data.get("QueryName") or "").strip(".").lower()
        if not qname or qname.endswith(BENIGN_DNS_SUFFIXES):
            is_noise = True
            noise_reason = "routine_dns_query"
        elif len(qname) > 45 or any(k in qname for k in ("c2", "exfil", "tunnel", "dnscat", "iodine")):
            tags.append("dns_c2")
        else:
            is_noise = True
            noise_reason = "routine_dns_query"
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


CSV_EVENT_ID_COLS = {"eventid", "event id", "event_id", "id"}
CSV_TIME_COLS = {"timecreated", "date and time", "timestamp", "@timestamp", "utctime"}


def looks_like_windows_csv(first_line: str) -> bool:
    if "," not in first_line or first_line.startswith(("{", "[", "<", "CEF:")):
        return False
    try:
        headers = next(csv.reader([first_line]))
    except csv.Error:
        return False
    lowered = {h.strip().lstrip("\ufeff").lower() for h in headers if h.strip()}
    return bool(lowered & CSV_EVENT_ID_COLS) and bool(lowered & CSV_TIME_COLS)


def parse_windows_csv(
    raw_csv: str,
    next_id: Callable[[], str],
) -> tuple[list[NormalizedEvent], list[str]]:
    events: list[NormalizedEvent] = []
    warnings: list[str] = []
    reader = csv.DictReader(io.StringIO(raw_csv.lstrip("\ufeff")))
    for row_idx, row in enumerate(reader, start=2):
        cleaned = {
            (k.strip() if k else ""): (v.strip() if isinstance(v, str) else v)
            for k, v in row.items()
            if k
        }
        if not any(cleaned.values()):
            continue
        raw_repr = ",".join(str(v or "") for v in cleaned.values())
        ev = _build_windows_event(cleaned, raw_repr, next_id())
        if ev is not None:
            events.append(ev)
        else:
            warnings.append(f"CSV row {row_idx}: missing valid timestamp or schema")
    return events, warnings
