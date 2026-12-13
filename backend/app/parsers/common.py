from __future__ import annotations

import re
from datetime import datetime, timezone

ISO_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.+)$"
)
SYSLOG_BSD_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<prog>[^:\s]+?)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|\S+)")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_timestamp(raw_ts: str, default_year: int | None = None) -> datetime | None:
    s = raw_ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return to_utc(datetime.fromisoformat(s))
    except ValueError:
        pass

    m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$", raw_ts.strip())
    if m:
        mon_s, day_s, time_s = m.groups()
        mon = MONTHS.get(mon_s)
        if mon:
            yr = default_year or datetime.now(timezone.utc).year
            hh, mm, ss = (int(x) for x in time_s.split(":"))
            return datetime(yr, mon, int(day_s), hh, mm, ss, tzinfo=timezone.utc)
    return None


def extract_kv(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in KV_RE.findall(text):
        result[k.lower()] = v.strip('"')
    return result


def tag_command_signals(command_line: str | None) -> list[str]:
    if not command_line:
        return []
    low = command_line.lower()
    tags: list[str] = []
    if "powershell" in low and ("-enc" in low or "-encodedcommand" in low or "iex" in low or "frombase64string" in low):
        tags.append("encoded_powershell")
    elif "powershell" in low or "cmd.exe /c" in low:
        tags.append("command_shell")
    if any(tok in low for tok in ("whoami", "nltest", "net user", "net group", "ipconfig", "systeminfo", "adfind")):
        tags.append("host_discovery")
    if any(tok in low for tok in ("lsass", "mimikatz", "sekurlsa", "ntds.dit", "procdump", "comsvcs.dll")):
        tags.append("credential_dump")
    if any(tok in low for tok in ("psexec", "wmic", "winrs", "net use \\\\", "smb", "mstsc")):
        tags.append("lateral_tool")
    if any(tok in low for tok in ("schtasks", "reg add", "sc create", "new-service")):
        tags.append("persistence_cmd")
    if any(tok in low for tok in ("curl ", "wget ", "invoke-webrequest", "certutil -urlcache", "bitsadmin")):
        tags.append("ingress_transfer")
    return tags
