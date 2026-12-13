from __future__ import annotations

import re

from app.models import NormalizedEvent
from app.parsers.common import ISO_PREFIX_RE, SYSLOG_BSD_RE, extract_kv, parse_timestamp, tag_command_signals

AUTH_PROGRAMS = {"sshd", "sudo", "su", "pam", "useradd", "usermod", "login", "vpn-auth"}

SSH_FAIL_RE = re.compile(
    r"(?:Failed password|Invalid user|Failed publickey)\s+(?:for\s+(?:invalid user\s+)?)?(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.I,
)
SSH_OK_RE = re.compile(
    r"Accepted\s+(?:password|publickey|keyboard-interactive)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.I,
)
SUDO_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*.*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
USER_CREATE_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)", re.I)
GROUP_ADD_RE = re.compile(
    r"add\s+'(?P<user>[^']+)'\s+to\s+(?:shadow\s+)?group\s+'(?P<group>sudo|wheel|root|admin|docker)'",
    re.I,
)


def _split_syslog_header(line: str) -> tuple[str, str, str, str] | None:
    m_iso = ISO_PREFIX_RE.match(line)
    if m_iso:
        ts_raw, rest = m_iso.group("ts"), m_iso.group("rest")
        parts = rest.split(None, 2)
        if len(parts) < 3:
            return None
        host, prog_raw, msg = parts
        prog = prog_raw.rstrip(":").split("[")[0]
        return ts_raw, host, prog, msg

    m_bsd = SYSLOG_BSD_RE.match(line)
    if m_bsd:
        ts_raw = f"{m_bsd.group('mon')} {m_bsd.group('day')} {m_bsd.group('time')}"
        return ts_raw, m_bsd.group("host"), m_bsd.group("prog"), m_bsd.group("msg")

    return None


def parse_auth_line(line: str, event_id: str) -> NormalizedEvent | None:
    parts = _split_syslog_header(line)
    if not parts:
        return None
    ts_raw, host, prog, msg = parts
    prog_low = prog.lower()
    if prog_low not in AUTH_PROGRAMS and not any(
        kw in msg for kw in ("Failed password", "Accepted password", "Accepted publickey", "Invalid user", "USER=root")
    ):
        return None

    ts = parse_timestamp(ts_raw)
    if ts is None:
        return None

    kv = extract_kv(msg)
    user = kv.get("user")
    src_ip = kv.get("src_ip") or kv.get("rhost")
    action = "AUTH_EVENT"
    tags: list[str] = []
    is_noise = False
    noise_reason: str | None = None
    cmd: str | None = None

    if m_fail := SSH_FAIL_RE.search(msg):
        action = "AUTH_FAIL"
        user = m_fail.group("user")
        src_ip = m_fail.group("ip")
        tags.append("auth_failure")
    elif m_ok := SSH_OK_RE.search(msg):
        action = "AUTH_SUCCESS"
        user = m_ok.group("user")
        src_ip = m_ok.group("ip")
        tags.append("auth_success")
    elif m_sudo := SUDO_RE.search(msg):
        action = "PRIV_ESC"
        user = m_sudo.group("user")
        cmd = m_sudo.group("cmd").strip()
        if m_sudo.group("target") == "root":
            tags.append("sudo_root")
        tags.extend(t for t in tag_command_signals(cmd) if t not in tags)
    elif m_u := USER_CREATE_RE.search(msg):
        action = "ACCOUNT_CREATED"
        user = m_u.group("user")
        tags.append("account_create")
    elif m_grp := GROUP_ADD_RE.search(msg):
        action = "PRIV_GROUP_ADD"
        user = m_grp.group("user")
        tags.append("priv_group_modify")
    elif "vpn" in prog_low or "vpn" in msg.lower():
        low_msg = msg.lower()
        if any(w in low_msg for w in ("failed", "invalid", "denied", "mfa_fail", "bad_password")):
            action = "AUTH_FAIL"
            tags.extend(["auth_failure", "vpn_auth_failure"])
        elif any(w in low_msg for w in ("connected", "authenticated", "session_start", "accepted", "success")):
            action = "AUTH_SUCCESS"
            tags.extend(["auth_success", "vpn_auth_success"])
    elif "pam_unix" in msg and ("session opened" in msg or "session closed" in msg):
        if "cron" in msg.lower():
            is_noise = True
            noise_reason = "routine_cron_pam_session"

    return NormalizedEvent(
        event_id=event_id,
        timestamp=ts,
        source="auth",
        host=host,
        program=prog,
        src_ip=src_ip,
        user=user,
        action=action,
        command_line=cmd,
        message=msg,
        raw_line=line,
        is_noise_candidate=is_noise,
        noise_reason=noise_reason,
        signal_tags=tags,
    )
