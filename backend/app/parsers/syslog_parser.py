from __future__ import annotations

import re

from app.models import NormalizedEvent
from app.parsers.auth_parser import _split_syslog_header
from app.parsers.common import IP_RE, extract_kv, parse_timestamp

NOISE_URIS = {"/health", "/healthz", "/metrics", "/favicon.ico", "/robots.txt"}
NOISE_PROGRAMS = {"ntpd", "chronyd", "systemd-timesyncd", "dhclient"}


def parse_syslog_line(line: str, event_id: str) -> NormalizedEvent | None:
    parts = _split_syslog_header(line)
    if not parts:
        return None
    ts_raw, host, prog, msg = parts
    ts = parse_timestamp(ts_raw)
    if ts is None:
        return None

    kv = extract_kv(msg)
    src_ip = kv.get("src") or kv.get("src_ip") or kv.get("client_ip")
    dst_ip = kv.get("dst") or kv.get("dst_ip")
    port_raw = kv.get("dpt") or kv.get("dst_port")
    dst_port = int(port_raw) if port_raw and port_raw.isdigit() else None
    user = kv.get("user")
    uri = kv.get("uri") or kv.get("path")

    if not src_ip:
        ips = IP_RE.findall(msg)
        if ips:
            src_ip = ips[0]
        if len(ips) > 1 and not dst_ip:
            dst_ip = ips[1]

    msg_upper = msg.upper()
    action = kv.get("action", "OBSERVED").upper()
    if action == "OBSERVED":
        for candidate in ("DENY", "DROP", "BLOCK", "ALLOW", "ACCEPT", "ALERT"):
            if re.search(rf"\b{candidate}\b", msg_upper):
                action = candidate
                break

    tags: list[str] = []
    is_noise = False
    noise_reason: str | None = None

    low = msg.lower()
    if prog.lower() in NOISE_PROGRAMS:
        is_noise = True
        noise_reason = f"routine_{prog.lower()}_chatter"
    elif uri in NOISE_URIS or "healthcheck" in low or "kube-probe" in low:
        is_noise = True
        noise_reason = "benign_healthcheck"
    elif action == "ALLOW" and dst_port in {53, 80, 443, 123} and "alert" not in low and "exploit" not in low:
        is_noise = True
        noise_reason = "routine_outbound_allow"
    elif action in {"DENY", "DROP", "BLOCK", "ALERT"}:
        if any(w in low for w in ("sqli", "union select", "union+select", "rce", "jndi", "../", "%2f..%2f", "cmd=", "/admin", "/vpn")):
            tags.append("web_exploit_probe")
        elif action != "ALERT":
            is_noise = True
            noise_reason = "perimeter_scan_drop"

    if "vpn" in prog.lower() or "vpn" in low:
        if any(w in low for w in ("failed", "invalid", "denied", "mfa_fail")):
            action = "AUTH_FAIL"
            tags.append("vpn_auth_failure")
        elif any(w in low for w in ("connected", "authenticated", "session_start", "success")):
            action = "AUTH_SUCCESS"
            tags.append("vpn_auth_success")

    return NormalizedEvent(
        event_id=event_id,
        timestamp=ts,
        source="syslog",
        host=host,
        program=prog,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        user=user,
        action=action,
        message=msg,
        raw_line=line,
        is_noise_candidate=is_noise,
        noise_reason=noise_reason,
        signal_tags=tags,
    )
