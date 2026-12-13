from __future__ import annotations

from datetime import datetime, timezone
import re

from app.models import NormalizedEvent
from app.parsers.auth_parser import _split_syslog_header
from app.parsers.common import IP_RE, extract_kv, parse_timestamp

NOISE_URIS = {"/health", "/healthz", "/metrics", "/favicon.ico", "/robots.txt"}
NOISE_PROGRAMS = {"ntpd", "chronyd", "systemd-timesyncd", "dhclient"}
CEF_EXT_RE = re.compile(r"([A-Za-z0-9_]+)=(.*?)(?=\s+[A-Za-z0-9_]+=|$)")


def _classify_network_payload(
    prog: str,
    msg: str,
    action: str,
    dst_port: int | None,
    uri: str | None,
    bytes_out: int | None = None,
) -> tuple[str, list[str], bool, str | None]:
    tags: list[str] = []
    is_noise = False
    noise_reason: str | None = None
    low = msg.lower()
    prog_low = prog.lower()

    if prog_low in NOISE_PROGRAMS:
        is_noise = True
        noise_reason = f"routine_{prog_low}_chatter"
    elif uri in NOISE_URIS or "healthcheck" in low or "kube-probe" in low:
        is_noise = True
        noise_reason = "benign_healthcheck"
    elif (
        bytes_out is not None
        and bytes_out >= 10_000_000
        and action in {"ALLOW", "ACCEPT", "ALERT", "OBSERVED"}
    ) or any(w in low for w in ("exfil", "large_upload", "data_transfer_anomaly")):
        tags.append("data_exfil")
    elif any(w in low for w in ("dns_tunnel", "dnscat", "iodine", "c2_beacon")):
        tags.append("dns_c2")
    elif action == "ALLOW" and dst_port in {53, 80, 443, 123} and "alert" not in low and "exploit" not in low:
        is_noise = True
        noise_reason = "routine_outbound_allow"
    elif action in {"DENY", "DROP", "BLOCK", "ALERT"}:
        if any(
            w in low
            for w in (
                "sqli",
                "sql injection",
                "command injection",
                "path traversal",
                "directory traversal",
                "union select",
                "union+select",
                "rce",
                "jndi",
                "../",
                "%2f..%2f",
                "cmd=",
                "/admin",
                "/vpn",
                "xss",
                "webshell",
            )
        ):
            tags.append("web_exploit_probe")
        elif action != "ALERT":
            is_noise = True
            noise_reason = "perimeter_scan_drop"

    if "vpn" in prog_low or "vpn" in low:
        if any(w in low for w in ("failed", "invalid", "denied", "mfa_fail", "bad_password")):
            action = "AUTH_FAIL"
            tags.append("vpn_auth_failure")
            is_noise = False
            noise_reason = None
        elif any(w in low for w in ("connected", "authenticated", "session_start", "success")):
            action = "AUTH_SUCCESS"
            tags.append("vpn_auth_success")
            is_noise = False
            noise_reason = None

    return action, tags, is_noise, noise_reason


def parse_cef_line(line: str, event_id: str) -> NormalizedEvent | None:
    if "CEF:" not in line:
        return None
    header_ts: datetime | None = None
    header_host: str | None = None

    cef_idx = line.find("CEF:")
    prefix = line[:cef_idx].strip()
    cef_body = line[cef_idx:]
    if prefix:
        parts = _split_syslog_header(f"{prefix} cef: placeholder")
        if parts:
            header_ts = parse_timestamp(parts[0])
            header_host = parts[1]
        else:
            toks = prefix.split()
            if toks:
                header_ts = parse_timestamp(toks[0])
                if len(toks) > 1:
                    header_host = toks[1]

    cef_parts = cef_body.split("|", 7)
    if len(cef_parts) < 8:
        return None
    _, vendor, product, _, sig_id, name, sev_raw, ext_raw = cef_parts
    ext = {k.lower(): v.strip().replace("\\=", "=") for k, v in CEF_EXT_RE.findall(ext_raw)}

    ts = header_ts
    if ts is None:
        for ts_key in ("rt", "end", "start", "devicecustomdate1"):
            if ext.get(ts_key):
                ts = parse_timestamp(ext[ts_key])
                if ts is not None:
                    break
    if ts is None:
        ts = datetime.now(timezone.utc)

    host = ext.get("dvchost") or ext.get("dhost") or header_host or product or "unknown"
    src_ip = ext.get("src") or ext.get("shost")
    dst_ip = ext.get("dst")
    dpt_raw = ext.get("dpt")
    dst_port = int(dpt_raw) if dpt_raw and dpt_raw.isdigit() else None
    user = ext.get("duser") or ext.get("suser")
    uri = ext.get("request") or ext.get("cs1")
    out_raw = ext.get("out")
    bytes_out = int(out_raw) if out_raw and out_raw.isdigit() else None

    act_raw = (ext.get("act") or "OBSERVED").upper()
    if act_raw in {"BLOCKED", "DENIED", "DROPPED"}:
        action = act_raw.rstrip("ED") if act_raw != "DENIED" else "DENY"
        if act_raw == "DROPPED":
            action = "DROP"
        elif act_raw == "BLOCKED":
            action = "BLOCK"
    elif act_raw in {"ALLOWED", "PERMIT"}:
        action = "ALLOW"
    else:
        action = act_raw

    sev_num = int(sev_raw) if sev_raw.isdigit() else 5
    if action == "OBSERVED" and sev_num >= 7:
        action = "ALERT"

    combined_msg = f"{name} ({sig_id}) {ext.get('msg', '')} {uri or ''}".strip()
    prog = f"{vendor}/{product}".strip("/") or "cef"
    action, tags, is_noise, noise_reason = _classify_network_payload(
        prog=prog,
        msg=combined_msg,
        action=action,
        dst_port=dst_port,
        uri=uri,
        bytes_out=bytes_out,
    )

    return NormalizedEvent(
        event_id=event_id,
        timestamp=ts,
        source="syslog",
        host=host,
        program=prog,
        event_code=sig_id or None,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        user=user,
        action=action,
        message=combined_msg,
        raw_line=line,
        is_noise_candidate=is_noise,
        noise_reason=noise_reason,
        signal_tags=tags,
    )


def parse_syslog_line(line: str, event_id: str) -> NormalizedEvent | None:
    if "CEF:" in line:
        cef_ev = parse_cef_line(line, event_id)
        if cef_ev is not None:
            return cef_ev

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
    bytes_raw = kv.get("bytes_out") or kv.get("sentbyte") or kv.get("out")
    bytes_out = int(bytes_raw) if bytes_raw and bytes_raw.isdigit() else None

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

    action, tags, is_noise, noise_reason = _classify_network_payload(
        prog=prog,
        msg=msg,
        action=action,
        dst_port=dst_port,
        uri=uri,
        bytes_out=bytes_out,
    )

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
