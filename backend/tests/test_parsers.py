from datetime import datetime, timezone

from app.parsers.detector import parse_logs


def test_parse_syslog_firewall_and_waf():
    raw = "\n".join([
        "2026-12-12T10:01:00Z fw-edge01 kernel: DENY IN=eth0 SRC=185.220.101.44 DST=10.10.1.5 PROTO=TCP SPT=51234 DPT=22",
        "2026-12-12T10:01:05+02:00 waf-01 nginx: action=BLOCK src_ip=45.95.147.12 dst_ip=10.10.2.20 dst_port=443 uri=/wp-login.php status=403",
    ])
    events, warnings = parse_logs(raw)
    assert warnings == []
    assert len(events) == 2
    assert events[0].source == "syslog"
    assert events[0].timestamp.tzinfo == timezone.utc
    assert events[0].timestamp.hour == 8
    assert events[0].src_ip == "45.95.147.12"
    assert events[1].src_ip == "185.220.101.44"
    assert events[1].dst_port == 22
    assert events[1].action == "DENY"


def test_parse_auth_logs_ssh_and_sudo():
    raw = "\n".join([
        "Dec 12 10:05:11 bastion-01 sshd[4412]: Failed password for admin from 91.214.124.88 port 54012 ssh2",
        "Dec 12 10:06:02 bastion-01 sshd[4490]: Accepted password for svc_deploy from 91.214.124.88 port 54110 ssh2",
        "Dec 12 10:06:30 bastion-01 sudo[4510]: svc_deploy : TTY=pts/0 ; PWD=/home/svc_deploy ; USER=root ; COMMAND=/bin/bash",
    ])
    events, warnings = parse_logs(raw)
    assert warnings == []
    assert len(events) == 3
    assert all(e.source == "auth" for e in events)
    assert events[0].action == "AUTH_FAIL"
    assert events[0].user == "admin"
    assert events[0].src_ip == "91.214.124.88"
    assert events[1].action == "AUTH_SUCCESS"
    assert events[1].user == "svc_deploy"
    assert events[2].action == "PRIV_ESC"
    assert "sudo_root" in events[2].signal_tags


def test_parse_windows_json_and_xml_events():
    raw = "\n".join([
        '{"TimeCreated":"2026-12-12T10:10:00Z","Computer":"DC01.kness.local","EventID":4688,"SubjectUserName":"svc_deploy","NewProcessName":"powershell.exe","CommandLine":"powershell.exe -enc SQBFAFgA"}',
        '<Event><System><EventID>4698</EventID><TimeCreated SystemTime="2026-12-12T10:12:00Z"/><Computer>DC01.kness.local</Computer></System><EventData><Data Name="SubjectUserName">svc_deploy</Data><Data Name="TaskName">\\Updater\\SyncTask</Data></EventData></Event>',
    ])
    events, warnings = parse_logs(raw)
    assert warnings == []
    assert len(events) == 2
    assert events[0].source == "windows"
    assert events[0].event_code == "4688"
    assert events[0].host == "DC01.kness.local"
    assert "encoded_powershell" in events[0].signal_tags
    assert events[1].event_code == "4698"
    assert "scheduled_task" in events[1].signal_tags


def test_parse_handles_malformed_lines_and_time_window():
    raw = "\n".join([
        "",
        "not a valid log line at all",
        "2026-12-12T09:00:00Z fw-edge01 kernel: DENY IN=eth0 SRC=1.2.3.4 DST=10.0.0.1 PROTO=TCP DPT=80",
        "2026-12-12T10:30:00Z fw-edge01 kernel: DENY IN=eth0 SRC=5.6.7.8 DST=10.0.0.1 PROTO=TCP DPT=443",
    ])
    events, warnings = parse_logs(
        raw,
        start_time=datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc),
        end_time=datetime(2026, 12, 12, 11, 0, 0, tzinfo=timezone.utc),
    )
    assert len(events) == 1
    assert events[0].src_ip == "5.6.7.8"
    assert len(warnings) == 1
