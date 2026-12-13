from pathlib import Path

from app.correlator import analyze_events
from app.mitre import MitreCatalog
from app.parsers.detector import parse_logs


def test_correlator_suppresses_noise_and_builds_mitre_chain():
    lines = []
    # 80% alert-fatigue noise: perimeter drops, routine health checks, machine logoffs
    for i in range(45):
        lines.append(
            f"2026-12-12T08:{i:02d}:00Z fw-edge01 kernel: DENY IN=eth0 SRC=198.51.100.{i % 10 + 1} DST=10.10.1.5 PROTO=TCP DPT=23"
        )
    for i in range(45):
        lines.append(
            f"2026-12-12T08:{i:02d}:10Z waf-01 nginx: action=ALLOW src_ip=10.0.0.10 dst_ip=10.10.2.20 dst_port=443 uri=/healthz status=200"
        )

    # Real multi-stage attack: Brute force -> Valid Auth -> Encoded PowerShell -> Scheduled Task Persistence -> Lateral Movement
    lines.extend([
        "2026-12-12T09:00:01Z bastion-01 sshd[1001]: Failed password for svc_backup from 91.214.124.88 port 50001 ssh2",
        "2026-12-12T09:00:04Z bastion-01 sshd[1002]: Failed password for svc_backup from 91.214.124.88 port 50002 ssh2",
        "2026-12-12T09:00:08Z bastion-01 sshd[1003]: Failed password for svc_backup from 91.214.124.88 port 50003 ssh2",
        "2026-12-12T09:01:15Z bastion-01 sshd[1010]: Accepted password for svc_backup from 91.214.124.88 port 50010 ssh2",
        "2026-12-12T09:02:00Z bastion-01 sudo[1020]: svc_backup : TTY=pts/0 ; PWD=/home/svc_backup ; USER=root ; COMMAND=/bin/bash",
        '{"TimeCreated":"2026-12-12T09:04:00Z","Computer":"APP-01.kness.local","EventID":4624,"LogonType":3,"TargetUserName":"svc_backup","IpAddress":"91.214.124.88"}',
        '{"TimeCreated":"2026-12-12T09:05:00Z","Computer":"APP-01.kness.local","EventID":4688,"SubjectUserName":"svc_backup","NewProcessName":"powershell.exe","CommandLine":"powershell.exe -enc SQBFAFgA"}',
        '{"TimeCreated":"2026-12-12T09:06:00Z","Computer":"DC01.kness.local","EventID":4624,"LogonType":3,"TargetUserName":"svc_backup","IpAddress":"10.10.2.15"}',
        '{"TimeCreated":"2026-12-12T09:07:00Z","Computer":"DC01.kness.local","EventID":4698,"SubjectUserName":"svc_backup","TaskName":"\\\\Microsoft\\\\Windows\\\\SyncTask"}',
    ])

    events, warnings = parse_logs("\n".join(lines))
    assert warnings == []

    catalog = MitreCatalog.load_default()
    noise_stats, incidents = analyze_events(events, catalog)

    assert noise_stats.raw_events == 99
    assert noise_stats.noise_reduction_pct >= 70.0
    assert len(incidents) == 1

    inc = incidents[0]
    assert inc.priority == "CRITICAL"
    assert "svc_backup" in inc.affected_users
    assert "91.214.124.88" in inc.attacker_ips
    assert "DC01.kness.local" in inc.affected_hosts
    assert len(inc.attack_tree) >= 4
    for node in inc.attack_tree:
        assert catalog.get_technique(node.technique.technique_id) is not None
    assert "svc_backup" in inc.ticket_draft.markdown
    assert len(inc.ticket_draft.containment_steps) >= 3


def test_sample_kness_dataset_meets_kpi():
    sample = Path(__file__).resolve().parents[2] / "data" / "samples" / "kness_apt_scenario.log"
    events, _ = parse_logs(sample.read_text(encoding="utf-8"))
    catalog = MitreCatalog.load_default()
    noise_stats, incidents = analyze_events(events, catalog)
    assert noise_stats.noise_reduction_pct >= 70.0
    assert len(incidents) >= 1
    assert incidents[0].priority in {"CRITICAL", "HIGH"}


def test_demo_samples_meet_noise_and_volume_kpis():
    samples_dir = Path(__file__).resolve().parents[2] / "data" / "samples"

    noise_events, noise_warnings = parse_logs(
        (samples_dir / "kness_noise_storm.log").read_text(encoding="utf-8")
    )
    noise_stats, noise_incidents = analyze_events(
        noise_events,
        MitreCatalog.load_default(),
    )
    assert noise_warnings == []
    assert noise_stats.noise_reduction_pct > 95.0
    assert len(noise_incidents) == 1

    volume_events, volume_warnings = parse_logs(
        (samples_dir / "kness_high_volume_2000.log").read_text(encoding="utf-8")
    )
    volume_stats, _ = analyze_events(volume_events, MitreCatalog.load_default())
    assert volume_warnings == []
    assert volume_stats.raw_events >= 2000
