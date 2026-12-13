from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Literal

from app.mitre import MitreCatalog
from app.models import (
    AttackNode,
    IncidentChain,
    NoiseStats,
    NormalizedEvent,
    Severity,
    SuppressedGroup,
)
from app.ticket_generator import build_ticket_draft

DEFAULT_CORRELATION_WINDOW_MINUTES = 120
BURST_WINDOW = timedelta(seconds=60)
BURST_KEEP_LIMIT = 3
GENERIC_USERS = {"root", "admin", "administrator", "system", "guest"}
PERIMETER_HOST_PREFIXES = ("fw-", "waf-", "vpn-", "edge-", "gw-", "core-gw")


def _is_external_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False


def _is_internal_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private and not addr.is_loopback
    except ValueError:
        return False


def _is_perimeter_host(host: str) -> bool:
    low = host.lower()
    return low.startswith(PERIMETER_HOST_PREFIXES)


def _classify_event(ev: NormalizedEvent) -> tuple[str, str, float, str] | None:
    """Map a high-signal event to (technique_id, preferred_tactic, confidence, label)."""
    tags = set(ev.signal_tags)

    if "ransomware_encrypt" in tags:
        return ("T1486", "impact", 0.97, "Ransomware File Encryption / OT Data Impact")
    if "inhibit_recovery" in tags:
        return ("T1490", "impact", 0.96, "Volume Shadow Copy / Recovery Deletion")
    if "service_stop" in tags:
        return ("T1489", "impact", 0.93, "Critical SCADA / Backup Service Stopped")
    if ev.event_code == "1102" or "audit_log_cleared" in tags:
        return ("T1070", "stealth", 0.96, "Windows Security Audit Log Cleared")
    if "credential_dump" in tags:
        return ("T1003.001", "credential-access", 0.94, "LSASS / OS Credential Dumping Attempt")
    if "kerberoasting" in tags:
        return ("T1558.003", "credential-access", 0.91, "Kerberoasting Service Ticket Request")
    if "data_exfil" in tags:
        return ("T1041", "exfiltration", 0.91, "Suspicious Outbound Data Exfiltration")
    if "archive_collection" in tags:
        return ("T1560", "collection", 0.87, "Data Archived Prior to Exfiltration")
    if "dns_c2" in tags:
        return ("T1071.004", "command-and-control", 0.86, "Suspicious DNS Tunneling / C2 Query")
    if ev.event_code == "4698" or "scheduled_task" in tags:
        return ("T1053.005", "persistence", 0.92, "Scheduled Task Persistence Created")
    if ev.event_code == "7045" or "service_install" in tags:
        return ("T1543.003", "persistence", 0.90, "Suspicious Windows Service Installed")
    if ev.event_code == "4720" or ev.action == "ACCOUNT_CREATED" or "account_create" in tags:
        return ("T1136", "persistence", 0.88, "Unauthorized Account Created")
    if ev.event_code in {"4728", "4732"} or ev.action == "PRIV_GROUP_ADD" or "priv_group_modify" in tags:
        return ("T1098", "persistence", 0.89, "Account Added to Privileged Group")
    if "lolbin_rundll32" in tags:
        return ("T1218.011", "stealth", 0.89, "Rundll32 Proxy Execution")
    if "lolbin_mshta" in tags:
        return ("T1218.005", "stealth", 0.90, "Mshta Proxy Execution")
    if "lolbin_proxy" in tags:
        return ("T1218", "stealth", 0.87, "System Binary Proxy Execution")
    if "certutil_decode" in tags:
        return ("T1140", "stealth", 0.88, "Payload Decode / Deobfuscation via Certutil")
    if "encoded_powershell" in tags:
        return ("T1059.001", "execution", 0.95, "Encoded PowerShell Execution")
    if "rdp_logon" in tags:
        return ("T1021.001", "lateral-movement", 0.89, "Remote Desktop Protocol (RDP) Lateral Logon")
    if "lateral_tool" in tags or ("remote_logon" in tags and ev.event_code == "4624"):
        return ("T1021.002", "lateral-movement", 0.87, "Remote Network / SMB Lateral Logon")
    if "host_discovery" in tags:
        return ("T1087", "discovery", 0.84, "Account / Domain Discovery Command")
    if "net_config_discovery" in tags:
        return ("T1016", "discovery", 0.82, "Network Configuration Discovery Command")
    if "ingress_transfer" in tags:
        return ("T1105", "command-and-control", 0.86, "External Payload / Tool Transfer")
    if "sudo_root" in tags:
        return ("T1548.003", "privilege-escalation", 0.90, "Sudo Privilege Escalation to Root")
    if ev.action == "PRIV_ESC" or "special_privileges" in tags:
        return ("T1078", "privilege-escalation", 0.88, "Special Privileges Assigned to Valid Account")
    if "web_exploit_probe" in tags:
        return ("T1190", "initial-access", 0.85, "Exploit Attempt on Public-Facing Web App")
    if ev.action == "AUTH_FAIL":
        return ("T1110", "credential-access", 0.82, "Repeated Authentication Failures / Brute Force")
    if ev.action == "AUTH_SUCCESS":
        return ("T1078", "initial-access", 0.88, "Valid Account Authentication")
    if "command_shell" in tags:
        return ("T1059.003", "execution", 0.80, "Command Shell Execution")
    return None


def _pivot_keys(ev: NormalizedEvent, host_by_ip: dict[str, str]) -> list[str]:
    keys: list[str] = []
    if ev.src_ip:
        keys.append(f"ip:{ev.src_ip}")
        mapped_src_host = host_by_ip.get(ev.src_ip)
        if mapped_src_host:
            keys.append(f"host:{mapped_src_host}")
    if ev.dst_ip and _is_internal_ip(ev.src_ip) and _is_internal_ip(ev.dst_ip):
        # Link internal-to-internal lateral movement hops without merging distinct external scanners
        keys.append(f"ip:{ev.dst_ip}")
        mapped_dst_host = host_by_ip.get(ev.dst_ip)
        if mapped_dst_host:
            keys.append(f"host:{mapped_dst_host}")
    if ev.user and ev.user.lower() not in GENERIC_USERS:
        keys.append(f"user:{ev.user.lower()}")
    elif ev.user and ev.src_ip:
        keys.append(f"userip:{ev.user.lower()}@{ev.src_ip}")
    if ev.host and ev.host != "unknown" and not _is_perimeter_host(ev.host):
        keys.append(f"host:{ev.host.lower()}")
    return keys


def _score_incident(nodes: list[AttackNode], events: list[NormalizedEvent]) -> tuple[Severity, float]:
    tactics = {n.tactic for n in nodes}
    tech_ids = {n.technique.technique_id for n in nodes}
    actions = {ev.action for ev in events}
    hosts = {ev.host for ev in events if ev.host != "unknown"}

    score = len(tactics) * 18
    if "AUTH_FAIL" in actions and "AUTH_SUCCESS" in actions:
        score += 25
    if any(
        t.startswith(("T1059.001", "T1003", "T1070", "T1558", "T1041", "T1048", "T1218", "T1486", "T1490", "T1489"))
        for t in tech_ids
    ):
        score += 22
    if "impact" in tactics:
        score += 25
    if "lateral-movement" in tactics or len(hosts) >= 2:
        score += 18
    if "persistence" in tactics or "privilege-escalation" in tactics or "exfiltration" in tactics:
        score += 15

    if score >= 75:
        return "CRITICAL", min(0.98, 0.72 + len(tactics) * 0.04)
    if score >= 50:
        return "HIGH", min(0.92, 0.65 + len(tactics) * 0.04)
    if score >= 30:
        return "MEDIUM", 0.72
    return "LOW", 0.60


def _resolve_parent_links(
    prior_nodes: list[AttackNode],
    hosts: list[str],
    users: list[str],
    ips: list[str],
) -> tuple[list[str], str | None]:
    if not prior_nodes:
        return [], None

    parent_ids: list[str] = []
    reasons: list[str] = []
    host_set = {h.lower() for h in hosts}
    user_set = {u.lower() for u in users if u.lower() not in GENERIC_USERS}
    ip_set = set(ips)

    # 1) Closest preceding stage on the same host
    for prev in reversed(prior_nodes):
        shared_hosts = [h for h in prev.hosts if h.lower() in host_set]
        if shared_hosts:
            parent_ids.append(prev.node_id)
            reasons.append(f"host:{shared_hosts[0]}")
            break

    # 2) Closest preceding stage sharing user or attacker/lateral IP on a different host (branch pivot)
    for prev in reversed(prior_nodes):
        if prev.node_id in parent_ids:
            continue
        shared_users = [u for u in prev.users if u.lower() in user_set]
        shared_ips = [ip for ip in prev.source_ips if ip in ip_set]
        if shared_users or shared_ips:
            # Add cross-host pivot edge when this stage enters a new host or has no same-host parent
            prev_hosts_low = {h.lower() for h in prev.hosts}
            if not parent_ids or not (prev_hosts_low & host_set):
                parent_ids.append(prev.node_id)
                if shared_users:
                    reasons.append(f"user:{shared_users[0]}")
                if shared_ips:
                    reasons.append(f"ip:{shared_ips[0]}")
                break

    if not parent_ids:
        parent_ids = [prior_nodes[-1].node_id]
        reasons.append("temporal_chain")

    return list(dict.fromkeys(parent_ids)), ", ".join(dict.fromkeys(reasons))


def analyze_events(
    events: list[NormalizedEvent],
    catalog: MitreCatalog,
    correlation_window_minutes: int = DEFAULT_CORRELATION_WINDOW_MINUTES,
    language: Literal["uk", "en"] = "uk",
) -> tuple[NoiseStats, list[IncidentChain]]:
    raw_count = len(events)
    if raw_count == 0:
        return (
            NoiseStats(
                raw_events=0,
                parsed_events=0,
                suppressed_events=0,
                high_signal_events=0,
                noise_reduction_pct=0.0,
            ),
            [],
        )

    correlation_window = timedelta(minutes=max(1, correlation_window_minutes))
    suppressed_buckets: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    raw_candidates: list[tuple[NormalizedEvent, tuple[str, str, float, str]]] = []
    host_by_ip: dict[str, str] = {}

    for ev in events:
        if ev.dst_ip and _is_internal_ip(ev.dst_ip) and ev.host and ev.host != "unknown" and not _is_perimeter_host(ev.host):
            host_by_ip.setdefault(ev.dst_ip, ev.host.lower())

        if ev.is_noise_candidate:
            suppressed_buckets[(ev.noise_reason or "benign_noise", ev.source)].append(ev)
            continue
        classified = _classify_event(ev)
        if classified is None:
            suppressed_buckets[("low_signal_informational", ev.source)].append(ev)
            continue
        raw_candidates.append((ev, classified))

    # Burst deduplication: collapse >BURST_KEEP_LIMIT identical alerts within BURST_WINDOW
    candidates: list[tuple[NormalizedEvent, tuple[str, str, float, str]]] = []
    burst_history: dict[tuple[str, str, str, str, str, str, str], list[datetime]] = defaultdict(list)
    for ev, cls in raw_candidates:
        bkey = (
            ev.source,
            ev.host.lower(),
            ev.src_ip or "",
            (ev.user or "").lower(),
            ev.action,
            ev.event_code or "",
            cls[0],
        )
        recent = [
            ts for ts in burst_history[bkey]
            if abs((ev.timestamp - ts).total_seconds()) <= BURST_WINDOW.total_seconds()
        ]
        burst_history[bkey] = recent
        if len(recent) >= BURST_KEEP_LIMIT:
            suppressed_buckets[("duplicate_alert_burst", ev.source)].append(ev)
            continue
        burst_history[bkey].append(ev.timestamp)
        candidates.append((ev, cls))

    # Cluster candidate events via union-find on shared pivot entities within correlation_window
    n = len(candidates)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    last_seen_for_key: dict[str, list[int]] = defaultdict(list)
    for idx, (ev, _) in enumerate(candidates):
        for key in _pivot_keys(ev, host_by_ip):
            for prev_idx in last_seen_for_key[key]:
                prev_ev = candidates[prev_idx][0]
                if abs((ev.timestamp - prev_ev.timestamp).total_seconds()) <= correlation_window.total_seconds():
                    union(prev_idx, idx)
            last_seen_for_key[key].append(idx)

    clusters: dict[int, list[tuple[NormalizedEvent, tuple[str, str, float, str]]]] = defaultdict(list)
    for idx, pair in enumerate(candidates):
        clusters[find(idx)].append(pair)

    incidents: list[IncidentChain] = []
    high_signal_count = 0

    # Filter out isolated single-event noise (e.g. <3 auth fails with no follow-up)
    ranked_clusters = sorted(clusters.values(), key=lambda c: c[0][0].timestamp)
    inc_seq = 0
    for cluster in ranked_clusters:
        cluster_events = [ev for ev, _ in cluster]
        unique_techs = {cls[0] for _, cls in cluster}
        if len(unique_techs) == 1 and len(cluster_events) < 3:
            only_tech = next(iter(unique_techs))
            if only_tech in {"T1110", "T1078", "T1190"} and cluster_events[0].action != "PRIV_ESC":
                for ev in cluster_events:
                    suppressed_buckets[("isolated_single_probe", ev.source)].append(ev)
                continue

        inc_seq += 1
        incident_id = f"INC-{inc_seq:03d}"
        high_signal_count += len(cluster_events)

        # Group events inside cluster by (technique_id, tactic) to form clean AttackNodes
        stage_groups: dict[tuple[str, str], list[tuple[NormalizedEvent, tuple[str, str, float, str]]]] = defaultdict(list)
        for ev, cls in cluster:
            stage_groups[(cls[0], cls[1])].append((ev, cls))

        ordered_stages = sorted(
            stage_groups.items(),
            key=lambda item: (min(e.timestamp for e, _ in item[1]), catalog.tactic_order(item[0][1])),
        )

        attack_nodes: list[AttackNode] = []
        for stage_idx, ((tech_id, tactic), items) in enumerate(ordered_stages, start=1):
            stage_events = sorted((e for e, _ in items), key=lambda e: e.timestamp)
            _, _, conf, label = items[0][1]
            mitre_match = catalog.build_match(tech_id, preferred_tactic=tactic, confidence=conf)

            hosts = sorted({e.host for e in stage_events if e.host and e.host != "unknown"})
            users = sorted({e.user for e in stage_events if e.user})
            ips = sorted({e.src_ip for e in stage_events if e.src_ip})
            node_id = f"{incident_id}-N{stage_idx}"
            parent_ids, pivot_reason = _resolve_parent_links(attack_nodes, hosts, users, ips)

            if language == "uk":
                summary = (
                    f"{len(stage_events)} подій зіставлено з {mitre_match.technique_id} "
                    f"({mitre_match.technique_name})"
                    + (f" на {', '.join(hosts)}" if hosts else "")
                    + (f" за участі {', '.join(users)}" if users else "")
                    + "."
                )
            else:
                summary = (
                    f"{len(stage_events)} event(s) matched {mitre_match.technique_id} "
                    f"({mitre_match.technique_name})"
                    + (f" on {', '.join(hosts)}" if hosts else "")
                    + (f" involving {', '.join(users)}" if users else "")
                    + "."
                )
            attack_nodes.append(
                AttackNode(
                    node_id=node_id,
                    stage_order=stage_idx,
                    tactic=mitre_match.tactic,
                    tactic_label=mitre_match.tactic_label,
                    technique=mitre_match,
                    title=label,
                    summary=summary,
                    timestamp_start=stage_events[0].timestamp,
                    timestamp_end=stage_events[-1].timestamp,
                    hosts=hosts,
                    users=users,
                    source_ips=ips,
                    event_count=len(stage_events),
                    evidence_event_ids=[e.event_id for e in stage_events],
                    sample_raw_logs=[e.raw_line for e in stage_events[:3]],
                    parent_node_id=parent_ids[0] if parent_ids else None,
                    parent_node_ids=parent_ids,
                    pivot_reason=pivot_reason,
                )
            )

        all_hosts = sorted({e.host for e in cluster_events if e.host and e.host != "unknown"})
        all_users = sorted({e.user for e in cluster_events if e.user})
        all_ips = sorted({e.src_ip for e in cluster_events if e.src_ip and _is_external_ip(e.src_ip)})
        if not all_ips:
            all_ips = sorted({e.src_ip for e in cluster_events if e.src_ip})

        priority, confidence = _score_incident(attack_nodes, cluster_events)
        tactic_path = " → ".join(dict.fromkeys(n.tactic_label for n in attack_nodes))
        if language == "uk":
            title = (
                f"Багатоетапне вторгнення ({tactic_path})"
                if len(attack_nodes) > 1
                else f"{attack_nodes[0].title}"
            )
            summary = (
                f"Скорельовано {len(cluster_events)} високосигнальних подій через {len(attack_nodes)} "
                f"етап(ів) MITRE ATT&CK: {tactic_path}. "
                f"Уражені вузли: {', '.join(all_hosts) or 'н/д'}; "
                f"облікові записи: {', '.join(all_users) or 'н/д'}; "
                f"джерельні IP: {', '.join(all_ips) or 'н/д'}."
            )
        else:
            title = (
                f"Multi-Stage Intrusion ({tactic_path})"
                if len(attack_nodes) > 1
                else f"{attack_nodes[0].title}"
            )
            summary = (
                f"Correlated {len(cluster_events)} high-signal event(s) across {len(attack_nodes)} "
                f"MITRE ATT&CK stage(s): {tactic_path}. "
                f"Primary affected host(s): {', '.join(all_hosts) or 'n/a'}; "
                f"account(s): {', '.join(all_users) or 'n/a'}; "
                f"source IP(s): {', '.join(all_ips) or 'n/a'}."
            )
        ticket = build_ticket_draft(
            incident_id=incident_id,
            title=title,
            priority=priority,
            summary=summary,
            hosts=all_hosts,
            users=all_users,
            ips=all_ips,
            attack_tree=attack_nodes,
            language=language,
        )

        incidents.append(
            IncidentChain(
                incident_id=incident_id,
                title=title,
                priority=priority,
                confidence=round(confidence, 2),
                summary=summary,
                pivot_entities=[*all_ips, *all_users, *all_hosts][:8],
                affected_hosts=all_hosts,
                affected_users=all_users,
                attacker_ips=all_ips,
                start_time=min(e.timestamp for e in cluster_events),
                end_time=max(e.timestamp for e in cluster_events),
                attack_tree=attack_nodes,
                ticket_draft=ticket,
            )
        )

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    incidents.sort(key=lambda inc: (severity_rank[inc.priority], inc.start_time))

    suppressed_count = sum(len(v) for v in suppressed_buckets.values())
    suppressed_groups = sorted(
        [
            SuppressedGroup(
                reason=reason,
                source=source,
                count=len(evs),
                sample=evs[0].raw_line[:160],
            )
            for (reason, source), evs in suppressed_buckets.items()
        ],
        key=lambda g: g.count,
        reverse=True,
    )
    noise_pct = round((suppressed_count / raw_count) * 100.0, 1)

    return (
        NoiseStats(
            raw_events=raw_count,
            parsed_events=raw_count,
            suppressed_events=suppressed_count,
            high_signal_events=high_signal_count,
            noise_reduction_pct=noise_pct,
            suppressed_groups=suppressed_groups,
        ),
        incidents,
    )
