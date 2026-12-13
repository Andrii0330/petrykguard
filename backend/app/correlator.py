from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import timedelta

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

CORRELATION_WINDOW = timedelta(hours=2)
GENERIC_USERS = {"root", "admin", "administrator", "system", "guest"}


def _is_external_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local)
    except ValueError:
        return False


def _classify_event(ev: NormalizedEvent) -> tuple[str, str, float, str] | None:
    """Map a high-signal event to (technique_id, preferred_tactic, confidence, label)."""
    tags = set(ev.signal_tags)

    if ev.event_code == "1102" or "audit_log_cleared" in tags:
        return ("T1070", "defense-evasion", 0.96, "Windows Security Audit Log Cleared")
    if "credential_dump" in tags:
        return ("T1003.001", "credential-access", 0.93, "OS Credential Dumping Attempt")
    if ev.event_code == "4698" or "scheduled_task" in tags:
        return ("T1053.005", "persistence", 0.92, "Scheduled Task Persistence Created")
    if ev.event_code == "7045" or "service_install" in tags:
        return ("T1543.003", "persistence", 0.90, "Suspicious Windows Service Installed")
    if ev.event_code in {"4720", "4728", "4732"} or ev.action == "ACCOUNT_CREATED":
        return ("T1136", "persistence", 0.88, "Account or Privileged Group Modification")
    if "encoded_powershell" in tags:
        return ("T1059.001", "execution", 0.95, "Encoded PowerShell Execution")
    if "lateral_tool" in tags or ("remote_logon" in tags and ev.event_code == "4624"):
        return ("T1021.002", "lateral-movement", 0.87, "Remote Network / SMB Lateral Logon")
    if "host_discovery" in tags:
        return ("T1087", "discovery", 0.84, "Account / Domain Discovery Command")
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


def _pivot_keys(ev: NormalizedEvent) -> list[str]:
    keys: list[str] = []
    if ev.src_ip:
        keys.append(f"ip:{ev.src_ip}")
    if ev.user and ev.user.lower() not in GENERIC_USERS:
        keys.append(f"user:{ev.user.lower()}")
    elif ev.user and ev.src_ip:
        keys.append(f"userip:{ev.user.lower()}@{ev.src_ip}")
    if ev.host and ev.host != "unknown" and ev.source == "windows":
        # Link Windows execution/persistence on the same host within the time window
        keys.append(f"winhost:{ev.host.lower()}")
    return keys


def _score_incident(nodes: list[AttackNode], events: list[NormalizedEvent]) -> tuple[Severity, float]:
    tactics = {n.tactic for n in nodes}
    tech_ids = {n.technique.technique_id for n in nodes}
    actions = {ev.action for ev in events}
    hosts = {ev.host for ev in events if ev.host != "unknown"}

    score = len(tactics) * 18
    if "AUTH_FAIL" in actions and "AUTH_SUCCESS" in actions:
        score += 25
    if any(t.startswith(("T1059.001", "T1003", "T1070")) for t in tech_ids):
        score += 20
    if "lateral-movement" in tactics or len(hosts) >= 2:
        score += 18
    if "persistence" in tactics or "privilege-escalation" in tactics:
        score += 15

    if score >= 75:
        return "CRITICAL", min(0.98, 0.72 + len(tactics) * 0.04)
    if score >= 50:
        return "HIGH", min(0.92, 0.65 + len(tactics) * 0.04)
    if score >= 30:
        return "MEDIUM", 0.72
    return "LOW", 0.60


def analyze_events(
    events: list[NormalizedEvent],
    catalog: MitreCatalog,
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

    suppressed_buckets: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    candidates: list[tuple[NormalizedEvent, tuple[str, str, float, str]]] = []

    for ev in events:
        if ev.is_noise_candidate:
            suppressed_buckets[(ev.noise_reason or "benign_noise", ev.source)].append(ev)
            continue
        classified = _classify_event(ev)
        if classified is None:
            suppressed_buckets[("low_signal_informational", ev.source)].append(ev)
            continue
        candidates.append((ev, classified))

    # Cluster candidate events via union-find on shared pivot entities within CORRELATION_WINDOW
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
        for key in _pivot_keys(ev):
            for prev_idx in last_seen_for_key[key]:
                prev_ev = candidates[prev_idx][0]
                if abs((ev.timestamp - prev_ev.timestamp).total_seconds()) <= CORRELATION_WINDOW.total_seconds():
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
        prev_node_id: str | None = None
        for stage_idx, ((tech_id, tactic), items) in enumerate(ordered_stages, start=1):
            stage_events = sorted((e for e, _ in items), key=lambda e: e.timestamp)
            _, _, conf, label = items[0][1]
            mitre_match = catalog.build_match(tech_id, preferred_tactic=tactic, confidence=conf)

            hosts = sorted({e.host for e in stage_events if e.host and e.host != "unknown"})
            users = sorted({e.user for e in stage_events if e.user})
            ips = sorted({e.src_ip for e in stage_events if e.src_ip})
            node_id = f"{incident_id}-N{stage_idx}"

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
                    parent_node_id=prev_node_id,
                )
            )
            prev_node_id = node_id

        all_hosts = sorted({e.host for e in cluster_events if e.host and e.host != "unknown"})
        all_users = sorted({e.user for e in cluster_events if e.user})
        all_ips = sorted({e.src_ip for e in cluster_events if e.src_ip and _is_external_ip(e.src_ip)})
        if not all_ips:
            all_ips = sorted({e.src_ip for e in cluster_events if e.src_ip})

        priority, confidence = _score_incident(attack_nodes, cluster_events)
        tactic_path = " → ".join(dict.fromkeys(n.tactic_label for n in attack_nodes))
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
