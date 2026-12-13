from __future__ import annotations

from app.models import AttackNode, Severity, TicketDraft


def build_containment_steps(
    hosts: list[str],
    users: list[str],
    ips: list[str],
    technique_ids: list[str],
) -> list[str]:
    steps: list[str] = []
    if ips:
        ip_list = ", ".join(ips)
        steps.append(f"Block external attacker IP(s) [{ip_list}] on perimeter Firewall/WAF and terminate active VPN/SSH sessions.")
    if users:
        user_list = ", ".join(users)
        steps.append(f"Disable or force immediate password + MFA/Kerberos token revocation for compromised account(s): {user_list}.")
    if hosts:
        host_list = ", ".join(hosts)
        steps.append(f"Isolate affected host(s) [{host_list}] in EDR (network containment) while preserving volatile memory and Security/Sysmon logs.")
    if any(t.startswith("T1053") for t in technique_ids):
        steps.append("Inspect and delete unauthorized Scheduled Tasks (`schtasks /query /fo LIST /v` / Task Scheduler Library) on affected Windows hosts.")
    if any(t.startswith("T1543") for t in technique_ids):
        steps.append("Audit recently installed Windows services (Event ID 7045 / `sc query`) and remove rogue binaries.")
    if any(t.startswith("T1059") for t in technique_ids):
        steps.append("Decode captured PowerShell/shell payloads, check ScriptBlock logs (4104), and hunt for dropped staging artifacts.")
    if any(t.startswith("T1003") for t in technique_ids):
        steps.append("Rotate krbtgt (twice if Domain Controller impacted) and privileged service credentials due to credential-dumping indicators.")
    if any(t.startswith("T1070") for t in technique_ids):
        steps.append("Preserve immutable SIEM/syslog copies immediately—Event ID 1102 indicates local audit log clearing.")
    if not steps:
        steps.append("Verify affected host telemetry and monitor for recurring authentication anomalies.")
    return steps


def build_ticket_draft(
    incident_id: str,
    title: str,
    priority: Severity,
    summary: str,
    hosts: list[str],
    users: list[str],
    ips: list[str],
    attack_tree: list[AttackNode],
) -> TicketDraft:
    tech_labels = [
        f"{n.technique.technique_id} ({n.technique.technique_name} — {n.tactic_label})"
        for n in attack_tree
    ]
    tech_ids = [n.technique.technique_id for n in attack_tree]
    containment = build_containment_steps(hosts, users, ips, tech_ids)

    start_str = attack_tree[0].timestamp_start.strftime("%Y-%m-%d %H:%M:%S UTC")
    end_str = attack_tree[-1].timestamp_end.strftime("%Y-%m-%d %H:%M:%S UTC")
    timeframe = f"{start_str} -> {end_str}"

    chain_lines = "\n".join(
        f"{idx}. **{n.tactic_label}** — `{n.technique.technique_id}` {n.technique.technique_name}: {n.summary} "
        f"(Hosts: {', '.join(n.hosts) or 'n/a'}; Events: {n.event_count})"
        for idx, n in enumerate(attack_tree, start=1)
    )
    step_lines = "\n".join(f"{idx}. {step}" for idx, step in enumerate(containment, start=1))

    md = (
        f"# [{priority}] {incident_id}: {title}\n\n"
        f"**Timeframe:** {timeframe}\n\n"
        f"## Executive Summary\n{summary}\n\n"
        f"## Compromised / Affected Assets\n"
        f"- **Hosts:** {', '.join(hosts) or 'None identified'}\n"
        f"- **Accounts:** {', '.join(users) or 'None identified'}\n"
        f"- **Source IPs:** {', '.join(ips) or 'None identified'}\n\n"
        f"## MITRE ATT&CK Chain\n{chain_lines}\n\n"
        f"## Containment & Remediation Steps\n{step_lines}\n"
    )

    return TicketDraft(
        ticket_id=f"SOC-{incident_id}",
        title=f"[{priority}] {title}",
        priority=priority,
        executive_summary=summary,
        timeframe_utc=timeframe,
        compromised_hosts=hosts,
        compromised_users=users,
        attacker_ips=ips,
        mitre_techniques=tech_labels,
        containment_steps=containment,
        markdown=md,
    )
