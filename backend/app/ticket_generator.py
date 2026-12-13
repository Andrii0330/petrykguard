from __future__ import annotations

from typing import Literal

from app.models import AttackNode, Severity, TicketDraft


def build_containment_steps(
    hosts: list[str],
    users: list[str],
    ips: list[str],
    technique_ids: list[str],
    language: Literal["uk", "en"] = "uk",
) -> list[str]:
    steps: list[str] = []
    if language == "uk":
        if ips:
            ip_list = ", ".join(ips)
            steps.append(
                f"Заблокувати зовнішні IP атакувальника [{ip_list}] на периметровому Firewall/WAF та примусово завершити активні VPN/SSH/RDP-сесії."
            )
        if users:
            user_list = ", ".join(users)
            steps.append(
                f"Тимчасово вимкнути або примусово скинути паролі та відкликати MFA/Kerberos-токени для облікових записів: {user_list}."
            )
        if hosts:
            host_list = ", ".join(hosts)
            steps.append(
                f"Ізолювати уражені вузли [{host_list}] у EDR (мережева ізоляція), зберігши дамп пам’яті та журнали Security/Sysmon."
            )
        if any(t.startswith("T1053") for t in technique_ids):
            steps.append(
                "Перевірити та видалити несанкціоновані планувальники завдань (`schtasks /query /fo LIST /v`) на уражених Windows-вузлах."
            )
        if any(t.startswith("T1543") for t in technique_ids):
            steps.append(
                "Перевірити нещодавно створені служби Windows (Event ID 7045 / `sc query`) та видалити підозрілі бінарні файли."
            )
        if any(t.startswith(("T1059", "T1218", "T1140")) for t in technique_ids):
            steps.append(
                "Декодувати перехоплені PowerShell/LOLBin-пейлоади, перевірити ScriptBlock-логи (4104) та каталоги Temp/Public на наявність дроперів."
            )
        if any(t.startswith(("T1003", "T1558")) for t in technique_ids):
            steps.append(
                "Виконати ротацію ключів `krbtgt` (двічі у разі компрометації DC) та сервісних SPN-акаунтів через ознаки доступу до облікових даних / Kerberoasting."
            )
        if any(t.startswith(("T1136", "T1098")) for t in technique_ids):
            steps.append(
                "Провести аудит нових облікових записів і змін у привілейованих групах AD/sudo (`Domain Admins`, `sudo`, `wheel`) та скасувати несанкціоновані зміни."
            )
        if any(t.startswith(("T1041", "T1048", "T1560")) for t in technique_ids):
            steps.append(
                "Перевірити обсяг виведених даних за NetFlow/Proxy-логами, видалити staging-архіви та оцінити необхідність повідомлення про витік."
            )
        if any(t.startswith("T1070") for t in technique_ids):
            steps.append(
                "Негайно зафіксувати незмінні копії логів у центральному SIEM/Syslog — зафіксовано очищення локального журналу аудиту (Event ID 1102)."
            )
        if not steps:
            steps.append(
                "Перевірити телеметрію уражених вузлів у EDR/SIEM та посилити моніторинг повторних аномалій автентифікації."
            )
        return steps

    # English template
    if ips:
        ip_list = ", ".join(ips)
        steps.append(
            f"Block external attacker IP(s) [{ip_list}] on perimeter Firewall/WAF and terminate active VPN/SSH/RDP sessions."
        )
    if users:
        user_list = ", ".join(users)
        steps.append(
            f"Disable or force immediate password + MFA/Kerberos token revocation for compromised account(s): {user_list}."
        )
    if hosts:
        host_list = ", ".join(hosts)
        steps.append(
            f"Isolate affected host(s) [{host_list}] in EDR (network containment) while preserving volatile memory and Security/Sysmon logs."
        )
    if any(t.startswith("T1053") for t in technique_ids):
        steps.append(
            "Inspect and delete unauthorized Scheduled Tasks (`schtasks /query /fo LIST /v` / Task Scheduler Library) on affected Windows hosts."
        )
    if any(t.startswith("T1543") for t in technique_ids):
        steps.append(
            "Audit recently installed Windows services (Event ID 7045 / `sc query`) and remove rogue binaries."
        )
    if any(t.startswith(("T1059", "T1218", "T1140")) for t in technique_ids):
        steps.append(
            "Decode captured PowerShell/LOLBin payloads, check ScriptBlock logs (4104), and hunt for dropped staging artifacts."
        )
    if any(t.startswith(("T1003", "T1558")) for t in technique_ids):
        steps.append(
            "Rotate krbtgt (twice if Domain Controller impacted) and privileged SPN service credentials due to credential-access indicators."
        )
    if any(t.startswith(("T1136", "T1098")) for t in technique_ids):
        steps.append(
            "Audit newly created accounts and privileged group memberships (`Domain Admins`, `sudo`, `wheel`) and revert unauthorized changes."
        )
    if any(t.startswith(("T1041", "T1048", "T1560")) for t in technique_ids):
        steps.append(
            "Inspect egress NetFlow/proxy logs to scope potential data exfiltration and remove local staging archives."
        )
    if any(t.startswith("T1070") for t in technique_ids):
        steps.append(
            "Preserve immutable SIEM/syslog copies immediately—Event ID 1102 indicates local audit log clearing."
        )
    if not steps:
        steps.append("Verify affected host telemetry and monitor for recurring authentication anomalies.")
    return steps


def render_ticket_markdown(
    incident_id: str,
    title: str,
    priority: Severity,
    timeframe: str,
    executive_summary: str,
    hosts: list[str],
    users: list[str],
    ips: list[str],
    attack_tree: list[AttackNode],
    containment_steps: list[str],
    language: Literal["uk", "en"] = "uk",
) -> str:
    step_lines = "\n".join(f"{idx}. {step}" for idx, step in enumerate(containment_steps, start=1))
    if language == "uk":
        chain_lines = "\n".join(
            f"{idx}. **{n.tactic_label}** — `{n.technique.technique_id}` {n.technique.technique_name}: {n.summary} "
            f"(Вузли: {', '.join(n.hosts) or 'н/д'}; Подій: {n.event_count})"
            for idx, n in enumerate(attack_tree, start=1)
        )
        return (
            f"# [{priority}] {incident_id}: {title}\n\n"
            f"**Часове вікно:** {timeframe}\n\n"
            f"## Стислий опис інциденту\n{executive_summary}\n\n"
            f"## Скомпрометовані / уражені активи\n"
            f"- **Вузли:** {', '.join(hosts) or 'Не виявлено'}\n"
            f"- **Облікові записи:** {', '.join(users) or 'Не виявлено'}\n"
            f"- **Джерельні IP:** {', '.join(ips) or 'Не виявлено'}\n\n"
            f"## Ланцюг атаки MITRE ATT&CK\n{chain_lines}\n\n"
            f"## Кроки локалізації та реагування\n{step_lines}\n"
        )

    chain_lines = "\n".join(
        f"{idx}. **{n.tactic_label}** — `{n.technique.technique_id}` {n.technique.technique_name}: {n.summary} "
        f"(Hosts: {', '.join(n.hosts) or 'n/a'}; Events: {n.event_count})"
        for idx, n in enumerate(attack_tree, start=1)
    )
    return (
        f"# [{priority}] {incident_id}: {title}\n\n"
        f"**Timeframe:** {timeframe}\n\n"
        f"## Executive Summary\n{executive_summary}\n\n"
        f"## Compromised / Affected Assets\n"
        f"- **Hosts:** {', '.join(hosts) or 'None identified'}\n"
        f"- **Accounts:** {', '.join(users) or 'None identified'}\n"
        f"- **Source IPs:** {', '.join(ips) or 'None identified'}\n\n"
        f"## MITRE ATT&CK Chain\n{chain_lines}\n\n"
        f"## Containment & Remediation Steps\n{step_lines}\n"
    )


def build_ticket_draft(
    incident_id: str,
    title: str,
    priority: Severity,
    summary: str,
    hosts: list[str],
    users: list[str],
    ips: list[str],
    attack_tree: list[AttackNode],
    language: Literal["uk", "en"] = "uk",
) -> TicketDraft:
    tech_labels = [
        f"{n.technique.technique_id} ({n.technique.technique_name} — {n.tactic_label})"
        for n in attack_tree
    ]
    tech_ids = [n.technique.technique_id for n in attack_tree]
    containment = build_containment_steps(hosts, users, ips, tech_ids, language=language)

    start_str = attack_tree[0].timestamp_start.strftime("%Y-%m-%d %H:%M:%S UTC")
    end_str = attack_tree[-1].timestamp_end.strftime("%Y-%m-%d %H:%M:%S UTC")
    timeframe = f"{start_str} -> {end_str}"

    md = render_ticket_markdown(
        incident_id=incident_id,
        title=title,
        priority=priority,
        timeframe=timeframe,
        executive_summary=summary,
        hosts=hosts,
        users=users,
        ips=ips,
        attack_tree=attack_tree,
        containment_steps=containment,
        language=language,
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
        language=language,
        enriched_by_llm=False,
    )
