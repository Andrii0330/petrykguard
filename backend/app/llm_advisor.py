from __future__ import annotations

import base64
import json
import os
import re
from typing import Literal

import httpx

from app.mitre import MitreCatalog
from app.models import (
    AnalysisResponse,
    ChatAction,
    ChatMessage,
    ChatResponse,
    IncidentChain,
    LlmConfigOverride,
    LlmTestResponse,
    Severity,
)
from app.parsers.common import IP_RE
from app.ticket_generator import render_ticket_markdown

MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I)
SOC_ACTIONS_BLOCK_RE = re.compile(r"<soc_actions>\s*(.*?)\s*</soc_actions>", re.S | re.I)
ENC_PS_RE = re.compile(r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{12,})", re.I)
INCIDENT_ID_RE = re.compile(r"\b(INC-\d{3})\b", re.I)
WINDOW_MIN_RE = re.compile(r"(\d{1,4})\s*(?:хв|хвилин|min|minutes)", re.I)

_DEFAULT_CATALOG: MitreCatalog | None = None


def _get_catalog() -> MitreCatalog:
    global _DEFAULT_CATALOG
    if _DEFAULT_CATALOG is None:
        _DEFAULT_CATALOG = MitreCatalog.load_default()
    return _DEFAULT_CATALOG


def detect_llm_mode(override: LlmConfigOverride | None = None) -> Literal["gemini", "openai", "deterministic"]:
    mode, _, _, _, _ = resolve_llm_settings(override)
    return mode


def resolve_llm_settings(
    override: LlmConfigOverride | None = None,
) -> tuple[Literal["gemini", "openai", "deterministic"], str | None, str | None, str | None, str | None]:
    """Resolve effective (mode, api_key, model, base_url, fallback_reason) from UI override + env."""
    provider = override.provider if override else "auto"
    raw_key = override.api_key.strip() if override and override.api_key else ""
    raw_model = override.model.strip() if override and override.model else ""
    raw_base = override.base_url.strip() if override and override.base_url else ""

    if provider == "deterministic":
        return "deterministic", None, None, None, None

    if provider == "auto":
        if raw_key:
            if raw_key.startswith(("AIza", "AQ.")) and not raw_base:
                provider = "gemini"
            else:
                provider = "openai"
        elif os.getenv("GEMINI_API_KEY"):
            provider = "gemini"
        elif os.getenv("OPENAI_API_KEY"):
            provider = "openai"
        else:
            return "deterministic", None, None, None, None

    if provider == "gemini":
        key = raw_key or os.getenv("GEMINI_API_KEY") or ""
        model = raw_model or os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
        if not key:
            return (
                "deterministic",
                None,
                None,
                None,
                "Для Gemini не задано API-ключ; показано офлайн-відповідь.",
            )
        return "gemini", key, model, None, None

    key = raw_key or os.getenv("OPENAI_API_KEY") or ""
    model = raw_model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    base = (raw_base or os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
    if not key:
        return (
            "deterministic",
            None,
            None,
            None,
            "Для OpenAI не задано API-ключ; показано офлайн-відповідь.",
        )
    return "openai", key, model, base, None


def _decode_encoded_commands(raw_logs: list[str]) -> list[dict[str, str]]:
    decoded_items: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in raw_logs:
        for b64_blob in ENC_PS_RE.findall(line):
            if b64_blob in seen:
                continue
            seen.add(b64_blob)
            try:
                padded = b64_blob + "=" * ((4 - len(b64_blob) % 4) % 4)
                raw_bytes = base64.b64decode(padded, validate=False)
                if b"\x00" in raw_bytes:
                    decoded = raw_bytes.decode("utf-16le", errors="replace").strip()
                else:
                    decoded = raw_bytes.decode("utf-8", errors="replace").strip()
                if decoded and any(c.isalpha() for c in decoded):
                    decoded_items.append({"encoded": b64_blob[:40] + ("..." if len(b64_blob) > 40 else ""), "decoded": decoded})
            except Exception:
                continue
    return decoded_items


def _collect_allowed_entities(analysis: AnalysisResponse) -> tuple[set[str], set[str], set[str]]:
    hosts: set[str] = set()
    users: set[str] = set()
    ips: set[str] = set()
    for inc in analysis.incidents:
        hosts.update(inc.affected_hosts)
        users.update(inc.affected_users)
        ips.update(inc.attacker_ips)
        for node in inc.attack_tree:
            hosts.update(node.hosts)
            users.update(node.users)
            ips.update(node.source_ips)
            for raw in node.sample_raw_logs:
                ips.update(IP_RE.findall(raw))
    return hosts, users, ips


def _sanitize_mitre_ids(text: str, catalog: MitreCatalog) -> str:
    def _replace(match: re.Match[str]) -> str:
        tid = match.group(0)
        if catalog.get_technique(tid) is not None:
            return tid
        parent_id = tid.split(".", 1)[0]
        if catalog.get_technique(parent_id) is not None:
            return parent_id
        return "[MITRE-TECHNIQUE]"

    return MITRE_ID_RE.sub(_replace, text)


def _build_grounding_context(analysis: AnalysisResponse) -> str:
    payload = {
        "analysis_id": analysis.analysis_id,
        "triage_duration_ms": analysis.triage_duration_ms,
        "correlation_window_minutes": analysis.correlation_window_minutes,
        "noise_stats": analysis.noise_stats.model_dump(),
        "incidents": [
            {
                "incident_id": inc.incident_id,
                "title": inc.title,
                "priority": inc.priority,
                "confidence": inc.confidence,
                "summary": inc.summary,
                "affected_hosts": inc.affected_hosts,
                "affected_users": inc.affected_users,
                "attacker_ips": inc.attacker_ips,
                "timeframe": inc.ticket_draft.timeframe_utc,
                "attack_chain": [
                    {
                        "stage": n.stage_order,
                        "tactic": n.tactic_label,
                        "technique_id": n.technique.technique_id,
                        "technique_name": n.technique.technique_name,
                        "hosts": n.hosts,
                        "users": n.users,
                        "source_ips": n.source_ips,
                        "event_count": n.event_count,
                        "timestamp_start": n.timestamp_start.isoformat(),
                        "timestamp_end": n.timestamp_end.isoformat(),
                        "pivot_reason": n.pivot_reason,
                        "summary": n.summary,
                        "sample_raw_logs": n.sample_raw_logs,
                        "decoded_powershell": _decode_encoded_commands(n.sample_raw_logs),
                    }
                    for n in inc.attack_tree
                ],
                "containment_steps": inc.ticket_draft.containment_steps,
            }
            for inc in analysis.incidents
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _resolve_target_incident(question: str, analysis: AnalysisResponse) -> IncidentChain | None:
    if not analysis.incidents:
        return None
    m = INCIDENT_ID_RE.search(question)
    if m:
        wanted = m.group(1).upper()
        for inc in analysis.incidents:
            if inc.incident_id.upper() == wanted:
                return inc
    return analysis.incidents[0]


def _detect_commander_actions(question: str, analysis: AnalysisResponse) -> list[ChatAction]:
    """Deterministic parser for direct Incident Commander operational directives."""
    q = question.lower()
    actions: list[ChatAction] = []
    target_inc = _resolve_target_incident(question, analysis)
    inc_id = target_inc.incident_id if target_inc else None

    # 1) Re-triage correlation window command
    if any(k in q for k in ("вікно кореляц", "перезапусти кореляц", "correlation window", "retriage", "перекорелюй")):
        m_win = WINDOW_MIN_RE.search(question)
        win = int(m_win.group(1)) if m_win else 30
        win = max(5, min(1440, win))
        actions.append(
            ChatAction(
                action_type="retriage_window",
                window_minutes=win,
                label=f"Змінено вікно кореляції на {win} хв та перезапущено тріаж",
            )
        )

    if not target_inc:
        return actions

    # 2) Switch active incident
    m_inc = INCIDENT_ID_RE.search(question)
    if m_inc and any(k in q for k in ("переключ", "відкрий", "покажи інцидент", "switch to", "select")):
        wanted = m_inc.group(1).upper()
        if any(i.incident_id == wanted for i in analysis.incidents):
            actions.append(
                ChatAction(
                    action_type="select_incident",
                    incident_id=wanted,
                    label=f"Фокус консолі переключено на {wanted}",
                )
            )

    # 3) Priority escalation / de-escalation
    if any(
        k in q
        for k in (
            "зміни пріоритет",
            "підвищ пріоритет",
            "знизь пріоритет",
            "встанови пріоритет",
            "set priority",
            "escalate to",
            "пріоритет на",
            "до p1",
            "до critical",
        )
    ):
        new_prio: Severity | None = None
        if "critical" in q or "критич" in q or "p1" in q:
            new_prio = "CRITICAL"
        elif "high" in q or "висок" in q or "p2" in q:
            new_prio = "HIGH"
        elif "medium" in q or "середн" in q or "p3" in q:
            new_prio = "MEDIUM"
        elif "low" in q or "низьк" in q or "p4" in q:
            new_prio = "LOW"
        if new_prio:
            actions.append(
                ChatAction(
                    action_type="set_priority",
                    incident_id=inc_id,
                    priority=new_prio,
                    label=f"Пріоритет {inc_id} змінено на {new_prio}",
                )
            )

    # 4) Active containment: isolate hosts, block attacker IPs, lock accounts
    wants_full_auto = any(
        k in q
        for k in (
            "авто-локаліз",
            "автолокаліз",
            "повна локаліз",
            "екстрена ізоляц",
            "виконай локаліз",
            "ізолюй уражені",
            "ізолюй всі",
            "ізолюй хост",
            "auto-contain",
            "execute containment",
        )
    )
    wants_block_ip = wants_full_auto or any(
        k in q for k in ("заблокуй ip", "блокуй ip", "заблокувати ip", "block ip", "заблокуй атакуюч")
    )
    wants_isolate_host = wants_full_auto or any(
        k in q for k in ("ізолюй вуз", "ізолювати хост", "ізолювати вуз", "isolate host", "карантин")
    )
    wants_lock_user = wants_full_auto or any(
        k in q
        for k in (
            "заблокуй обліков",
            "вимкни обліков",
            "скинь парол",
            "disable user",
            "lock account",
            "заблокуй користувач",
        )
    )

    if wants_isolate_host and target_inc.affected_hosts:
        actions.append(
            ChatAction(
                action_type="isolate_hosts",
                incident_id=inc_id,
                targets=target_inc.affected_hosts,
                label=f"Ізольовано вузли EDR/VLAN: {', '.join(target_inc.affected_hosts)}",
            )
        )
    if wants_block_ip and target_inc.attacker_ips:
        actions.append(
            ChatAction(
                action_type="block_ips",
                incident_id=inc_id,
                targets=target_inc.attacker_ips,
                label=f"Заблоковано IOC IP на периметрі: {', '.join(target_inc.attacker_ips)}",
            )
        )
    if wants_lock_user and target_inc.affected_users:
        actions.append(
            ChatAction(
                action_type="disable_users",
                incident_id=inc_id,
                targets=target_inc.affected_users,
                label=f"Заблоковано облікові записи та відкликано сесії: {', '.join(target_inc.affected_users)}",
            )
        )

    if wants_full_auto:
        extra_steps: list[str] = []
        if target_inc.attacker_ips:
            extra_steps.append(
                f"[AI-EXEC] Периметр FW/WAF: застосовано DROP для {', '.join(target_inc.attacker_ips)} та розірвано активні сесії."
            )
        if target_inc.affected_hosts:
            extra_steps.append(
                f"[AI-EXEC] EDR Quarantine: переведено {', '.join(target_inc.affected_hosts)} у режим мережевої ізоляції (крім SOC-каналу)."
            )
        if target_inc.affected_users:
            extra_steps.append(
                f"[AI-EXEC] IAM / AD: примусово відкликано Kerberos TGT / VPN-токени для {', '.join(target_inc.affected_users)}."
            )
        if extra_steps:
            actions.append(
                ChatAction(
                    action_type="add_containment_steps",
                    incident_id=inc_id,
                    steps=extra_steps,
                    label=f"Додано {len(extra_steps)} виконаних заходів у драфт тікета {inc_id}",
                )
            )

    # 5) Add custom containment / CERT-UA steps into ticket
    if any(k in q for k in ("додай у тікет", "додай в тікет", "додай крок", "add step", "онови тікет", "cert-ua", " ескалац")):
        new_steps: list[str] = []
        if "cert" in q or "ескалац" in q:
            new_steps.extend([
                f"Підготувати та надіслати картку інциденту до CERT-UA (артефакти {inc_id}, IOC: {', '.join(target_inc.attacker_ips) or 'н/д'}).",
                f"Зняти криміналістичний дамп RAM та журналів Sysmon/EVTX із {', '.join(target_inc.affected_hosts[:3]) or 'уражених систем'} до перезавантаження.",
            ])
        elif not wants_full_auto:
            new_steps.append(
                f"Провести ретроспективний Threat Hunting за IOC ({', '.join(target_inc.attacker_ips + target_inc.affected_users) or inc_id}) за останні 14 діб."
            )

        if new_steps:
            actions.append(
                ChatAction(
                    action_type="add_containment_steps",
                    incident_id=inc_id,
                    steps=new_steps,
                    label=f"Оновлено план локалізації в тікеті {target_inc.ticket_draft.ticket_id}",
                )
            )

        if "онови тікет" in q or "cert" in q or "резюме тікет" in q:
            tactics = " → ".join(dict.fromkeys(n.tactic_label for n in target_inc.attack_tree))
            enriched_summary = (
                f"[ЕСКАЛАЦІЯ AI-COMMANDER] Підтверджено інцидент {inc_id} ({target_inc.priority}): "
                f"ланцюг {tactics}. Уражені системи: {', '.join(target_inc.affected_hosts) or 'н/д'}; "
                f"скомпрометовані облікові записи: {', '.join(target_inc.affected_users) or 'н/д'}; "
                f"зовнішні IOC: {', '.join(target_inc.attacker_ips) or 'н/д'}. "
                f"Застосовано протокол негайної локалізації та збереження криміналістичних доказів."
            )
            actions.append(
                ChatAction(
                    action_type="update_ticket_summary",
                    incident_id=inc_id,
                    summary=enriched_summary,
                    label=f"Оновлено Executive Summary тікета {target_inc.ticket_draft.ticket_id}",
                )
            )

    # 6) Complete checklist items
    if any(k in q for k in ("познач всі кроки", "познач усі кроки", "закрий чекліст", "виконано всі кроки", "complete all steps")):
        actions.append(
            ChatAction(
                action_type="complete_all_steps",
                incident_id=inc_id,
                label=f"Усі кроки локалізації в {target_inc.ticket_draft.ticket_id} позначено виконаними",
            )
        )

    return actions


def _parse_and_validate_llm_actions(
    raw_text: str,
    analysis: AnalysisResponse,
    catalog: MitreCatalog,
) -> tuple[str, list[ChatAction]]:
    cleaned_text = SOC_ACTIONS_BLOCK_RE.sub("", raw_text).strip()
    matches = SOC_ACTIONS_BLOCK_RE.findall(raw_text)
    if not matches:
        return cleaned_text, []

    allowed_hosts, allowed_users, allowed_ips = _collect_allowed_entities(analysis)
    valid_inc_ids = {inc.incident_id for inc in analysis.incidents}
    default_inc_id = analysis.incidents[0].incident_id if analysis.incidents else None
    parsed_actions: list[ChatAction] = []

    for block in matches:
        try:
            raw_json = JSON_FENCE_RE.sub("", block.strip())
            items = json.loads(raw_json)
            if isinstance(items, dict):
                items = [items]
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                atype = str(item.get("action_type") or "")
                inc_id = str(item.get("incident_id") or default_inc_id or "") or None
                if inc_id and valid_inc_ids and inc_id not in valid_inc_ids:
                    inc_id = default_inc_id

                if atype == "set_priority":
                    prio = str(item.get("priority") or "").upper()
                    if prio in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} and inc_id:
                        parsed_actions.append(
                            ChatAction(
                                action_type="set_priority",
                                incident_id=inc_id,
                                priority=prio,  # type: ignore[arg-type]
                                label=str(item.get("label") or f"Пріоритет {inc_id} змінено на {prio}"),
                            )
                        )
                elif atype == "isolate_hosts":
                    raw_targets = [str(t) for t in (item.get("targets") or [])]
                    targets = [t for t in raw_targets if t in allowed_hosts] or sorted(allowed_hosts)
                    if targets:
                        parsed_actions.append(
                            ChatAction(
                                action_type="isolate_hosts",
                                incident_id=inc_id,
                                targets=targets,
                                label=str(item.get("label") or f"Ізольовано вузли: {', '.join(targets)}"),
                            )
                        )
                elif atype == "block_ips":
                    raw_targets = [str(t) for t in (item.get("targets") or [])]
                    targets = [t for t in raw_targets if t in allowed_ips] or sorted(allowed_ips)
                    if targets:
                        parsed_actions.append(
                            ChatAction(
                                action_type="block_ips",
                                incident_id=inc_id,
                                targets=targets,
                                label=str(item.get("label") or f"Заблоковано IOC IP: {', '.join(targets)}"),
                            )
                        )
                elif atype == "disable_users":
                    raw_targets = [str(t) for t in (item.get("targets") or [])]
                    targets = [t for t in raw_targets if t in allowed_users] or sorted(allowed_users)
                    if targets:
                        parsed_actions.append(
                            ChatAction(
                                action_type="disable_users",
                                incident_id=inc_id,
                                targets=targets,
                                label=str(item.get("label") or f"Заблоковано облікові записи: {', '.join(targets)}"),
                            )
                        )
                elif atype == "add_containment_steps":
                    steps = [
                        _sanitize_mitre_ids(str(s).strip(), catalog)
                        for s in (item.get("steps") or [])
                        if str(s).strip()
                    ]
                    grounded_steps = [s for s in steps if _is_grounded_text(s, allowed_ips, catalog)]
                    if grounded_steps and inc_id:
                        parsed_actions.append(
                            ChatAction(
                                action_type="add_containment_steps",
                                incident_id=inc_id,
                                steps=grounded_steps[:6],
                                label=str(item.get("label") or f"Додано {len(grounded_steps[:6])} кроків у тікет {inc_id}"),
                            )
                        )
                elif atype == "update_ticket_summary":
                    summary = _sanitize_mitre_ids(str(item.get("summary") or "").strip(), catalog)
                    if summary and inc_id and _is_grounded_text(summary, allowed_ips, catalog):
                        parsed_actions.append(
                            ChatAction(
                                action_type="update_ticket_summary",
                                incident_id=inc_id,
                                summary=summary,
                                label=str(item.get("label") or f"Оновлено резюме тікета {inc_id}"),
                            )
                        )
                elif atype == "complete_all_steps" and inc_id:
                    parsed_actions.append(
                        ChatAction(
                            action_type="complete_all_steps",
                            incident_id=inc_id,
                            label=str(item.get("label") or f"Усі кроки тікета {inc_id} позначено виконаними"),
                        )
                    )
                elif atype == "retriage_window":
                    win_raw = item.get("window_minutes")
                    if isinstance(win_raw, int) and 1 <= win_raw <= 1440:
                        parsed_actions.append(
                            ChatAction(
                                action_type="retriage_window",
                                window_minutes=win_raw,
                                label=str(item.get("label") or f"Вікно кореляції змінено на {win_raw} хв"),
                            )
                        )
                elif atype == "select_incident" and inc_id:
                    parsed_actions.append(
                        ChatAction(
                            action_type="select_incident",
                            incident_id=inc_id,
                            label=str(item.get("label") or f"Переключено на {inc_id}"),
                        )
                    )
        except Exception:
            continue

    return cleaned_text, parsed_actions


def _merge_actions(primary: list[ChatAction], secondary: list[ChatAction]) -> list[ChatAction]:
    merged = list(primary)
    seen_types = {(a.action_type, a.incident_id) for a in merged}
    for act in secondary:
        key = (act.action_type, act.incident_id)
        if key not in seen_types:
            merged.append(act)
            seen_types.add(key)
    return merged


def _build_cli_playbook(inc: IncidentChain) -> str:
    lines: list[str] = ["**Готові CLI-команди негайного реагування (SOC Playbook):**"]
    if inc.attacker_ips:
        ip_cmds = " ; ".join(f"iptables -I INPUT -s {ip} -j DROP && iptables -I FORWARD -s {ip} -j DROP" for ip in inc.attacker_ips)
        lines.append(f"- Периметр / Linux FW: `{ip_cmds}`")
    if inc.affected_users:
        ps_users = " ; ".join(
            f"Disable-ADAccount -Identity '{u}'; Revoke-AzureADUserAllRefreshToken -ObjectId '{u}'"
            for u in inc.affected_users
        )
        lines.append(f"- Active Directory / IAM блокування: `{ps_users}`")
    if inc.affected_hosts:
        win_hosts = [h for h in inc.affected_hosts if "." in h or h.isupper()]
        lin_hosts = [h for h in inc.affected_hosts if h not in win_hosts]
        if win_hosts:
            lines.append(
                f"- Ізоляція Windows/SCADA вузлів та збір артефактів: "
                f"`Invoke-Command -ComputerName {','.join(win_hosts)} -ScriptBlock {{ New-NetFirewallRule -DisplayName 'SOC_QUARANTINE' -Direction Outbound -Action Block }}`"
            )
        if lin_hosts:
            lines.append(
                f"- Перевірка активних сесій на Linux-вузлах ({', '.join(lin_hosts)}): "
                f"`ss -tupn && last -a -n 20 && crontab -l`"
            )
    return "\n".join(lines)


def _deterministic_answer(question: str, analysis: AnalysisResponse) -> ChatResponse:
    q = question.lower()
    incidents = analysis.incidents
    executed_actions = _detect_commander_actions(question, analysis)

    if not incidents:
        action_note = (
            "\n\n" + "\n".join(f"- **[ВИКОНАНО]:** {a.label}" for a in executed_actions)
            if executed_actions
            else ""
        )
        return ChatResponse(
            answer=(
                f"У проаналізованій вибірці ({analysis.noise_stats.raw_events} подій) "
                f"відфільтровано {analysis.noise_stats.suppressed_events} шумних записів "
                f"({analysis.noise_stats.noise_reduction_pct}%), критичних ланцюжків атаки не виявлено."
                f"{action_note}"
            ),
            mode="deterministic",
            actions=executed_actions,
        )

    top = _resolve_target_incident(question, analysis) or incidents[0]
    all_hosts = sorted({h for inc in incidents for h in inc.affected_hosts})
    all_users = sorted({u for inc in incidents for u in inc.affected_users})
    all_ips = sorted({ip for inc in incidents for ip in inc.attacker_ips})
    all_techs = [
        f"{n.technique.technique_id} ({n.technique.technique_name})"
        for inc in incidents
        for n in inc.attack_tree
    ]

    parts: list[str] = []

    if executed_actions:
        action_lines = "\n".join(f"- `{a.action_type.upper()}` — {a.label}" for a in executed_actions)
        parts.append(f"**Виконано директиви AI Incident Commander:**\n{action_lines}")

    # Multi-incident comparison
    if len(incidents) > 1 and any(k in q for k in ("порівня", "обидва", "всі інцидент", "скільки інцидент", "різниц", "фронт")):
        cmp_lines = [f"**Порівняння активних інцидентів ({len(incidents)} паралельні загрози):**"]
        for inc in incidents:
            tactics = " → ".join(dict.fromkeys(n.tactic_label for n in inc.attack_tree))
            cmp_lines.append(
                f"- `{inc.incident_id}` (**{inc.priority}**, впевненість {int(inc.confidence * 100)}%): "
                f"вузли `{', '.join(inc.affected_hosts) or 'н/д'}`, обліковки `{', '.join(inc.affected_users) or 'н/д'}`, "
                f"IOC `{', '.join(inc.attacker_ips) or 'н/д'}` | Ланцюг: {tactics}."
            )
        parts.append("\n".join(cmp_lines))

    # Decoded payloads & raw forensic log evidence
    if any(k in q for k in ("лог", "доказ", "payload", "пейлоад", "base64", "декод", "команд", "powershell", "хронолог", "час", "коли")):
        raw_samples = [raw for n in top.attack_tree for raw in n.sample_raw_logs]
        decoded = _decode_encoded_commands(raw_samples)
        timeline_lines = [f"**Криміналістична хронологія та докази ({top.incident_id}):**"]
        for n in top.attack_tree:
            ts = n.timestamp_start.strftime("%H:%M:%SZ")
            sample_snippet = n.sample_raw_logs[0][:140] if n.sample_raw_logs else n.summary
            timeline_lines.append(
                f"{n.stage_order}. `{ts}` — **{n.tactic_label}** (`{n.technique.technique_id}` {n.technique.technique_name}): `{sample_snippet}`"
            )
        if decoded:
            for item in decoded:
                timeline_lines.append(
                    f"- **Декодований Base64 PowerShell пейлоад:** `{item['decoded']}`"
                )
        parts.append("\n".join(timeline_lines))

    # CLI scripts / firewall / active response commands
    if any(k in q for k in ("скрипт", "cli", "iptables", "firewall", "файрвол", "команди", "блок", "ізолю", "локаліз", "крок", "що робити", "реагув")):
        steps = "\n".join(
            f"{idx}. {step}" for idx, step in enumerate(top.ticket_draft.containment_steps, start=1)
        )
        parts.append(f"**План локалізації для {top.incident_id} ({top.priority}):**\n{steps}")
        parts.append(_build_cli_playbook(top))

    # Threat Hunting / Sigma / SIEM rules
    if any(k in q for k in ("sigma", "hunt", "пошук", "правил", "siem", "kql", "spl", "детекц")):
        tech_tags = ", ".join(f"attack.{n.technique.technique_id.lower()}" for n in top.attack_tree[:4])
        ioc_filter = " or ".join(
            [*(f"SourceIp='{ip}'" for ip in top.attacker_ips), *(f"TargetUserName='{u}'" for u in top.affected_users)]
        ) or f"Computer in ({', '.join(top.affected_hosts)})"
        parts.append(
            f"**Threat Hunting / SIEM запит для виявлення суміжних слідів ({top.incident_id}):**\n"
            f"- MITRE теги Sigma: `{tech_tags}`\n"
            f"- Фільтр SIEM / KQL: `SecurityEvent | where {ioc_filter} | project TimeGenerated, Computer, EventID, Account, IpAddress, CommandLine`"
        )

    # Blast radius / OT SCADA risk / CERT-UA / Executive summary
    if any(k in q for k in ("ризик", "наслідк", "прогноз", "що далі", "scada", "bess", "енерг", "підстанц", "cert", "ciso", "керівництв", "звіт", "чому", "пріоритет", "критич")):
        has_ot = any(any(k in h.lower() for k in ("scada", "bess", "plc", "substation", "grid")) for h in all_hosts)
        has_dc = any("dc" in h.lower() for h in all_hosts)
        has_impact = any(n.tactic == "impact" or n.tactic == "exfiltration" for n in top.attack_tree)
        risk_notes: list[str] = [
            f"**Оцінка ризиків та радіуса ураження ({top.incident_id} — {top.priority}, впевненість {int(top.confidence * 100)}%):**"
        ]
        if has_ot:
            risk_notes.append(
                "- **Критичний OT/SCADA ризик:** атака торкнулася технологічного сегмента керування енергооб'єктами/BESS. Необхідно негайно перевести шлюз у ручний/ізольований режим та перевірити цілісність конфігурацій телеметрії."
            )
        if has_dc:
            risk_notes.append(
                "- **Компрометація контролера домену AD:** ризик видачі Golden Ticket (`krbtgt`) та горизонтального шифрування всього парку робочих станцій. Потрібна подвійна ротація пароля `krbtgt` після ізоляції."
            )
        if has_impact:
            risk_notes.append(
                "- **Активна фаза ураження / витоку даних:** зафіксовано фінальні стадії kill-chain (ексфільтрація або деструктивний вплив на відновлення/сервіси). Інцидент підлягає ескалації рівня P1 та повідомленню CERT-UA."
            )
        chain_text = " → ".join(
            f"{n.tactic_label} (`{n.technique.technique_id}` {n.technique.technique_name})"
            for n in top.attack_tree
        )
        risk_notes.append(f"- **Повний ланцюг MITRE ATT&CK:** {chain_text}.")
        parts.append("\n".join(risk_notes))

    # Noise / Alert fatigue stats
    if any(k in q for k in ("шум", "noise", "відсі", "fatigue", "скільки")):
        top_noise = ", ".join(
            f"`{g.reason}` ({g.count}×)" for g in analysis.noise_stats.suppressed_groups[:4]
        )
        parts.append(
            f"**Статистика придушення шуму (Alert Fatigue):** із {analysis.noise_stats.raw_events} сирих подій "
            f"автоматично відфільтровано {analysis.noise_stats.suppressed_events} ({analysis.noise_stats.noise_reduction_pct}%). "
            f"Основні категорії шуму: {top_noise or 'рутинний трафік'}. "
            f"Час первинного тріажу: {analysis.triage_duration_ms} мс."
        )

    # Compromised assets
    if any(k in q for k in ("вузл", "хост", "host", "скомпромет", "ip", "користувач", "user", "account", "актив")):
        parts.append(
            f"**Скомпрометовані активи по інциденту {top.incident_id}:**\n"
            f"- Уражені вузли: `{', '.join(top.affected_hosts) or 'не виявлено'}`\n"
            f"- Облікові записи: `{', '.join(top.affected_users) or 'не виявлено'}`\n"
            f"- Атакуючі IP (IOC): `{', '.join(top.attacker_ips) or 'не виявлено'}`"
        )

    # MITRE specific
    if any(k in q for k in ("mitre", "технік", "тактик")) and not any("MITRE ATT&CK:" in p for p in parts):
        tech_lines = [f"**Зафіксовані техніки MITRE ATT&CK ({top.incident_id}):**"]
        for n in top.attack_tree:
            tech_lines.append(
                f"- `{n.technique.technique_id}` **{n.technique.technique_name}** ({n.tactic_label}) — {n.event_count} подій на `{', '.join(n.hosts) or 'периметрі'}`"
            )
        parts.append("\n".join(tech_lines))

    # Free-form comprehensive fallback when user asks an open-ended strategic question
    if not parts:
        chain_text = " → ".join(
            f"{n.tactic_label} (`{n.technique.technique_id}`)" for n in top.attack_tree
        )
        raw_samples = [raw for n in top.attack_tree for raw in n.sample_raw_logs]
        decoded = _decode_encoded_commands(raw_samples)
        decoded_note = (
            f"\n- **Декодований пейлоад:** `{decoded[0]['decoded']}`" if decoded else ""
        )
        parts.append(
            f"**Тактичний розбір AI Incident Commander по {top.incident_id} ({top.priority}):**\n"
            f"- **Суть загрози:** {top.summary}\n"
            f"- **Kill-Chain MITRE ATT&CK:** {chain_text}{decoded_note}\n\n"
            f"{_build_cli_playbook(top)}\n\n"
            f"*Ви можете наказати мені напряму: «Ізолюй уражені хости та заблокуй IP», «Підвищ пріоритет до CRITICAL», «Онови тікет для CERT-UA» або «Перезапусти кореляцію з вікном 30 хв».*"
        )

    return ChatResponse(
        answer="\n\n".join(parts),
        mode="deterministic",
        referenced_incidents=[inc.incident_id for inc in incidents],
        referenced_techniques=list(dict.fromkeys(all_techs)),
        actions=executed_actions,
    )


def _fallback_answer(
    question: str,
    analysis: AnalysisResponse,
    reason: str,
) -> ChatResponse:
    response = _deterministic_answer(question, analysis)
    return response.model_copy(update={"fallback_reason": reason})


def _extract_prior_turns(history: list[ChatMessage], current_question: str) -> list[ChatMessage]:
    if not history:
        return []
    if history[-1].role == "user" and history[-1].content.strip() == current_question.strip():
        return history[:-1]
    return history


def _build_gemini_contents(prior_turns: list[ChatMessage], user_payload: str) -> list[dict[str, object]]:
    contents: list[dict[str, object]] = []
    for msg in prior_turns[-10:]:
        role = "model" if msg.role == "assistant" else "user"
        text = msg.content.strip()
        if not text:
            continue
        if not contents and role == "model":
            continue
        if contents and contents[-1]["role"] == role:
            parts = contents[-1]["parts"]
            if isinstance(parts, list) and parts and isinstance(parts[0], dict):
                parts[0]["text"] = f"{parts[0]['text']}\n\n{text}"
        else:
            contents.append({"role": role, "parts": [{"text": text}]})

    if contents and contents[-1]["role"] == "user":
        parts = contents[-1]["parts"]
        if isinstance(parts, list) and parts and isinstance(parts[0], dict):
            parts[0]["text"] = f"{parts[0]['text']}\n\n{user_payload}"
    else:
        contents.append({"role": "user", "parts": [{"text": user_payload}]})
    return contents


async def _call_llm_text(
    mode: Literal["gemini", "openai"],
    system_prompt: str,
    user_payload: str,
    api_key: str,
    model: str,
    base_url: str | None = None,
    prior_turns: list[ChatMessage] | None = None,
    timeout: float = 20.0,
    temperature: float = 0.35,
) -> str:
    turns = prior_turns or []
    async with httpx.AsyncClient(timeout=timeout) as client:
        if mode == "gemini":
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            contents = _build_gemini_contents(turns, user_payload)
            resp = await client.post(
                url,
                params={"key": api_key},
                json={
                    "system_instruction": {"parts": [{"text": system_prompt}]},
                    "contents": contents,
                    "generationConfig": {"temperature": temperature},
                },
            )
            resp.raise_for_status()
            data = resp.json()
            return str(data["candidates"][0]["content"]["parts"][0]["text"])

        base = (base_url or "https://api.openai.com/v1").rstrip("/")
        msgs = [{"role": "system", "content": system_prompt}]
        for h in turns[-10:]:
            msgs.append({"role": h.role, "content": h.content})
        msgs.append({"role": "user", "content": user_payload})
        resp = await client.post(
            f"{base}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": model, "messages": msgs, "temperature": temperature},
        )
        resp.raise_for_status()
        return str(resp.json()["choices"][0]["message"]["content"])


def _is_grounded_text(
    text: str,
    allowed_ips: set[str],
    catalog: MitreCatalog,
) -> bool:
    for tid in MITRE_ID_RE.findall(text):
        if catalog.get_technique(tid) is None:
            return False
    for ip in IP_RE.findall(text):
        if ip not in allowed_ips:
            return False
    return True


async def enrich_incidents_with_llm(
    incidents: list[IncidentChain],
    catalog: MitreCatalog,
    language: Literal["uk", "en"] = "uk",
    llm_config: LlmConfigOverride | None = None,
) -> list[IncidentChain]:
    mode, api_key, model, base_url, _ = resolve_llm_settings(llm_config)
    if mode == "deterministic" or not api_key or not model or not incidents:
        return incidents

    lang_name = "Ukrainian" if language == "uk" else "English"
    system_prompt = (
        "You are a senior SOC Incident Commander enriching an incident ticket draft. "
        f"Respond strictly in {lang_name} as raw JSON object with keys "
        '{"executive_summary": string, "containment_steps": [string, ...]}. '
        "Never invent any IP address, hostname, username, or MITRE ATT&CK technique ID outside the input context."
    )

    enriched: list[IncidentChain] = []
    for idx, inc in enumerate(incidents):
        if idx >= 2:
            enriched.append(inc)
            continue

        allowed_ips = set(inc.attacker_ips)
        for node in inc.attack_tree:
            allowed_ips.update(node.source_ips)
            for raw in node.sample_raw_logs:
                allowed_ips.update(IP_RE.findall(raw))

        inc_context = {
            "incident_id": inc.incident_id,
            "priority": inc.priority,
            "affected_hosts": inc.affected_hosts,
            "affected_users": inc.affected_users,
            "attacker_ips": inc.attacker_ips,
            "timeframe_utc": inc.ticket_draft.timeframe_utc,
            "stages": [
                {
                    "tactic": n.tactic_label,
                    "technique_id": n.technique.technique_id,
                    "technique_name": n.technique.technique_name,
                    "hosts": n.hosts,
                    "users": n.users,
                    "source_ips": n.source_ips,
                    "event_count": n.event_count,
                }
                for n in inc.attack_tree
            ],
            "baseline_steps": inc.ticket_draft.containment_steps,
        }
        try:
            raw_reply = await _call_llm_text(
                mode=mode,
                system_prompt=system_prompt,
                user_payload=json.dumps(inc_context, ensure_ascii=False),
                api_key=api_key,
                model=model,
                base_url=base_url,
                timeout=6.0,
                temperature=0.2,
            )
            cleaned = JSON_FENCE_RE.sub("", raw_reply.strip())
            parsed = json.loads(cleaned)
            exec_summary = str(parsed.get("executive_summary") or "").strip()
            steps_raw = parsed.get("containment_steps")
            if (
                not exec_summary
                or not isinstance(steps_raw, list)
                or not (1 <= len(steps_raw) <= 10)
                or not all(isinstance(s, str) and s.strip() for s in steps_raw)
            ):
                enriched.append(inc)
                continue

            steps = [s.strip() for s in steps_raw]
            combined_text = "\n".join([exec_summary, *steps])
            if not _is_grounded_text(combined_text, allowed_ips, catalog):
                enriched.append(inc)
                continue

            raw_title = inc.title
            md = render_ticket_markdown(
                incident_id=inc.incident_id,
                title=raw_title,
                priority=inc.priority,
                timeframe=inc.ticket_draft.timeframe_utc,
                executive_summary=exec_summary,
                hosts=inc.affected_hosts,
                users=inc.affected_users,
                ips=inc.attacker_ips,
                attack_tree=inc.attack_tree,
                containment_steps=steps,
                language=language,
            )
            updated_ticket = inc.ticket_draft.model_copy(
                update={
                    "executive_summary": exec_summary,
                    "containment_steps": steps,
                    "markdown": md,
                    "language": language,
                    "enriched_by_llm": True,
                }
            )
            enriched.append(inc.model_copy(update={"ticket_draft": updated_ticket}))
        except Exception:
            enriched.append(inc)

    return enriched


async def test_llm_connection(override: LlmConfigOverride | None = None) -> LlmTestResponse:
    mode, api_key, model, base_url, missing_reason = resolve_llm_settings(override)
    if mode == "deterministic":
        return LlmTestResponse(
            ok=missing_reason is None,
            mode="deterministic",
            message=missing_reason or "Активовано офлайн-режим (детермінований SOC-аналіз без зовнішнього AI).",
        )
    if not api_key or not model:
        return LlmTestResponse(
            ok=False,
            mode="deterministic",
            message="Не вказано API-ключ або назву моделі.",
        )

    provider = "Gemini" if mode == "gemini" else "OpenAI"
    try:
        await _call_llm_text(
            mode=mode,
            system_prompt="Reply with OK.",
            user_payload="Ping",
            api_key=api_key,
            model=model,
            base_url=base_url,
            timeout=10.0,
            temperature=0.0,
        )
        return LlmTestResponse(
            ok=True,
            mode=mode,
            message=f"З’єднання з {provider} ({model}) успішне.",
        )
    except httpx.HTTPStatusError as exc:
        return LlmTestResponse(
            ok=False,
            mode=mode,
            message=f"{provider} повернув HTTP {exc.response.status_code}. Перевірте API-ключ та модель.",
        )
    except httpx.TimeoutException:
        return LlmTestResponse(
            ok=False,
            mode=mode,
            message=f"{provider} не відповів вчасно (таймаут).",
        )
    except httpx.RequestError:
        return LlmTestResponse(
            ok=False,
            mode=mode,
            message=f"Не вдалося з’єднатися з {provider}. Перевірте мережу або Base URL.",
        )
    except (IndexError, KeyError, TypeError, json.JSONDecodeError):
        return LlmTestResponse(
            ok=False,
            mode=mode,
            message=f"{provider} повернув неочікуваний формат відповіді.",
        )


SOC_COMMANDER_SYSTEM_PROMPT = """You are the Principal SOC Incident Commander & DFIR Lead (L3) for KNESS (critical energy, BESS storage, SCADA & enterprise infrastructure).
You have BOTH full analytical freedom AND live operational authority over the SOC console.

Guidelines for reasoning & communication:
1. Speak freely, deeply, and authoritatively like an experienced L3 Incident Commander — do NOT give dry, overly restrictive refusal answers. You may analyze attacker tradecraft, decode command-line / Base64 payloads, assess OT/SCADA & Active Directory blast radius, write ready-to-run defensive scripts (PowerShell, iptables/nftables, Sigma, KQL/SPL, EDR containment), draft CERT-UA / CISO briefings, and propose long-term architectural hardening.
2. Grounding integrity: Every factual claim about what ALREADY happened in this incident (IPs, hostnames, accounts, timestamps, log lines) MUST use the exact entities from TRIAGE CONTEXT (never fabricate fake observed IPs or fake MITRE technique IDs). When proposing hypotheses, forecasts, or hardening ideas beyond the logs, clearly frame them as analytical assessments or recommendations.
3. Live SOC Console Authority: When the analyst asks you to execute an operational change (e.g., isolate hosts, block attacker IPs, disable compromised accounts, change incident priority, add containment steps to the ticket, update the ticket summary, mark steps completed, switch incident, or re-run correlation with a new time window), perform it by appending a `<soc_actions>[...]</soc_actions>` JSON block at the very end of your response using any of these action objects:
   - `{"action_type": "set_priority", "incident_id": "INC-001", "priority": "CRITICAL"|"HIGH"|"MEDIUM"|"LOW", "label": "..."}`
   - `{"action_type": "isolate_hosts", "incident_id": "INC-001", "targets": ["HOST1"], "label": "..."}`
   - `{"action_type": "block_ips", "incident_id": "INC-001", "targets": ["1.2.3.4"], "label": "..."}`
   - `{"action_type": "disable_users", "incident_id": "INC-001", "targets": ["user1"], "label": "..."}`
   - `{"action_type": "add_containment_steps", "incident_id": "INC-001", "steps": ["..."], "label": "..."}`
   - `{"action_type": "update_ticket_summary", "incident_id": "INC-001", "summary": "...", "label": "..."}`
   - `{"action_type": "complete_all_steps", "incident_id": "INC-001", "label": "..."}`
   - `{"action_type": "retriage_window", "window_minutes": 30, "label": "..."}`
   - `{"action_type": "select_incident", "incident_id": "INC-002", "label": "..."}`
   Only emit `<soc_actions>` when an action is requested or directly warranted by a command.
4. Reply in the same language as the user's message (default Ukrainian), using clear Markdown (`**bold**`, lists, and inline backticks `` `...` `` around IPs, hostnames, accounts, commands, and MITRE IDs).
"""


async def answer_analyst_question(
    question: str,
    analysis: AnalysisResponse,
    history: list[ChatMessage],
    llm_config: LlmConfigOverride | None = None,
) -> ChatResponse:
    mode, api_key, model, base_url, missing_reason = resolve_llm_settings(llm_config)
    if mode == "deterministic":
        if missing_reason:
            return _fallback_answer(question, analysis, missing_reason)
        return _deterministic_answer(question, analysis)
    if not api_key or not model:
        return _deterministic_answer(question, analysis)

    catalog = _get_catalog()
    deterministic_actions = _detect_commander_actions(question, analysis)
    context_json = _build_grounding_context(analysis)
    user_payload = f"TRIAGE CONTEXT:\n{context_json}\n\nANALYST MESSAGE / COMMAND:\n{question}"
    prior_turns = _extract_prior_turns(history, question)

    try:
        raw_text = await _call_llm_text(
            mode=mode,
            system_prompt=SOC_COMMANDER_SYSTEM_PROMPT,
            user_payload=user_payload,
            api_key=api_key,
            model=model,
            base_url=base_url,
            prior_turns=prior_turns,
            timeout=20.0,
            temperature=0.35,
        )
        cleaned_text, llm_actions = _parse_and_validate_llm_actions(raw_text, analysis, catalog)
        safe_text = _sanitize_mitre_ids(cleaned_text, catalog)
        final_actions = _merge_actions(llm_actions, deterministic_actions)
        return ChatResponse(
            answer=safe_text,
            mode=mode,
            referenced_incidents=[inc.incident_id for inc in analysis.incidents],
            referenced_techniques=[
                f"{n.technique.technique_id} ({n.technique.technique_name})"
                for inc in analysis.incidents
                for n in inc.attack_tree
            ],
            actions=final_actions,
        )
    except httpx.HTTPStatusError as exc:
        provider = "Gemini" if mode == "gemini" else "OpenAI"
        reason = (
            f"{provider} повернув HTTP {exc.response.status_code}; "
            "показано офлайн-відповідь."
        )
        return _fallback_answer(question, analysis, reason)
    except httpx.TimeoutException:
        provider = "Gemini" if mode == "gemini" else "OpenAI"
        return _fallback_answer(
            question,
            analysis,
            f"{provider} не відповів вчасно; показано офлайн-відповідь.",
        )
    except httpx.RequestError:
        provider = "Gemini" if mode == "gemini" else "OpenAI"
        return _fallback_answer(
            question,
            analysis,
            f"Не вдалося з’єднатися з {provider}; показано офлайн-відповідь.",
        )
    except (IndexError, KeyError, TypeError, json.JSONDecodeError):
        provider = "Gemini" if mode == "gemini" else "OpenAI"
        return _fallback_answer(
            question,
            analysis,
            f"{provider} повернув неочікувану відповідь; показано офлайн-відповідь.",
        )
