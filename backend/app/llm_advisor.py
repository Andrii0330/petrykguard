from __future__ import annotations

import json
import os
from typing import Literal

import httpx

from app.models import AnalysisResponse, ChatMessage, ChatResponse


def detect_llm_mode() -> Literal["gemini", "openai", "deterministic"]:
    if os.getenv("GEMINI_API_KEY"):
        return "gemini"
    if os.getenv("OPENAI_API_KEY"):
        return "openai"
    return "deterministic"


def _build_grounding_context(analysis: AnalysisResponse) -> str:
    payload = {
        "triage_duration_ms": analysis.triage_duration_ms,
        "noise_stats": analysis.noise_stats.model_dump(),
        "incidents": [
            {
                "incident_id": inc.incident_id,
                "title": inc.title,
                "priority": inc.priority,
                "confidence": inc.confidence,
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
                        "summary": n.summary,
                    }
                    for n in inc.attack_tree
                ],
                "containment_steps": inc.ticket_draft.containment_steps,
            }
            for inc in analysis.incidents
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _deterministic_answer(question: str, analysis: AnalysisResponse) -> ChatResponse:
    q = question.lower()
    incidents = analysis.incidents
    if not incidents:
        return ChatResponse(
            answer=(
                f"У проаналізованій вибірці ({analysis.noise_stats.raw_events} подій) "
                f"відфільтровано {analysis.noise_stats.suppressed_events} шумних записів "
                f"({analysis.noise_stats.noise_reduction_pct}%), критичних ланцюжків атаки не виявлено."
            ),
            mode="deterministic",
        )

    top = incidents[0]
    all_hosts = sorted({h for inc in incidents for h in inc.affected_hosts})
    all_users = sorted({u for inc in incidents for u in inc.affected_users})
    all_ips = sorted({ip for inc in incidents for ip in inc.attacker_ips})
    all_techs = [
        f"{n.technique.technique_id} ({n.technique.technique_name})"
        for inc in incidents
        for n in inc.attack_tree
    ]

    parts: list[str] = []
    if any(k in q for k in ("шум", "noise", "відсік", "fatigue", "скільки")):
        parts.append(
            f"**Зменшення alert fatigue:** із {analysis.noise_stats.raw_events} сирих подій "
            f"відсіяно {analysis.noise_stats.suppressed_events} ({analysis.noise_stats.noise_reduction_pct}%), "
            f"виділено {len(incidents)} реальних інцидент(и) за {analysis.triage_duration_ms} мс."
        )

    if any(k in q for k in ("вузл", "хост", "host", "скомпромет", "ip", "користувач", "user", "account")):
        parts.append(
            f"**Скомпрометовані активи:**\n"
            f"- Вузли: {', '.join(all_hosts) or 'не виявлено'}\n"
            f"- Облікові записи: {', '.join(all_users) or 'не виявлено'}\n"
            f"- Зовнішні/атакуючі IP: {', '.join(all_ips) or 'не виявлено'}"
        )

    if any(k in q for k in ("mitre", "технік", "ланцюг", "атак", "чому", "why", "priority", "критич")):
        chain_text = " → ".join(
            f"{n.tactic_label} [{n.technique.technique_id}: {n.technique.technique_name}]"
            for n in top.attack_tree
        )
        parts.append(
            f"**Ланцюг атаки ({top.incident_id}, пріоритет {top.priority}):** {chain_text}."
        )

    if any(k in q for k in ("крок", "локаліз", "реагув", "contain", "remediat", "що робити", "адмін", "тікет", "ticket")):
        steps = "\n".join(
            f"{idx}. {step}" for idx, step in enumerate(top.ticket_draft.containment_steps, start=1)
        )
        parts.append(f"**Першочергові кроки локалізації для {top.incident_id}:**\n{steps}")

    if not parts:
        chain_text = " → ".join(
            f"{n.tactic_label} ({n.technique.technique_id})" for n in top.attack_tree
        )
        steps = "\n".join(
            f"{idx}. {step}" for idx, step in enumerate(top.ticket_draft.containment_steps[:3], start=1)
        )
        parts.append(
            f"**Огляд інциденту {top.incident_id} [{top.priority}]:** {top.summary}\n\n"
            f"**MITRE ATT&CK:** {chain_text}\n\n"
            f"**Рекомендовані дії:**\n{steps}"
        )

    return ChatResponse(
        answer="\n\n".join(parts),
        mode="deterministic",
        referenced_incidents=[inc.incident_id for inc in incidents],
        referenced_techniques=list(dict.fromkeys(all_techs)),
    )


def _fallback_answer(
    question: str,
    analysis: AnalysisResponse,
    reason: str,
) -> ChatResponse:
    response = _deterministic_answer(question, analysis)
    return response.model_copy(update={"fallback_reason": reason})


async def answer_analyst_question(
    question: str,
    analysis: AnalysisResponse,
    history: list[ChatMessage],
) -> ChatResponse:
    mode = detect_llm_mode()
    if mode == "deterministic":
        return _deterministic_answer(question, analysis)

    system_prompt = (
        "You are a senior SOC L2/L3 incident responder assisting an on-duty analyst. "
        "Answer strictly based on the provided JSON triage context. "
        "Never invent IP addresses, hostnames, usernames, or MITRE technique IDs not present in the context. "
        "Reply in the same language as the user's question (Ukrainian or English), concise and actionable."
    )
    context_json = _build_grounding_context(analysis)
    user_payload = f"TRIAGE CONTEXT:\n{context_json}\n\nANALYST QUESTION:\n{question}"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            if mode == "gemini":
                api_key = os.environ["GEMINI_API_KEY"]
                model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
                resp = await client.post(
                    url,
                    params={"key": api_key},
                    json={
                        "system_instruction": {"parts": [{"text": system_prompt}]},
                        "contents": [{"role": "user", "parts": [{"text": user_payload}]}],
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                text = data["candidates"][0]["content"]["parts"][0]["text"]
            else:
                api_key = os.environ["OPENAI_API_KEY"]
                base = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
                model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
                msgs = [{"role": "system", "content": system_prompt}]
                for h in history[-4:]:
                    msgs.append({"role": h.role, "content": h.content})
                msgs.append({"role": "user", "content": user_payload})
                resp = await client.post(
                    f"{base}/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": model, "messages": msgs, "temperature": 0.1},
                )
                resp.raise_for_status()
                text = resp.json()["choices"][0]["message"]["content"]

        return ChatResponse(
            answer=text.strip(),
            mode=mode,
            referenced_incidents=[inc.incident_id for inc in analysis.incidents],
            referenced_techniques=[
                f"{n.technique.technique_id} ({n.technique.technique_name})"
                for inc in analysis.incidents
                for n in inc.attack_tree
            ],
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
