from __future__ import annotations

import json
import os
import re
from typing import Literal

import httpx

from app.mitre import MitreCatalog
from app.models import (
    AnalysisResponse,
    ChatMessage,
    ChatResponse,
    IncidentChain,
    LlmConfigOverride,
    LlmTestResponse,
)
from app.parsers.common import IP_RE
from app.ticket_generator import render_ticket_markdown

MITRE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
JSON_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I)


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
            # Infer provider when user pasted a key in auto mode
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


def _extract_prior_turns(history: list[ChatMessage], current_question: str) -> list[ChatMessage]:
    if not history:
        return []
    if history[-1].role == "user" and history[-1].content.strip() == current_question.strip():
        return history[:-1]
    return history


def _build_gemini_contents(prior_turns: list[ChatMessage], user_payload: str) -> list[dict[str, object]]:
    contents: list[dict[str, object]] = []
    for msg in prior_turns[-6:]:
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
    timeout: float = 15.0,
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
                },
            )
            resp.raise_for_status()
            data = resp.json()
            return str(data["candidates"][0]["content"]["parts"][0]["text"])

        base = (base_url or "https://api.openai.com/v1").rstrip("/")
        msgs = [{"role": "system", "content": system_prompt}]
        for h in turns[-4:]:
            msgs.append({"role": h.role, "content": h.content})
        msgs.append({"role": "user", "content": user_payload})
        resp = await client.post(
            f"{base}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"model": model, "messages": msgs, "temperature": 0.1},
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

    system_prompt = (
        "You are a senior SOC L2/L3 incident responder assisting an on-duty analyst. "
        "Answer strictly based on the provided JSON triage context. "
        "Never invent IP addresses, hostnames, usernames, or MITRE technique IDs not present in the context. "
        "Reply in the same language as the user's question (Ukrainian or English), concise and actionable."
    )
    context_json = _build_grounding_context(analysis)
    user_payload = f"TRIAGE CONTEXT:\n{context_json}\n\nANALYST QUESTION:\n{question}"
    prior_turns = _extract_prior_turns(history, question)

    try:
        text = await _call_llm_text(
            mode=mode,
            system_prompt=system_prompt,
            user_payload=user_payload,
            api_key=api_key,
            model=model,
            base_url=base_url,
            prior_turns=prior_turns,
            timeout=15.0,
        )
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
