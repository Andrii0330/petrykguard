import json
import httpx
import pytest

from app import llm_advisor
from app.correlator import analyze_events
from app.mitre import MitreCatalog
from app.models import AnalysisResponse, ChatMessage, LlmConfigOverride, NoiseStats
from app.parsers.detector import parse_logs


def _analysis() -> AnalysisResponse:
    return AnalysisResponse(
        analysis_id="TRIAGE-TEST",
        triage_duration_ms=1,
        llm_mode="deterministic",
        noise_stats=NoiseStats(
            raw_events=0,
            parsed_events=0,
            suppressed_events=0,
            high_signal_events=0,
            noise_reduction_pct=0.0,
        ),
    )


def _mock_provider(monkeypatch, response: httpx.Response) -> None:
    async_client = httpx.AsyncClient
    transport = httpx.MockTransport(lambda _: response)
    monkeypatch.setattr(
        llm_advisor.httpx,
        "AsyncClient",
        lambda **kwargs: async_client(transport=transport, **kwargs),
    )


@pytest.mark.asyncio
async def test_chat_reports_provider_that_generated_the_answer(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    _mock_provider(
        monkeypatch,
        httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "Перевірте вузол."}]}}]},
        ),
    )

    response = await llm_advisor.answer_analyst_question("Що робити?", _analysis(), [])

    assert response.mode == "gemini"
    assert response.answer == "Перевірте вузол."
    assert response.fallback_reason is None


@pytest.mark.asyncio
async def test_provider_http_error_is_visible_without_exposing_response_body(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    _mock_provider(
        monkeypatch,
        httpx.Response(503, json={"error": {"message": "sensitive provider details"}}),
    )

    response = await llm_advisor.answer_analyst_question("Що робити?", _analysis(), [])

    assert response.mode == "deterministic"
    assert response.fallback_reason is not None
    assert "503" in response.fallback_reason
    assert "sensitive provider details" not in response.fallback_reason


@pytest.mark.asyncio
async def test_gemini_chat_forwards_prior_history_without_duplicating_current_question(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    captured_requests: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "Ізолюйте DC01."}]}}]},
        )

    async_client = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        llm_advisor.httpx,
        "AsyncClient",
        lambda **kwargs: async_client(transport=transport, **kwargs),
    )

    history = [
        ChatMessage(role="user", content="Який інцидент найкритичніший?"),
        ChatMessage(role="assistant", content="INC-001 має рівень CRITICAL."),
        ChatMessage(role="user", content="Який наступний крок?"),
    ]
    resp = await llm_advisor.answer_analyst_question("Який наступний крок?", _analysis(), history)
    assert resp.mode == "gemini"
    assert len(captured_requests) == 1
    contents = captured_requests[0]["contents"]
    assert len(contents) == 3
    assert contents[0]["role"] == "user"
    assert "найкритичніший" in contents[0]["parts"][0]["text"]
    assert contents[1]["role"] == "model"
    assert "INC-001" in contents[1]["parts"][0]["text"]
    assert contents[2]["role"] == "user"
    assert contents[2]["parts"][0]["text"].count("Який наступний крок?") == 1


@pytest.mark.asyncio
async def test_ticket_enrichment_accepts_grounded_output_and_rejects_hallucinations(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    catalog = MitreCatalog.load_default()
    events, _ = parse_logs(
        "\n".join([
            '{"TimeCreated":"2026-12-12T10:00:00Z","Computer":"DC01.kness.local","EventID":4624,"LogonType":10,"TargetUserName":"svc_backup","IpAddress":"91.214.124.88"}',
            '{"TimeCreated":"2026-12-12T10:01:00Z","Computer":"DC01.kness.local","EventID":1102,"SubjectUserName":"svc_backup"}',
        ])
    )
    _, incidents = analyze_events(events, catalog)
    assert len(incidents) == 1

    # 1) Grounded response -> accepted
    grounded_payload = json.dumps({
        "executive_summary": "Зафіксовано RDP-вхід з 91.214.124.88 під svc_backup на DC01.kness.local та очищення журналу (T1070).",
        "containment_steps": [
            "Заблокувати 91.214.124.88 на периметрі.",
            "Ізолювати DC01.kness.local та скинути облікові дані svc_backup.",
        ],
    })
    _mock_provider(
        monkeypatch,
        httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": grounded_payload}]}}]}),
    )
    enriched = await llm_advisor.enrich_incidents_with_llm(incidents, catalog, language="uk")
    assert enriched[0].ticket_draft.enriched_by_llm is True
    assert "Зафіксовано RDP-вхід" in enriched[0].ticket_draft.executive_summary

    # 2) Hallucinated IP or fake MITRE ID -> rejected, keeps deterministic ticket
    hallucinated_payload = json.dumps({
        "executive_summary": "Атака з вигаданого IP 203.0.113.250 через T9999.",
        "containment_steps": ["Заблокувати 203.0.113.250."],
    })
    _mock_provider(
        monkeypatch,
        httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": hallucinated_payload}]}}]}),
    )
    rejected = await llm_advisor.enrich_incidents_with_llm(incidents, catalog, language="uk")
    assert rejected[0].ticket_draft.enriched_by_llm is False
    assert "203.0.113.250" not in rejected[0].ticket_draft.markdown
    assert "T9999" not in rejected[0].ticket_draft.markdown


@pytest.mark.asyncio
async def test_ui_llm_override_and_connection_test(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    _mock_provider(
        monkeypatch,
        httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]}),
    )

    override = LlmConfigOverride(
        provider="openai",
        api_key="sk-ui-session-key",
        model="gpt-4o-mini",
        base_url="https://api.openai.com/v1",
    )
    test_res = await llm_advisor.test_llm_connection(override)
    assert test_res.ok is True
    assert test_res.mode == "openai"

    chat_res = await llm_advisor.answer_analyst_question("Що робити?", _analysis(), [], llm_config=override)
    assert chat_res.mode == "openai"
    assert chat_res.answer == "OK"

    # Explicit deterministic override disables server key
    monkeypatch.setenv("GEMINI_API_KEY", "server-key")
    off_res = await llm_advisor.answer_analyst_question(
        "Що робити?",
        _analysis(),
        [],
        llm_config=LlmConfigOverride(provider="deterministic"),
    )
    assert off_res.mode == "deterministic"


@pytest.mark.asyncio
async def test_commander_actions_and_payload_decoding_offline_and_llm(monkeypatch):
    from pathlib import Path

    sample_path = Path(__file__).resolve().parents[2] / "data" / "samples" / "kness_scada_ransomware_crisis.log"
    catalog = MitreCatalog.load_default()
    events, _ = parse_logs(sample_path.read_text(encoding="utf-8"))
    noise_stats, incidents = analyze_events(events, catalog)
    analysis = AnalysisResponse(
        analysis_id="TRIAGE-CMD01",
        triage_duration_ms=12,
        llm_mode="deterministic",
        noise_stats=noise_stats,
        incidents=incidents,
    )

    # 1) Offline payload decoding
    decode_resp = await llm_advisor.answer_analyst_question(
        "Декодуй пейлоад з логів і покажи хронологію",
        analysis,
        [],
        llm_config=LlmConfigOverride(provider="deterministic"),
    )
    assert "bess_stage2.ps1" in decode_resp.answer

    # 2) Offline Commander auto-containment actions
    act_resp = await llm_advisor.answer_analyst_question(
        "Виконай повну авто-локалізацію та підвищ пріоритет до CRITICAL",
        analysis,
        [],
        llm_config=LlmConfigOverride(provider="deterministic"),
    )
    action_types = {a.action_type for a in act_resp.actions}
    assert {"isolate_hosts", "block_ips", "disable_users", "add_containment_steps", "set_priority"} <= action_types

    # 3) LLM <soc_actions> grounding check: strips fake MITRE IDs and rejects ungrounded IPs
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    llm_reply = (
        "Виконую блокування `185.220.101.42` за технікою T9999.\n"
        '<soc_actions>[{"action_type":"block_ips","targets":["185.220.101.42","203.0.113.99"],"label":"Блок IOC"}]</soc_actions>'
    )
    _mock_provider(
        monkeypatch,
        httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": llm_reply}]}}]}),
    )
    llm_resp = await llm_advisor.answer_analyst_question("Заблокуй атакуючий IP", analysis, [])
    assert "<soc_actions>" not in llm_resp.answer
    assert "T9999" not in llm_resp.answer
    block_act = next(a for a in llm_resp.actions if a.action_type == "block_ips")
    assert block_act.targets == ["185.220.101.42"]
