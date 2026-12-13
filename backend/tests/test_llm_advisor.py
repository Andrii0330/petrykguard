import httpx
import pytest

from app import llm_advisor
from app.models import AnalysisResponse, NoiseStats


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
