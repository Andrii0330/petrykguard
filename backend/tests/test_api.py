from fastapi.testclient import TestClient

from app.main import app
from app.models import ChatResponse


client = TestClient(app)


def test_health_and_samples_endpoints():
    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["mitre_techniques_loaded"] >= 700

    samples = client.get("/api/samples")
    assert samples.status_code == 200
    items = samples.json()["samples"]
    assert any(s["id"] == "kness_apt_scenario" for s in items)


def test_analyze_and_chat_end_to_end():
    sample_resp = client.get("/api/samples/kness_apt_scenario")
    assert sample_resp.status_code == 200
    raw_logs = sample_resp.json()["raw_logs"]

    analyze_resp = client.post("/api/analyze", json={"raw_logs": raw_logs})
    assert analyze_resp.status_code == 200
    analysis = analyze_resp.json()
    assert analysis["triage_duration_ms"] < 5000
    assert analysis["noise_stats"]["noise_reduction_pct"] >= 70.0
    assert len(analysis["incidents"]) == 2
    assert analysis["incidents"][0]["priority"] == "CRITICAL"

    chat_resp = client.post(
        "/api/chat",
        json={
            "question": "Які вузли скомпрометовані та які перші кроки локалізації?",
            "analysis": analysis,
        },
    )
    assert chat_resp.status_code == 200
    chat = chat_resp.json()
    assert "DC01.kness.local" in chat["answer"]
    assert "svc_backup" in chat["answer"]
    assert len(chat["referenced_techniques"]) >= 1


def test_chat_endpoint_includes_fallback_reason(monkeypatch):
    async def fallback_answer(question, analysis, history):
        return ChatResponse(
            answer="Відповідь сформовано офлайн.",
            mode="deterministic",
            fallback_reason="Gemini повернув HTTP 503; показано офлайн-відповідь.",
        )

    monkeypatch.setattr("app.main.answer_analyst_question", fallback_answer)
    response = client.post(
        "/api/chat",
        json={
            "question": "Що робити?",
            "analysis": {
                "analysis_id": "TRIAGE-TEST",
                "triage_duration_ms": 1,
                "llm_mode": "deterministic",
                "noise_stats": {
                    "raw_events": 0,
                    "parsed_events": 0,
                    "suppressed_events": 0,
                    "high_signal_events": 0,
                    "noise_reduction_pct": 0,
                },
                "incidents": [],
            },
        },
    )

    assert response.status_code == 200
    assert response.json()["mode"] == "deterministic"
    assert "HTTP 503" in response.json()["fallback_reason"]
