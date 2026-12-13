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


def test_upload_endpoint_csv_and_size_limits(monkeypatch):
    csv_bytes = (
        "TimeCreated,EventID,Computer,TargetUserName,IpAddress,LogonType,CommandLine\n"
        "2026-12-12T10:00:00Z,4624,APP-01.kness.local,svc_ops,91.214.124.88,10,\n"
        "2026-12-12T10:01:00Z,4688,APP-01.kness.local,svc_ops,91.214.124.88,,powershell.exe -enc SQBFAFgA\n"
    ).encode("utf-8")

    ok_resp = client.post(
        "/api/analyze/upload",
        files={"file": ("events.csv", csv_bytes, "text/csv")},
        data={"correlation_window_minutes": "45", "language": "en", "enrich_tickets_with_llm": "false"},
    )
    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["correlation_window_minutes"] == 45
    assert len(body["incidents"]) == 1
    assert body["incidents"][0]["ticket_draft"]["language"] == "en"

    # Empty upload -> 400
    empty_resp = client.post(
        "/api/analyze/upload",
        files={"file": ("empty.log", b"   \n", "text/plain")},
    )
    assert empty_resp.status_code == 400

    # Oversized upload -> 413
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "1024")
    too_big = b"A" * 1500
    big_resp = client.post(
        "/api/analyze/upload",
        files={"file": ("huge.log", too_big, "text/plain")},
    )
    assert big_resp.status_code == 413


def test_ai_test_endpoint_offline_and_missing_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    off = client.post("/api/ai/test", json={"provider": "deterministic"})
    assert off.status_code == 200
    assert off.json()["ok"] is True
    assert off.json()["mode"] == "deterministic"

    missing = client.post("/api/ai/test", json={"provider": "gemini"})
    assert missing.status_code == 200
    assert missing.json()["ok"] is False
    assert "API-ключ" in missing.json()["message"]


def test_vercel_serverless_entrypoint():
    import importlib.util
    from pathlib import Path
    from fastapi import FastAPI

    api_file = Path(__file__).resolve().parents[2] / "api" / "index.py"
    spec = importlib.util.spec_from_file_location("vercel_api_index", api_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert isinstance(mod.app, FastAPI)
    vercel_client = TestClient(mod.app)
    assert vercel_client.get("/api/health").status_code == 200
    assert vercel_client.get("/health").status_code == 200
    samples = vercel_client.get("/api/samples").json()["samples"]
    assert len(samples) >= 6
