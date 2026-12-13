from __future__ import annotations

import os
import time
import uuid
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from app.correlator import analyze_events
from app.llm_advisor import answer_analyst_question, detect_llm_mode
from app.mitre import MitreCatalog
from app.models import AnalysisResponse, AnalyzeTextRequest, ChatRequest, ChatResponse
from app.parsers.common import parse_timestamp
from app.parsers.detector import parse_logs

REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(REPO_ROOT / ".env")

SAMPLES_DIR = REPO_ROOT / "data" / "samples"
MITRE_CATALOG = MitreCatalog.load_default()

app = FastAPI(
    title="KNESS SOC AI Incident Assistant",
    version="0.1.0",
    description="Alert correlation, noise suppression, MITRE ATT&CK mapping, and SOC triage assistant.",
)

cors_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _run_triage(
    raw_logs: str,
    start_time: datetime | None,
    end_time: datetime | None,
) -> AnalysisResponse:
    started = time.perf_counter()
    events, warnings = parse_logs(raw_logs, start_time=start_time, end_time=end_time)
    noise_stats, incidents = analyze_events(events, MITRE_CATALOG)
    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    return AnalysisResponse(
        analysis_id=f"TRIAGE-{uuid.uuid4().hex[:8].upper()}",
        triage_duration_ms=elapsed_ms,
        llm_mode=detect_llm_mode(),
        noise_stats=noise_stats,
        incidents=incidents,
        parse_warnings=warnings[:20],
        window_start=start_time,
        window_end=end_time,
    )


@app.get("/api/health")
def health() -> dict[str, object]:
    return {
        "status": "ok",
        "mitre_techniques_loaded": len(MITRE_CATALOG._techniques),
        "llm_mode": detect_llm_mode(),
    }


@app.get("/api/samples")
def list_samples() -> dict[str, list[dict[str, object]]]:
    samples: list[dict[str, object]] = []
    if SAMPLES_DIR.is_dir():
        for path in sorted(SAMPLES_DIR.glob("*.log")):
            line_count = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
            samples.append(
                {
                    "id": path.stem,
                    "filename": path.name,
                    "line_count": line_count,
                }
            )
    return {"samples": samples}


@app.get("/api/samples/{sample_id}")
def get_sample(sample_id: str) -> dict[str, str]:
    target = (SAMPLES_DIR / f"{sample_id}.log").resolve()
    if not target.is_relative_to(SAMPLES_DIR.resolve()) or not target.is_file():
        raise HTTPException(status_code=404, detail="Sample dataset not found")
    return {
        "id": sample_id,
        "raw_logs": target.read_text(encoding="utf-8", errors="replace"),
    }


@app.post("/api/analyze", response_model=AnalysisResponse)
def analyze_text(payload: AnalyzeTextRequest) -> AnalysisResponse:
    return _run_triage(payload.raw_logs, payload.start_time, payload.end_time)


@app.post("/api/analyze/upload", response_model=AnalysisResponse)
async def analyze_upload(
    file: UploadFile = File(...),
    start_time: str | None = Form(default=None),
    end_time: str | None = Form(default=None),
) -> AnalysisResponse:
    raw_bytes = await file.read()
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    parsed_start = parse_timestamp(start_time) if start_time else None
    parsed_end = parse_timestamp(end_time) if end_time else None
    return _run_triage(raw_text, parsed_start, parsed_end)


@app.post("/api/chat", response_model=ChatResponse)
async def chat_with_analyst(payload: ChatRequest) -> ChatResponse:
    return await answer_analyst_question(payload.question, payload.analysis, payload.history)
