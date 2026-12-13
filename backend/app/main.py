from __future__ import annotations

import os
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.correlator import DEFAULT_CORRELATION_WINDOW_MINUTES, analyze_events
from app.llm_advisor import (
    answer_analyst_question,
    detect_llm_mode,
    enrich_incidents_with_llm,
    test_llm_connection,
)
from app.mitre import MitreCatalog
from app.models import (
    AnalysisResponse,
    AnalyzeTextRequest,
    ChatRequest,
    ChatResponse,
    LlmConfigOverride,
    LlmTestResponse,
)
from app.parsers.common import parse_timestamp
from app.parsers.detector import parse_logs

REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(REPO_ROOT / ".env")

SAMPLES_DIR = REPO_ROOT / "data" / "samples"
SAMPLE_EXTENSIONS = (".log", ".csv", ".jsonl", ".xml", ".txt")
SCENARIO_METADATA: dict[str, dict[str, object]] = {
    "kness_scada_ransomware_crisis": {
        "order": 1,
        "title": "[P1/SCADA] КРИЗА BESS/SCADA: Прорив VPN -> Дамп LSASS -> Зупинка телеметрії та Ransomware",
        "description": "Реальна загроза енергооб'єкту: брутфорс VPN підрядника, Base64 PowerShell, дамп LSASS, перехід на шлюз SCADA-BESS01, видалення тіньових копій, зупинка сервісу телеметрії та шифрування конфігурацій інверторів.",
    },
    "kness_ad_kerberoast_exfil": {
        "order": 2,
        "title": "[P1/AD-EXFIL] КОМПРОМЕТАЦІЯ AD & ВИТІК 89 МБ: SQLi -> Kerberoasting -> Крадіжка проєктів СЕС",
        "description": "SQL-ін'єкція на вебпорталі інверторів, розвідка домену, Kerberoasting TGS-квитка MSSQL, створення тіньового Domain Admin, архівація креслень СЕС та ексфільтрація через DNS-тунель і rclone.",
    },
    "kness_dual_front_incident": {
        "order": 3,
        "title": "[DUAL-FRONT] ПОДВІЙНИЙ УДАР (2 ІНЦИДЕНТИ): Злам Linux-бастіону (OpenVPN) + LOLBin у фінвідділі",
        "description": "Дві одночасні реальні атаки серед >90% шуму: root-ескалація й викрадення PKI-ключів OpenVPN на bastion-kyiv01 та фішинговий mshta/certutil бекдор із закріпленням на ERP-DB01.",
    },
    "kness_apt_scenario": {
        "order": 4,
        "title": "[APT-CHAIN] APT-ВТОРГНЕННЯ: Brute-Force SSH -> Латеральний рух у домені -> Закріплення на DC01",
        "description": "Класичний багатоступеневий ланцюг проникнення через периметр із переходом на контролер домену.",
    },
    "kness_noise_storm": {
        "order": 5,
        "title": "[NOISE-97%] ШТОРМ АЛЕРТІВ: Прихована атака серед лавини WAF/Firewall сканерів",
        "description": "Перевірка відсіювання інформаційного шуму SOC (alert fatigue) без втрати реального інциденту.",
    },
    "kness_high_volume_2000": {
        "order": 6,
        "title": "[LOAD-2000] НАВАНТАЖЕННЯ 2000+ ПОДІЙ: Швидкісний SOC-тріаж великого потоку телеметрії (<1 с)",
        "description": "Стрес-тест продуктивності парсерів та графового корелятора на пакеті з 2000 змішаних логів.",
    },
}
MITRE_CATALOG = MitreCatalog.load_default()
DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB


def get_max_upload_bytes() -> int:
    raw = os.getenv("MAX_UPLOAD_BYTES")
    if raw and raw.isdigit():
        return max(1024, int(raw))
    return DEFAULT_MAX_UPLOAD_BYTES


app = FastAPI(
    title="KNESS SOC AI Incident Assistant",
    version="0.2.0",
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


class EnsureApiPrefixMiddleware:
    """Allow serverless rewrites (e.g. Vercel `/api/*`) to match `/api/...` routes reliably."""

    def __init__(self, inner_app: object) -> None:
        self.inner_app = inner_app

    async def __call__(self, scope: dict[str, object], receive: object, send: object) -> None:
        if scope.get("type") == "http" and os.getenv("SERVE_STATIC_FRONTEND") != "1":
            path = str(scope.get("path") or "")
            if path and not path.startswith(("/api/", "/docs", "/openapi.json", "/redoc")) and path != "/api":
                scope = dict(scope)
                scope["path"] = f"/api{path}" if path.startswith("/") else f"/api/{path}"
        await self.inner_app(scope, receive, send)  # type: ignore[operator]


app.add_middleware(EnsureApiPrefixMiddleware)


async def _run_triage(
    raw_logs: str,
    start_time: datetime | None,
    end_time: datetime | None,
    correlation_window_minutes: int = DEFAULT_CORRELATION_WINDOW_MINUTES,
    language: Literal["uk", "en"] = "uk",
    enrich_tickets_with_llm: bool = True,
    llm_config: LlmConfigOverride | None = None,
) -> AnalysisResponse:
    started = time.perf_counter()
    events, warnings = parse_logs(raw_logs, start_time=start_time, end_time=end_time)
    noise_stats, incidents = analyze_events(
        events,
        MITRE_CATALOG,
        correlation_window_minutes=correlation_window_minutes,
        language=language,
    )
    if enrich_tickets_with_llm and incidents:
        incidents = await enrich_incidents_with_llm(
            incidents,
            MITRE_CATALOG,
            language=language,
            llm_config=llm_config,
        )

    elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
    return AnalysisResponse(
        analysis_id=f"TRIAGE-{uuid.uuid4().hex[:8].upper()}",
        triage_duration_ms=elapsed_ms,
        llm_mode=detect_llm_mode(llm_config),
        noise_stats=noise_stats,
        incidents=incidents,
        parse_warnings=warnings[:20],
        window_start=start_time,
        window_end=end_time,
        correlation_window_minutes=correlation_window_minutes,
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
        candidates = [
            p for p in sorted(SAMPLES_DIR.iterdir())
            if p.is_file() and p.suffix.lower() in SAMPLE_EXTENSIONS
        ]
        candidates.sort(
            key=lambda p: (
                int(SCENARIO_METADATA.get(p.stem, {}).get("order", 99)),
                p.name,
            )
        )
        for path in candidates:
            line_count = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
            meta = SCENARIO_METADATA.get(path.stem, {})
            samples.append(
                {
                    "id": path.stem,
                    "filename": path.name,
                    "line_count": line_count,
                    "title": meta.get("title", path.name),
                    "description": meta.get("description", ""),
                }
            )
    return {"samples": samples}


@app.get("/api/samples/{sample_id}")
def get_sample(sample_id: str) -> dict[str, str]:
    base_dir = SAMPLES_DIR.resolve()
    target: Path | None = None
    for ext in SAMPLE_EXTENSIONS:
        candidate = (SAMPLES_DIR / f"{sample_id}{ext}").resolve()
        if candidate.is_relative_to(base_dir) and candidate.is_file():
            target = candidate
            break
    if target is None:
        raise HTTPException(status_code=404, detail="Sample dataset not found")
    return {
        "id": sample_id,
        "raw_logs": target.read_text(encoding="utf-8", errors="replace"),
    }


@app.post("/api/analyze", response_model=AnalysisResponse)
async def analyze_text(payload: AnalyzeTextRequest) -> AnalysisResponse:
    return await _run_triage(
        raw_logs=payload.raw_logs,
        start_time=payload.start_time,
        end_time=payload.end_time,
        correlation_window_minutes=payload.correlation_window_minutes,
        language=payload.language,
        enrich_tickets_with_llm=payload.enrich_tickets_with_llm,
        llm_config=payload.llm_config,
    )


@app.post("/api/analyze/upload", response_model=AnalysisResponse)
async def analyze_upload(
    file: UploadFile = File(...),
    start_time: str | None = Form(default=None),
    end_time: str | None = Form(default=None),
    correlation_window_minutes: int = Form(default=DEFAULT_CORRELATION_WINDOW_MINUTES),
    language: Literal["uk", "en"] = Form(default="uk"),
    enrich_tickets_with_llm: bool = Form(default=True),
    llm_provider: Literal["auto", "gemini", "openai", "deterministic"] = Form(default="auto"),
    llm_api_key: str | None = Form(default=None),
    llm_model: str | None = Form(default=None),
    llm_base_url: str | None = Form(default=None),
) -> AnalysisResponse:
    max_bytes = get_max_upload_bytes()
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded log file exceeds maximum size of {max_bytes} bytes",
        )
    if not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded log file is empty")

    raw_text = raw_bytes.decode("utf-8", errors="replace")
    parsed_start = parse_timestamp(start_time) if start_time else None
    parsed_end = parse_timestamp(end_time) if end_time else None
    clamped_window = min(1440, max(1, correlation_window_minutes))
    llm_config = LlmConfigOverride(
        provider=llm_provider,
        api_key=llm_api_key,
        model=llm_model,
        base_url=llm_base_url,
    )
    return await _run_triage(
        raw_logs=raw_text,
        start_time=parsed_start,
        end_time=parsed_end,
        correlation_window_minutes=clamped_window,
        language=language,
        enrich_tickets_with_llm=enrich_tickets_with_llm,
        llm_config=llm_config,
    )


@app.post("/api/ai/test", response_model=LlmTestResponse)
async def test_ai_settings(payload: LlmConfigOverride) -> LlmTestResponse:
    return await test_llm_connection(payload)


@app.post("/api/chat", response_model=ChatResponse)
async def chat_with_analyst(payload: ChatRequest) -> ChatResponse:
    if payload.llm_config is not None:
        return await answer_analyst_question(
            payload.question,
            payload.analysis,
            payload.history,
            llm_config=payload.llm_config,
        )
    return await answer_analyst_question(payload.question, payload.analysis, payload.history)


FRONTEND_DIST_DIR = REPO_ROOT / "frontend" / "dist"
if os.getenv("SERVE_STATIC_FRONTEND") == "1" and FRONTEND_DIST_DIR.is_dir():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not Found")
        candidate = (FRONTEND_DIST_DIR / full_path).resolve()
        if full_path and candidate.is_relative_to(FRONTEND_DIST_DIR.resolve()) and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST_DIR / "index.html")
