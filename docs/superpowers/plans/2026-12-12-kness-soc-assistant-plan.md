# KNESS SOC AI Incident Assistant Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a working SOC incident triage web app + chatbot that ingests Syslog, Windows Event Logs, and Auth logs over a time window, suppresses >70% alert fatigue noise, correlates real attacks into MITRE ATT&CK kill-chain trees in <60s, drafts incident tickets, and answers analyst questions.

**Architecture:** FastAPI Python backend (`uv`) performs fast deterministic multi-format parsing, noise suppression, entity-temporal graph correlation, and verified MITRE ATT&CK Enterprise lookup (`data/mitre/enterprise_index.json`), optionally enriched by Gemini/OpenAI with a full offline deterministic fallback. React + TypeScript + Vite + Tailwind frontend renders the log uploader, KPI strip, interactive kill-chain attack tree, ticket exporter, and grounded analyst chat.

**Tech Stack:** Python 3.12, FastAPI, Pydantic v2, pytest, httpx, uv; React 19, TypeScript, Vite, Tailwind CSS v4, Lucide icons.

**Spec:** `docs/superpowers/specs/2026-12-12-kness-soc-assistant-design.md`

## Global Constraints

- Every MITRE ATT&CK technique ID emitted must be verified against `data/mitre/enterprise_index.json` (never fabricate `Txxxx` IDs).
- End-to-end log triage latency on 1,000+ raw events must complete in `< 60` seconds (target `< 2s` locally).
- All IOCs (IPs, hosts, users, timestamps, raw log excerpts) in incident tickets and chat responses must trace directly to ingested log events.
- Full pipeline and chatbot must work offline with zero external LLM API keys configured, and enhance seamlessly when `GEMINI_API_KEY` or `OPENAI_API_KEY` is present.

## Review Focus

- Malformed, mixed-encoding, or empty log lines inside multi-source batches must be skipped safely with parse diagnostics rather than crashing ingestion.
- Windows Event Logs arriving in XML, EVTX-exported JSON, or single-line JSONL must all normalize identically into `NormalizedEvent`.
- Time-window filtering (`start_time` / `end_time`) with mixed timezone formats (`Z`, `+02:00`, naive syslog timestamps) must normalize to UTC cleanly without `TypeError`.
- High-volume benign scanner bursts (e.g., 500+ WAF 403 / firewall drops with no auth/execution follow-up) must be suppressed so noise reduction exceeds 70% without hiding a genuine multi-stage attack from the same or different IP.
- Analyst chatbot requests when no LLM key is set or when the external API errors/times out must fall back cleanly to grounded deterministic analysis instead of returning 500.

---

### Task 1: Core Schemas & Verified MITRE ATT&CK Loader

**Files:**
- Create: `backend/app/__init__.py`
- Create: `backend/app/models.py`
- Create: `backend/app/mitre.py`
- Test: `backend/tests/test_mitre.py`

**Interfaces:**
- Produces:
  - `NormalizedEvent`, `NoiseStats`, `AttackNode`, `IncidentChain`, `TicketDraft`, `AnalysisResponse`, `ChatRequest`, `ChatResponse` in `app.models`
  - `MitreCatalog` with `get_technique(tech_id: str) -> dict | None`, `tactic_order(tactic: str) -> int`, `validate_technique(tech_id: str) -> MitreMatch` in `app.mitre`

- [ ] **Step 1: Write failing test for MITRE catalog verification** — assert `T1110`, `T1078`, `T1059.001`, `T1021.002` resolve from `enterprise_index.json` and an unknown ID `T9999` raises/returns `None`.
- [ ] **Step 2: Run `uv run pytest tests/test_mitre.py -v` to confirm failure**
- [ ] **Step 3: Implement `backend/app/models.py` and `backend/app/mitre.py`**
- [ ] **Step 4: Run `uv run pytest tests/test_mitre.py -v` to confirm pass**
- [ ] **Step 5: Commit**

---

### Task 2: Multi-Format Log Parsers (Syslog, Auth, Windows Event Logs) + Time-Window Filter

**Files:**
- Create: `backend/app/parsers/__init__.py`
- Create: `backend/app/parsers/syslog_parser.py`
- Create: `backend/app/parsers/auth_parser.py`
- Create: `backend/app/parsers/windows_parser.py`
- Create: `backend/app/parsers/detector.py`
- Test: `backend/tests/test_parsers.py`

**Interfaces:**
- Consumes: `NormalizedEvent` (`app.models`)
- Produces: `parse_logs(raw_text: str, start_time: datetime | None = None, end_time: datetime | None = None) -> tuple[list[NormalizedEvent], list[str]]`

- [ ] **Step 1: Write failing tests covering Syslog, Auth (`Failed password`, `Accepted`, `sudo`), Windows JSON/XML (`4625`, `4624`, `4688`, `4698`, `1102`), malformed lines, and mixed timezone window filtering.**
- [ ] **Step 2: Run `uv run pytest tests/test_parsers.py -v` to confirm failure**
- [ ] **Step 3: Implement parsers and auto-detector**
- [ ] **Step 4: Run `uv run pytest tests/test_parsers.py -v` to confirm pass**
- [ ] **Step 5: Commit**

---

### Task 3: Noise Suppression, Entity-Temporal Correlation & Ticket Generator

**Files:**
- Create: `backend/app/correlator.py`
- Create: `backend/app/ticket_generator.py`
- Create: `data/samples/kness_apt_scenario.log` (realistic 300+ line mixed batch: >75% benign firewall/WAF/health-check noise + real multi-stage attack: VPN brute force -> valid login -> PowerShell encoded execution -> privilege escalation -> SMB lateral movement -> scheduled task persistence)
- Test: `backend/tests/test_correlator.py`

**Interfaces:**
- Consumes: `NormalizedEvent`, `MitreCatalog`
- Produces:
  - `analyze_events(events: list[NormalizedEvent], catalog: MitreCatalog) -> AnalysisResult`
  - `build_ticket_draft(incident: IncidentChain) -> TicketDraft`

- [ ] **Step 1: Write failing tests verifying >70% noise reduction on noisy mixed batch, multi-stage MITRE kill-chain correlation, verified technique IDs, priority scoring, and non-empty incident ticket draft with compromised hosts/users and containment commands.**
- [ ] **Step 2: Run `uv run pytest tests/test_correlator.py -v` to confirm failure**
- [ ] **Step 3: Implement `correlator.py`, `ticket_generator.py`, and realistic sample dataset `data/samples/kness_apt_scenario.log`**
- [ ] **Step 4: Run `uv run pytest tests/test_correlator.py -v` to confirm pass**
- [ ] **Step 5: Commit**

---

### Task 4: Grounded AI Advisor & FastAPI REST API

**Files:**
- Create: `backend/app/llm_advisor.py`
- Create: `backend/app/main.py`
- Test: `backend/tests/test_api.py`

**Interfaces:**
- Consumes: `detector.parse_logs`, `correlator.analyze_events`, `ticket_generator.build_ticket_draft`, `MitreCatalog`
- Produces: FastAPI endpoints `/api/health`, `/api/samples`, `/api/analyze`, `/api/chat`

- [ ] **Step 1: Write failing API integration tests using `TestClient` covering `/api/health`, `/api/samples`, `/api/analyze` (file & raw text, time window, <1s latency), and `/api/chat` (grounded offline fallback).**
- [ ] **Step 2: Run `uv run pytest tests/test_api.py -v` to confirm failure**
- [ ] **Step 3: Implement `llm_advisor.py` and `main.py`**
- [ ] **Step 4: Run full `uv run pytest -v` to confirm all backend tests pass**
- [ ] **Step 5: Commit**

---

### Task 5: SOC Operations Web UI + Attack Tree + Ticket Exporter + Chatbot

**Files:**
- Modify: `frontend/index.html` (Fira Sans & Fira Code fonts, title)
- Modify: `frontend/src/index.css` (Tailwind v4 + SOC operational theme tokens)
- Create: `frontend/src/types/soc.ts`
- Create: `frontend/src/api/socClient.ts`
- Create: `frontend/src/components/LogIngestPanel.tsx`
- Create: `frontend/src/components/KpiStrip.tsx`
- Create: `frontend/src/components/AttackTree.tsx`
- Create: `frontend/src/components/TicketDraftPanel.tsx`
- Create: `frontend/src/components/AnalystChat.tsx`
- Modify: `frontend/src/App.tsx`

- [ ] **Step 1: Configure typography (`Fira Sans` / `Fira Code`), Tailwind theme tokens, and TypeScript interfaces matching backend schemas.**
- [ ] **Step 2: Implement API client (`frontend/src/api/socClient.ts`) and Vite proxy (`/api` -> `http://127.0.0.1:8000`) in `frontend/vite.config.ts`.**
- [ ] **Step 3: Implement `LogIngestPanel`, `KpiStrip`, `AttackTree`, `TicketDraftPanel`, `AnalystChat`, and `App.tsx` with full keyboard accessibility, responsive layout, Lucide SVG icons, and noise/triage telemetry.**
- [ ] **Step 4: Run `npm run build` and TypeScript type-check (`npx tsc --noEmit`) to verify zero build/type errors.**
- [ ] **Step 5: Commit and verify end-to-end against live backend + Playwright/browser check if available.**
