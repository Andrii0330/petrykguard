# KNESS SOC AI Incident Assistant — Design Spec

**Date:** 2026-12-12
**Partner:** KNESS (Level I — Medium)
**Goal:** Build an AI-assisted SOC triage web application and chatbot that ingests raw logs (`Syslog`, `Windows Event Logs`, `Auth logs`) over a selected time window, suppresses >70% alert fatigue noise, correlates real threat signals into a MITRE ATT&CK attack chain in **<60 seconds**, generates an actionable incident ticket draft, and supports grounded analyst Q&A.

---

## 1. Approaches Considered

1. **Pure LLM Prompt-Stuffing (Rejected):** Sending thousands of raw log lines directly to an LLM is slow (>1 min), expensive, hits context limits, fails offline without an API key, and hallucinates MITRE IDs.
2. **Pure Static Regex SIEM (Rejected):** Fast and offline, but lacks natural-language incident summarization, contextual remediation steps, and interactive analyst chat.
3. **Hybrid Deterministic Engine + Grounded AI Synthesis (Selected):**
   - **Stage 1 (<100ms):** Deterministic multi-format parser normalizes `Syslog`, `Windows Event Logs` (JSON/XML/CSV), and `Auth logs` into canonical `NormalizedEvent` records.
   - **Stage 2 (<100ms):** Noise suppression & burst deduplication engine filters benign chatter (health checks, routine DNS/NTP, isolated port-scan drops, repeated identical auth probes) and computes noise-reduction telemetry (`raw_count`, `suppressed_count`, `noise_reduction_pct`).
   - **Stage 3 (<200ms):** Entity-temporal graph correlator links high-signal events sharing `src_ip`, `user`, `host`, or `dst_ip` within a sliding window, scores severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), maps each stage to verified MITRE ATT&CK techniques in `data/mitre/enterprise_index.json`, and produces a structured attack tree + incident ticket draft.
   - **Stage 4 (Optional <5s LLM enrichment / Instant Offline Fallback):** If `GEMINI_API_KEY` or `OPENAI_API_KEY` is configured, enriches the ticket narrative and powers the grounded SOC Analyst Chatbot; otherwise uses deterministic template synthesis grounded strictly in the correlated graph and MITRE index.

---

## 2. Core Components

### Backend (`backend/app/`)
- `models.py`: Pydantic v2 schemas (`NormalizedEvent`, `NoiseStats`, `AttackNode`, `IncidentChain`, `TicketDraft`, `AnalysisResponse`, `ChatRequest`, `ChatResponse`).
- `mitre.py`: Loads `data/mitre/enterprise_index.json` (15 tactics, 706 techniques) and validates/enriches technique IDs, tactic order, descriptions, and official URLs.
- `parsers/`:
  - `syslog_parser.py`: RFC 3164/5424 + Firewall/WAF/VPN key-value logs.
  - `auth_parser.py`: Linux `auth.log` / SSH / `sudo` / VPN auth events.
  - `windows_parser.py`: Windows Security & Sysmon JSON/XML/CSV Event Logs (`4624`, `4625`, `4672`, `4688`, `4698`, `4720`, `4728`, `4732`, `1102`, `7045`).
  - `detector.py`: Auto-detects format per file/line and parses mixed multi-source batches, applying optional `start_time` / `end_time` window filtering.
- `correlator.py`: Noise suppression, entity-graph clustering, kill-chain ordering, priority scoring, and MITRE mapping.
- `ticket_generator.py`: Generates Markdown + structured JSON incident ticket drafts (summary, compromised nodes/accounts, MITRE stages, ordered admin containment steps).
- `llm_advisor.py`: Grounded analyst chatbot & optional LLM enrichment (Gemini / OpenAI-compatible / deterministic offline responder).
- `main.py`: FastAPI REST API (`/api/health`, `/api/samples`, `/api/analyze`, `/api/chat`).

### Frontend (`frontend/src/`)
- **Design System (`ui-ux-pro-max`):** High-clarity operational dark/slate SOC console (`Fira Sans` + `Fira Code`, ≥4.5:1 contrast, crisp semantic severity colors: Critical `#EF4444`, High `#F59E0B`, Medium `#3B82F6`, Suppressed/Clean `#10B981`, no generic purple gradients or emoji icons — Lucide SVG icons only).
- **Views & Panels:**
  1. **Log Ingestion & Time-Window Bar:** Drag-and-drop / file upload / paste raw logs or one-click load realistic KNESS SOC multi-source scenario (`data/samples/`), plus start/end time filter.
  2. **Triage KPI Strip:** Raw Events, Noise Suppressed (%), Active Incidents, Triage Time (ms).
  3. **Interactive Attack Tree:** Visual kill-chain stages (`Initial Access → Execution → Privilege Escalation → Lateral Movement`) with MITRE badges, timestamps, pivot entities, and expandable raw evidence lines.
  4. **Incident Ticket Draft Drawer/Panel:** Compromised hosts/users/IPs, ordered containment steps, one-click Copy Markdown & Download JSON.
  5. **SOC Analyst Chatbot:** Context-aware Q&A grounded in the active analysis (`"Why is this CRITICAL?"`, `"Which hosts are compromised?"`, `"Give containment commands for DC01"`).

---

## 3. Verification & Constraints

- Every MITRE ATT&CK `Txxxx` ID returned must exist in `data/mitre/enterprise_index.json`.
- End-to-end analysis latency on realistic 1,000+ log batches must stay well under 60 seconds (target <2s locally).
- `pytest` unit + integration suite must pass 100%, and `npm run build` must succeed with zero TypeScript errors.
