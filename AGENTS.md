# Project Instructions: KNESS SOC AI Incident Assistant

This repository implements an **AI Assistant for SOC Incident Investigation & Alert Correlation** (Partner: **KNESS**, Level: **I — Medium**).
Global rules in `~/.agents/AGENTS.md` apply, with these project-specific requirements taking precedence.

---

## 1. Mission & Performance Targets

- **Problem**: SOC L1/L2 analysts face thousands of alerts daily from WAF, EDR, Firewall, Active Directory, and VPN; >70% are false positives or duplicates ("alert fatigue").
- **Goal**: Ingest raw security logs over a time window, suppress noise, correlate true attack events into an **attack chain**, map each stage to **MITRE ATT&CK**, generate an **incident ticket draft** (summary, compromised hosts/accounts, containment & remediation steps), and provide an interactive **Web UI + Analyst Chatbot**.
- **Target KPIs**:
  - Primary triage latency: **< 60 seconds** (deterministic parsing/rule matching in milliseconds + single structured LLM synthesis pass or deterministic fallback).
  - High-precision **MITRE ATT&CK** mapping validated against `data/mitre/enterprise_index.json` (never invent technique IDs).

---

## 2. Architecture & Stack

- **Backend (`backend/`)**: Python 3.12+ managed by `uv`, FastAPI, Pydantic v2, pytest.
  - Deterministic log parsers (`Syslog`, `Windows Event Logs` XML/EVTX-JSON/CSV, `Auth logs` / SSH / AD / VPN).
  - Noise suppression & deduplication engine (burst collapsing, benign health-check/scanner filtering, confidence scoring).
  - Attack-chain correlation engine (temporal + entity graph linking `host`, `src_ip`, `dst_ip`, `user`, `process`) + MITRE ATT&CK Enterprise mapper verified against `data/mitre/enterprise_index.json`.
  - AI synthesis & SOC Analyst Chatbot (Gemini API / OpenAI-compatible / deterministic offline fallback so the app works even without an API key).
- **Frontend (`frontend/`)**: React + TypeScript + Vite + Tailwind CSS.
  - Interactive log upload / sample loader + time-window filter.
  - Attack Tree / Kill-Chain timeline visualization (`Initial Access → Execution → Privilege Escalation → Lateral Movement ...`) with priority badges and MITRE ATT&CK links.
  - Noise-reduction metrics panel (raw events vs. correlated incidents, % noise suppressed, triage duration).
  - Exportable Incident Ticket Draft (Markdown / JSON) + interactive Analyst Chatbot grounded in the loaded logs & correlated graph.

---

## 3. Non-Negotiable Engineering & Security Guardrails

1. **Zero Fabricated MITRE IDs or IOCs**: Every `Txxxx` / `Txxxx.xxx` technique ID and tactic returned by the system MUST exist in `data/mitre/enterprise_index.json`, and every IP, hostname, user, and timestamp in a ticket or chat answer MUST come directly from the ingested logs.
2. **Offline Resilience**: The full pipeline (ingest → noise filter → correlation → MITRE mapping → ticket draft → grounded Q&A) MUST work deterministically even if no external LLM API key is configured, and enrich with LLM reasoning when `GEMINI_API_KEY` or `OPENAI_API_KEY` is provided.
3. **TDD & Verification**: Write `pytest` tests for every parser, noise filter, correlator, MITRE validator, and API endpoint; verify frontend builds (`npm run build`) and E2E flows after edits.
4. **No UI Slop**: Follow `ui-ux-pro-max` and `frontend-design` — high-clarity SOC operations palette, crisp monospace log/IOC typography, high contrast (≥ 4.5:1), keyboard accessible, no generic purple gradients.
5. **Project Skill**: Read `.agents/skills/soc-incident-triage/SKILL.md` before modifying log parsers, correlation logic, or MITRE mapping.
