# Dev B Frontend UX Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Improve the SOC demo's sample selection, supported log ingestion, incident ticket workflow, and analyst chat while deferring backend-dependent features.

**Architecture:** Keep the existing React/Vite frontend and API contract. Add two supported log fixtures, make the ingestion controls use the existing samples and time-filter APIs, and keep ticket/chat interaction state in the frontend.

**Tech Stack:** React, TypeScript, Tailwind CSS, Vite; existing FastAPI endpoints for sample loading and analysis.

**Spec:** [2026-12-13-dev-b-frontend-ux-design.md](../specs/2026-12-13-dev-b-frontend-ux-design.md)

## Global Constraints

- Keep changes in `frontend/src/*` and `data/samples/*` for product code and sample data.
- Do not add frontend dependencies or modify backend code.
- `.log`, `.txt`, `.json`, and `.xml` uploads use the existing analysis API; `.csv` must be rejected with an explicit message and not uploaded.
- Time controls use local `datetime-local` values and send UTC timestamps to existing filters.
- Defer `kness_ransomware_lateral.log`, graph/timeline, correlation-window configuration, and ticket-language configuration until Dev A confirms backend support.
- Preserve the file picker as an accessible alternative to drag-and-drop.

## Review Focus

- **Empty or failed sample listing:** show a useful error/empty state and keep manual log entry available; cover in the ingestion browser check.
- **Unsupported `.csv` file:** show a clear message and make no upload request; cover in the ingestion browser check.
- **Invalid or reversed time range:** prevent analysis and identify the range problem; cover in the time-filter browser check.
- **Chat response containing HTML-like text:** render it as text, never executable markup; cover in the chat browser check.
- **Analysis changes while a chat request is pending:** do not append an answer from the previous analysis; cover in the context-reset browser check.

---

### Task 1: Add supported demo datasets

**Files:**
- Create: `data/samples/kness_noise_storm.log`
- Create: `data/samples/kness_high_volume_2000.log`

**Interfaces:**
- Consumes: Existing Syslog, Auth, and Windows JSON formats accepted by `parse_logs`.
- Produces: Two `.log` files discovered automatically by `GET /api/samples`.

- [ ] **Step 1: Create the noise-storm fixture**

  Include at least 250 benign WAF/firewall events recognized by the current
  suppression rules and one correlated attack with at least five high-signal
  events. Keep all timestamps deterministic and within the current correlation
  window.

- [ ] **Step 2: Create the high-volume fixture**

  Include at least 2,000 valid events, predominantly routine/suppressible
  records, plus a small correlated attack. Use deterministic timestamps and
  parser-supported event shapes.

- [ ] **Step 3: Validate both files through the existing API**

  Run a short Python smoke script from `backend/` that loads each file through
  `TestClient(app).post("/api/analyze", ...)`. Assert the noise-storm response
  has `noise_reduction_pct > 95`, exactly one incident, and no parse warnings.
  Assert the high-volume response has at least 2,000 raw events, no parse
  warnings, and `triage_duration_ms < 60000`.

---

### Task 2: Improve scenario and log ingestion

**Files:**
- Modify: `frontend/src/components/LogIngestPanel.tsx`
- Modify: `frontend/src/App.tsx`

**Interfaces:**
- Consumes: Existing `fetchSamples(): Promise<SampleInfo[]>`,
  `fetchSampleContent(id): Promise<string>`, and the existing analyze/upload
  functions.
- Produces: A sample selector that loads the selected sample, drop and file
  picker ingestion for supported extensions, visible CSV rejection, and
  validated time presets that populate current start/end filters.

- [ ] **Step 1: Load and display available samples**

  Fetch `GET /api/samples` when the ingest panel mounts. Show loading, empty,
  and error states; keep paste/upload controls usable if listing fails. Replace
  the hardcoded KNESS sample action with a labeled selector populated from
  `SampleInfo.filename` and `SampleInfo.line_count`.

- [ ] **Step 2: Add drag-and-drop with a file-picker alternative**

  Support `.log`, `.txt`, `.json`, and `.xml` through the existing upload
  callback. Permit `.csv` to be selected/dropped only so the UI can explain
  that CSV parsing is pending; do not call the upload API for it. Reject other
  extensions with a visible message.

- [ ] **Step 3: Add local datetime inputs and presets**

  Add `datetime-local` controls and presets for the last 1, 6, and 24 hours,
  plus clearing the range. Convert chosen local values to UTC ISO timestamps
  when invoking existing analysis functions. Prevent submission when both
  bounds exist and the start is later than the end.

- [ ] **Step 4: Verify ingestion behavior in the browser**

  Check loading a listed sample, an empty/failing listing, a valid dropped
  file, the file-picker alternative, CSV rejection without an API request, and
  each time preset including reversed-range validation.

---

### Task 3: Add ticket execution and Markdown export

**Files:**
- Modify: `frontend/src/components/TicketDraftPanel.tsx`

**Interfaces:**
- Consumes: `IncidentChain.ticket_draft.containment_steps` and existing JSON and
  clipboard actions.
- Produces: Accessible local checkboxes and `.md` download/copy reflecting
  checked steps; JSON export remains unchanged.

- [ ] **Step 1: Add checklist state**

  Render a labeled checkbox for each containment step. Keep checked state
  local to the ticket and reset it when `ticket.ticket_id` changes.

- [ ] **Step 2: Add Markdown export with execution state**

  Add a `Download .md` button. Generate copied/downloaded Markdown from the
  existing ticket text while representing containment actions as `- [ ]` or
  `- [x]`; keep the JSON download payload unchanged.

- [ ] **Step 3: Verify ticket controls in the browser**

  Check toggling steps, changing tickets, clipboard content, downloaded `.md`
  checkbox state, and unchanged JSON export.

---

### Task 4: Render chat Markdown and reset on analysis changes

**Files:**
- Modify: `frontend/src/components/AnalystChat.tsx`
- Create: `frontend/src/components/ChatMarkdown.tsx`

**Interfaces:**
- Consumes: `AnalysisResponse.analysis_id` and assistant message text.
- Produces: A safe renderer for bold, ordered/unordered lists, and inline code;
  the chat history is cleared and a status is announced when the analysis ID
  changes.

- [ ] **Step 1: Add a safe Markdown renderer**

  Render only the approved Markdown subset as React elements. Do not use
  `dangerouslySetInnerHTML`; render unsupported HTML-like input as plain text.

- [ ] **Step 2: Reset chat state when the analysis changes**

  Track the active `analysis_id`, clear messages, response metadata, pending
  errors, and input when it changes, and announce the context change. Prevent
  an in-flight answer for the previous analysis from being appended afterward.

- [ ] **Step 3: Verify Markdown and context changes in the browser**

  Check bold, both list styles, inline code, HTML-like text safety, reset on a
  new analysis, and that a stale response cannot appear in the new chat.

---

### Task 5: Run final validation

**Files:**
- Verify: all files listed above.

- [ ] **Step 1: Run frontend build and lint**

  Run `cd frontend && npm run build && npm run lint`.
  Expected: TypeScript/Vite build completes and oxlint reports no errors.

- [ ] **Step 2: Run the backend regression suite**

  Run `cd backend && uv run pytest -q`.
  Expected: all existing backend tests pass.

- [ ] **Step 3: Re-run both sample API checks and the browser smoke checks**

  Confirm the fixture thresholds from Task 1 and the ingestion, ticket, and chat
  interactions from Tasks 2–4.
