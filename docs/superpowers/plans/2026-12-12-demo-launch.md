# Local Demo Launch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and run the KNESS SOC AI Incident Assistant locally with one command for a demo.

**Architecture:** Keep the existing React/Vite frontend and FastAPI backend. A root shell script prepares dependencies, builds the frontend, starts the backend, and runs Vite preview with `/api` proxied to FastAPI.

**Tech Stack:** Bash, Node.js/npm, Vite, Python 3.12+, uv, FastAPI.

**Spec:** `docs/superpowers/specs/2026-12-12-demo-launch-design.md`

## Global Constraints

- The demo is intended for this machine; it will bind to localhost rather than expose services to the network.
- No LLM API key is required; the backend's existing offline mode remains the default.
- Reuse dependencies already declared by the frontend and backend.
- Keep the source project and its existing Git remote unchanged.

## Review Focus

- Missing frontend dependencies or an unavailable package registry: install only when needed and propagate install errors.
- Missing Python 3.12: use uv's managed interpreter from `backend/.python-version`; fail visibly if it cannot be obtained.
- Backend startup failure or API readiness timeout: stop the launcher and report the failure instead of leaving the UI running without an API.
- A port already in use: fail rather than silently selecting a different URL.
- Ctrl+C or normal exit: stop the backend child process.

---

### Task 1: Add a one-command local demo launcher

**Files:**
- Create: `run-demo.sh`
- Test: `tests/test_demo_launcher.py`
- Modify: `frontend/vite.config.ts`
- Modify: `README.md`

**Interfaces:**
- `./run-demo.sh` is the documented entry point.
- The frontend is served on `http://127.0.0.1:4173`.
- The FastAPI backend is served on `http://127.0.0.1:8000`; frontend `/api` requests proxy there.

- [x] **Step 1: Establish baseline checks**

Run: `npm ci && npm run build` in `frontend/`.
Expected: dependencies install and TypeScript/Vite production build succeeds.

Run: `uv run --python 3.12 pytest` from `backend/`.
Expected: all existing backend tests pass.

- [x] **Step 2: Configure the preview API proxy**

In `frontend/vite.config.ts`, share the existing `/api` proxy target (`http://127.0.0.1:8000`) with the Vite preview server.

- [x] **Step 3: Implement `run-demo.sh`**

The script must check for `uv`, `npm`, and `curl`; run `npm ci` only if `frontend/node_modules` is absent; build the frontend; start uvicorn using the Python version pinned by `backend/.python-version`; wait a bounded time for `/api/health`; then run Vite preview with a strict port. Bind both servers to `127.0.0.1`. Install a trap that stops the backend when the script exits or receives Ctrl+C. Propagate startup, build, and dependency errors.

- [x] **Step 4: Document the demo command**

Update the root README with the prerequisites, `./run-demo.sh`, the frontend URL, API health URL, and the fact that no API key is needed for offline demo mode.

- [x] **Step 5: Validate the complete demo path**

Run: `bash -n run-demo.sh`.
Expected: no shell syntax errors.

Run: `./run-demo.sh`, then `curl --fail http://127.0.0.1:4173/` and `curl --fail http://127.0.0.1:4173/api/health`.
Expected: the built frontend HTML is served and the proxied API returns health JSON.

Stop the launcher with Ctrl+C and confirm it exits without leaving the backend running.

Run: `uv run --python 3.12 pytest ../tests/test_demo_launcher.py` from `backend/`.
Expected: UI/API smoke check, occupied backend port failure, and Ctrl+C cleanup all pass.

Run: `npm run build` in `frontend/` and `uv run --python 3.12 pytest` from `backend/`.
Expected: the frontend build and all backend tests pass.
