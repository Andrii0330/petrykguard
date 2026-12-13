# Demo Launch Design

## Intent

Make the KNESS SOC AI Incident Assistant straightforward to build and run locally for a live demo, without requiring external AI credentials or Docker.

## Goals

- Provide one command that prepares dependencies when missing, builds the frontend, starts the FastAPI backend, and serves the built UI.
- Keep the API reachable through the frontend's same-origin `/api` path.
- Stop the backend when the demo process exits.
- Document the prerequisites and local URL.

## Non-goals

- Containerization, cloud deployment, or changes to application behavior.
- Replacing the existing React/Vite and FastAPI stack.

## Approaches

1. **Two terminal commands:** smallest change, but requires users to coordinate two servers manually.
2. **One local demo script (selected):** build the existing Vite app, start FastAPI and Vite preview together, and proxy `/api` to FastAPI. This makes the compiled frontend runnable while preserving the existing application architecture.
3. **Docker Compose:** could package both services, but adds infrastructure and Docker is not installed in the current environment.

## Design

Add a root `run-demo.sh` entry point and document it in the root README. The script will use `uv` with the backend's pinned Python version, install frontend dependencies with `npm ci` only when absent, run the existing frontend build, start the API, and serve the production bundle locally. Vite preview will proxy `/api` requests to the API. No LLM API key is required; the backend's existing offline mode remains the default.

## Constraints and builder calls

- Keep the source project and its existing Git remote unchanged.
- Reuse dependencies already declared by the frontend and backend.
- The builder should run the backend tests and frontend build, then verify the demo UI and API endpoints are reachable.
- The demo is intended for this machine; it will bind to localhost rather than expose services to the network.
