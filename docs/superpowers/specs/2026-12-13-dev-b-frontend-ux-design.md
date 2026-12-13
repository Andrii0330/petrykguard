# Dev B Frontend UX Design

## Intent

Improve the SOC demo's scenario selection, log ingestion, ticket handling, and
analyst chat without pretending that unsupported backend capabilities exist.

## Approved Scope

- Load scenario options from `GET /api/samples`; add `kness_noise_storm.log` and
  `kness_high_volume_2000.log`.
- Defer `kness_ransomware_lateral.log` until Dev A adds Kerberoasting detection.
- Add drag-and-drop while retaining the file picker. `.log`, `.txt`, `.json`,
  and `.xml` may be uploaded; selecting or dropping `.csv` shows an explicit
  unsupported-format message and does not send it to the API.
- Replace free-form time strings with `datetime-local` inputs and range
  presets. Convert the selected local times to UTC for the existing API filters.
- Add local execution checkboxes for containment steps and Markdown download;
  include checked state in copied/downloaded Markdown. Preserve JSON export.
- Render a safe Markdown subset in chat: bold, ordered/unordered lists, and
  inline code. Clear the chat and announce the change when `analysis_id` changes.
- Keep correlation-window and ticket-language controls, the attack graph, and
  the timeline out of this implementation until Dev A confirms the API contract.
- Do not add frontend dependencies or change backend code.

## Approaches

1. Implement all requested UI now and label backend-dependent features as
   pending. Rejected because it still risks presenting a partial ransomware
   chain or entity graph as complete.
2. Implement the independent Wave 1 features and defer backend-dependent
   features until Dev A confirms support. Selected because it delivers useful
   demo improvements without fabricating detection or correlation behavior.
3. Infer unsupported CSV, Kerberoasting, or IP-to-host relationships in the
   frontend. Rejected because the existing API does not provide those facts.

## Constraints

- Use the existing React, TypeScript, Tailwind, Vite, and API helpers.
- Keep an accessible file-picker alternative to drag-and-drop.
- Surface fetch, upload, parsing, and validation failures instead of silently
  ignoring them.
- Do not claim CSV parsing, Kerberoasting detection, exact entity edges,
  configurable correlation windows, or ticket-language selection before the
  corresponding backend support exists.

## Out of Scope

The ransomware/Kerberoasting sample, CSV parsing, `correlation_window_minutes`,
ticket language, SVG entity graph, and attack timeline are deferred to a
follow-up after backend/API synchronization with Dev A.
