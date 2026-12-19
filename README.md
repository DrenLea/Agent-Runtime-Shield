# Agent Runtime Shield

Agent Runtime Shield is a static MVP for AI Agent security operations. It shows how a security team can discover Agent assets, inspect data boundaries, model attack paths, simulate DLP policy behavior, and replay runtime evidence.

## Current Scope

- Agent, tool, data access, and risk inventory
- Threat path visualization for sensitive data flows
- DLP policy editor with local validation
- Runtime decision simulation for block, redact, approve, and allow outcomes
- Event replay timeline and Markdown, JSON, and SARIF report export
- Offline mock data layer shaped for future `/api/v1` integration

## Run Locally

Open `index.html` directly, or serve the directory with any static server:

```powershell
python -m http.server 4173
```

Then visit `http://localhost:4173`.

To point the action adapter at a backend that implements the documented `/api/v1` routes, add its origin as `apiBase`, for example `http://localhost:8080/?apiBase=http%3A%2F%2Flocalhost%3A8080`. The API must allow the page origin through CORS. Without `apiBase`, the app stays in offline mock mode. Policy simulation and report downloads remain local; remote requests that fail are shown as errors and do not fall back to simulated success.

## Notes

This version does not enforce real runtime policy decisions. Inventory and dashboard data remain mock data; configured API requests currently cover reading the overview for the scan action, policy validation and publishing, and event replay.

Reports include the selected risk, policy metadata, validation diagnostics, decision preview, and runtime evidence. SARIF output is shaped for scanner and audit pipeline ingestion.

The current view and selected entities persist in the URL hash and browser local storage, so a refresh or shared hash link returns to the same console context. Policy draft text remains in the current page session.
