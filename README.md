# Agent Runtime Shield

Agent Runtime Shield is a static MVP for AI Agent security operations. It shows how a security team can discover Agent assets, inspect data boundaries, model attack paths, simulate DLP policy behavior, and replay runtime evidence.

## Current Scope

- Agent, tool, data access, and risk inventory
- Threat path visualization for sensitive data flows
- DLP policy editor with local validation
- Runtime decision simulation for block, redact, approve, and allow outcomes
- Event replay timeline and Markdown report export
- Offline mock data layer shaped for future `/api/v1` integration

## Run Locally

Open `index.html` directly, or serve the directory with any static server:

```powershell
python -m http.server 4173
```

Then visit `http://localhost:4173`.

## Notes

This version does not connect to a backend or enforce real runtime policy decisions. All data, scans, policy checks, and reports are local simulations.
