# NEX11 Auth

Central authentication service (FastAPI + JWT) shared by the NEX11 projects. It issues accounts and tokens, hosts the OAuth 2.1 authorization server, and exposes a remote MCP endpoint so AI clients can act on a user's data through scoped, auditable permissions.

## What it does

- **Accounts and JWT login** – shared user identity for [NexAlarm](https://github.com/yh11011/NexAlarm), [nex11-study](https://github.com/yh11011/nex11-study), [nex11-ai-manager](https://github.com/yh11011/nex11-ai-manager) and others (`main.py`, `jwt_utils.py`).
- **OAuth 2.1 authorization server** – PKCE (S256), one-hour resource-bound access tokens, rotating refresh tokens, revocation, discovery metadata (`oauth_routes.py`).
- **Remote MCP server** – official MCP SDK over stateless Streamable HTTP; scopes and entitlements checked on every operation (`mcp_remote.py`).
- **AI → device command delivery** – account-scoped device registration, immutable operation snapshots, per-device receipts, idempotency keys; a push message is only a sync hint, never proof of scheduling (`ai_delivery.py`).
- **Release metadata** – public update endpoint that filters out drafts and invalid assets (`app_updates.py`).
- **Per-resource isolation** – separate resources/scopes for alarms and study notes; service-to-service token introspection accepts loopback + short-lived signed proof only.

## Design notes

| Concern | Approach |
| --- | --- |
| AI permission boundary | Scoped tokens per resource; mutations are validated server-side and deduplicated by idempotency key |
| Data integrity | Serialized SQLite transactions; immutable snapshots; superseded operations never count as success |
| Backward compatibility | Additive migrations; legacy clients never receive data they cannot represent |
| Secrets | Keys, databases and env files are never committed (`.env.example` only) |

## Development

```sh
python -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env   # set your own secrets
.venv/bin/uvicorn main:app --port 615
.venv/bin/python -m pytest tests -q
```

Tests use an isolated database and mocked push delivery; they never touch production data.

## Docs

- [MCP.md](MCP.md) – MCP/OAuth design, deployment and validation details
- [PROJECT_MAP.md](PROJECT_MAP.md) – where to start for each feature
- [AGENTS.md](AGENTS.md) – working rules for AI coding agents on this repo

## AI-assisted development

Built with AI coding agents (Codex, Antigravity) under written engineering rules (`AGENTS.md`, `PROJECT_MAP.md`): the owner sets requirements, compatibility and security constraints; agents implement; changes are verified by isolated regression tests.
