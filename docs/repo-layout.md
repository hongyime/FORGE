# Repository layout

This document describes the intended working checkout. Read it before adding a
root-level path or build step so runtime data and reference corpus material do
not enter version control.

## Tracked product directories

| Path | Responsibility |
| --- | --- |
| `cmd/forge/` | Application entry point and wiring. |
| `server/` | HTTP API, authentication, management endpoints, and embedded UI. |
| `agent/` | LLM roles, prompts, compaction, deterministic rules, recipes, and tools. |
| `db/` | PostgreSQL schema, migrations, and persistence. |
| `web/` | Next.js frontend, message catalogs, and static-export pipeline. |
| `guard/`, `intercept/` | Safety boundary, approvals, interception, and audit records. |
| `evidence/`, `report/`, `llmrec/` | Finding evidence, rendered reports, and model-call records. |
| `traffic/` | Recording proxy, archive tree, and SQLite index. |
| `notify/` | Notification channels and delivery handling. |
| `skills/` | Runtime skills included in the image. |
| `detections/` | Sigma, Suricata, indicators, and triage material. |
| `docs/` | Design and integration documentation. |
| `scripts/` | Deterministic maintenance, reference, and documentation checks. |
| `sidequestion/` | Side-question service with context budgeting. |
| `internal/norma/` | Vendored internal agent SDK used by runtime code. |

Configuration and root scripts are tracked: `.env.example`,
`config.example.json`, `docker-compose.yml`, `Dockerfile`, `build-cloud.sh`,
`dev.sh`, `install.sh`, `update.sh`, `reset-password.sh`, `start.sh`,
`start-cloud.sh`, and `start.bat`.

## Local and ignored paths

The following paths are intentionally local and must not be committed:

| Path or pattern | Reason |
| --- | --- |
| `.env`, `config.json` | Operator configuration and secrets. |
| `data/`, `pgdata/`, `pg/` | Runtime captures, local database data, and local PostgreSQL binaries. |
| `dist/`, `web/node_modules/`, `web/.next/`, `web/out/` | Rebuildable artifacts. |
| `extract/` | Generated reference-corpus output; never a runtime build input. |
| `screenshots/`, `*.png`, `*.log`, `*.zip`, `*.exe` | Local evidence, logs, downloads, or binaries. |
| `.omo/`, `.playwright-mcp/` | Local agent and browser-automation state. |
| `references/` | Read-only research corpus; never edit, commit, package, index into the product, or distribute it. |

`references/` is deliberately isolated: builds, binaries, and tests do not
depend on it. Read it in place only under the repository reference policy.

## Windows and command conventions

Use a UTF-8 Windows console (`chcp 65001` or PowerShell
`[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`) when reading UTF-8
logs. `start.bat` configures UTF-8 for its own console.

Common commands are:

```sh
go build ./...
go test -p 1 ./...
cd web && npm ci && npm run check && npm run test
docker compose config
docker compose up -d --build
```

The PostgreSQL test suite needs a disposable database through `FORGE_PG_DSN`.
`docker compose config` requires `.env` with `POSTGRES_PASSWORD`; it renders the
merged configuration without starting services.

## Starting points

Start with `cmd/forge` for process wiring, `server/` for HTTP behavior,
`agent/` for model behavior, `db/` for persistence, and `web/` for the UI.
Review `AGENTS.md` and `.agents/STATE.md` before making changes. Runtime skills
live under `skills/`; reference corpus content remains only under `references/`.
