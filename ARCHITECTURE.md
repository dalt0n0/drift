# Architecture

## Components

```
Browser ── HTTP(S), WebSocket ──▶ ui (nginx: React app, proxy)
                                   │
                                   ▼
                                  api (FastAPI) ──▶ redis (rate limits)
                                   │      │
                                   ▼      ▼
                            postgres    minio (tool output, letters)
                                   ▲      ▲
                                   │      │
                                  worker ─┘
                                   │ docker exec
                                   ▼
                                  tools (scanners) ──▶ targets
```

- **api** checks every request and only writes a run to the database. It cannot start tools.
- **worker** claims runs from PostgreSQL one at a time, under a database lock, so a run survives restarts of any service and is done by one worker only. A heartbeat returns the run of a dead worker to the queue. It continues after the last finished tool.
- **tools** holds the scanners and nothing else: no secrets, and a network of its own, away from the database, Redis and MinIO.
- **ui** serves the React app and passes `/api` and `/ws` on to the API. It is the only service that others can reach.
- **redis** only holds the counters for rate limits. If it is down, each API process counts for itself.
- Output goes to the `run_events` table. The WebSocket reads it from there, so it can replay and any API process can serve it.

## Technology

| Part | Built with |
|---|---|
| `clients/ts` | React 18, TypeScript, Vite, React Query. Types come from the API's OpenAPI file |
| `backend/app` | Python 3.11, FastAPI, SQLAlchemy 2 (async), Alembic |
| `deploy` | Docker Compose, a Kali-based tools image, MinIO built from source |
| Data | PostgreSQL 16, MinIO (tool output, letters, reports), Redis 7 |

Where to look in `backend/app`:

| Folder | Holds |
|---|---|
| `routers/` | The endpoints |
| `core/` | Access rules, scope checks, sign-in, encryption, audit log |
| `services/` | The scan engine, findings, imports, reports, storage |
| `plugins/` | One file for each tool: its command and how to read its output |
| `models/`, `schemas/` | Database tables, and what the API takes and returns |

## From tool to report

1. A plugin builds a command from checked parameters and parses the output.
2. `services/results.py` turns that into assets and findings. A fingerprint recognises what is known already.
3. The next tool gets the discovered assets that are in scope. Scope, authorization and dates are checked again before each tool.
4. New findings have the status `suggested`. Only reviewed ones reach a report.
5. Approval stores the text, scope and findings as a version that never changes.

## Access

`core/access.py` decides who sees an engagement, for REST, WebSocket, reports and files alike. Leads and admins see all of them, everyone else those they own or were added to. Others are reported as not found.

## Security

### Sign-in
1. `POST /api/auth/login` checks the password (Argon2id) and the one-time code, then returns a JWT that is valid for 15 minutes and sets a refresh cookie for 30 days.
2. The cookie is `HttpOnly`, `SameSite=Strict`, limited to `/api/auth`, and `Secure` in production.
3. Every refresh replaces the refresh token and revokes the old one. The database only has its SHA-256 hash.
4. API keys start with `drk_`. Only their hash is stored.

### Audit log
Entries are written one at a time under a database lock and numbered (`seq`). Each stores a hash over the previous entry. Recomputing the hashes in order shows changes and gaps. It cannot show that the newest entries were cut off, or that someone with write access to the database rewrote the whole chain: compare with the JSONL copy, and ship that copy to another machine.

### Networks
- PostgreSQL and Redis are only on an internal Docker network.
- Only the UI (port 3000) is open to others. The API (8000) and the MinIO console (9001) listen on 127.0.0.1.
- An egress firewall on the network of the tools container is the only hard guarantee against a tool that leaves the scope by itself.
