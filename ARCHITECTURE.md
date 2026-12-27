# Drift Architecture

## Component Overview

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
- **tools** holds the scanners and nothing else: no secrets, and no route to the other services.
- Output goes to the `run_events` table. The WebSocket reads it from there, so it can replay and any API process can serve it.

## From tool to report

1. A plugin builds a command from checked parameters and parses the output.
2. `services/results.py` turns that into assets and findings. A fingerprint recognises what is known already.
3. The next tool gets the discovered assets that are in scope. Scope, authorization and dates are checked again before each tool.
4. New findings have the status `suggested`. Only reviewed ones reach a report.
5. Approval stores the text, scope and findings as a version that never changes.

## Access

`core/access.py` decides who sees an engagement, for REST, WebSocket, reports and files alike. Leads and admins see all of them, everyone else those they own or were added to. Others are reported as not found.

## Security Architecture

### Authentication Flow
1. POST /api/auth/login → verify Argon2id hash → check MFA → issue JWT (15min) + refresh cookie (30d)
2. Refresh cookie: httpOnly, Secure (in production), SameSite=Strict, path=/api/auth
3. Refresh rotation: old token revoked on every /refresh call
4. API keys: drk_ prefix, SHA-256 stored, prefix shown in UI

### Audit Log Chain
Entries are written one at a time under a database lock and numbered (`seq`). Each stores a hash over the previous entry. Recomputing the hashes in order shows changes and gaps. It cannot show that the newest entries were cut off, or that someone with write access to the database rewrote the whole chain: compare with the JSONL copy, and ship that copy to another machine.

### Network Isolation
- PostgreSQL + Redis on internal Docker network (not reachable externally)
- Only the ui is published. The API and the MinIO console listen on 127.0.0.1
- The tools container has a network of its own. An egress firewall there is the only hard guarantee against a tool that leaves the scope by itself
