# Drift

> **Authorized penetration testing engagements only.**
> Using this tool against systems you do not have written permission to test is illegal.
> See [DISCLAIMER.md](DISCLAIMER.md).

Open-source, web-based automated penetration testing platform. Drift wraps best-in-class open-source security tools (Nmap, Nuclei, Subfinder, ffuf and others) behind a web UI: engagements with an enforced scope and authorization, scans with live output, a review queue for findings, signed reports and a tamper-evident audit log.

**Status:** early. The API, the worker and the UI are tested together, but with the scanners replaced by recorded or invented output. Try every tool against a target of your own before you rely on it: `docker compose … exec worker python -m app.cli check-tools` lists the ones that are missing.

---

## Table of Contents

- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Quick Start](#quick-start)
- [Environment File Reference](#environment-file-reference)
- [First-Run Setup](#first-run-setup)
- [Development Mode](#development-mode)
- [Running Tests](#running-tests)
- [Roles & Access Control](#roles--access-control)
- [Engagement Workflow](#engagement-workflow)
- [Modules](#modules)
- [API](#api)
- [WebSocket](#websocket)
- [Production Hardening](#production-hardening)

---

## Architecture

| Layer | Technology |
|-------|-----------|
| Frontend | React 18, TypeScript and Vite, served by nginx |
| Backend | FastAPI + Python 3.11, async SQLAlchemy 2.x |
| Scan worker | A separate service that takes runs from PostgreSQL. The only one that can start tools |
| Database | PostgreSQL 16: all records, the scan queue and live output |
| Rate limits | Redis 7 |
| Object storage | MinIO (S3-compatible) -- tool output and authorization letters |
| Auth | JWT (15 min) + rotating refresh tokens, TOTP MFA, API keys, RBAC |
| Audit log | Hash-chained, tamper-evident, SOC 2 aligned |
| Tools container | Kali-based Docker image with all security tools pre-installed |

---

## Prerequisites

- **Docker** 24+ and **Docker Compose** v2 (`docker compose`)
- **Git**
- A Linux/macOS host or WSL2 on Windows for production

---

## Quick Start

### 1. Clone

```bash
git clone https://github.com/dalt0n0/drift.git
cd drift
```

### 2. Automated setup (recommended)

```bash
bash scripts/setup.sh
```

This will:
- Generate all required secrets
- Write a `.env` file
- Build and start all services
- Run database migrations
- Create an admin user (password printed once)

### 3. Manual setup

```bash
cp .env.example .env
# Fill in all CHANGE_ME values (see Environment File Reference below)

# Always include --env-file when using -f
DC="docker compose -f deploy/docker-compose.yml --env-file .env"

$DC build
$DC up -d db redis minio
$DC run --rm api alembic upgrade head
$DC up -d
```

### 4. Verify

```bash
curl http://localhost:8000/api/health
# {"status":"ok","version":"0.1.0"}
```

Open `http://<host>:3000` and sign in as `admin`.

Log in:

```bash
curl -s -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<password>"}' | python3 -m json.tool
```

---

## Environment File Reference

Copy `.env.example` to `.env`. Every variable is described below.

**Generate secrets:**

```bash
# SECRET_KEY (32-byte hex)
openssl rand -hex 32

# JWT_SECRET (64-byte hex)
openssl rand -hex 64

# POSTGRES_PASSWORD / REDIS_PASSWORD / MINIO_ROOT_PASSWORD
openssl rand -base64 32

# VAULT_MASTER_KEY (32-byte urlsafe-base64)
python3 -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

### App

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SECRET_KEY` | Yes | -- | 32-byte hex string. Used for misc signing. |
| `JWT_SECRET` | Yes | -- | 64-byte hex string. Signs JWT access tokens. |
| `ENVIRONMENT` | | `development` | Set to `production` to enable HSTS and disable debug endpoints. |
| `DEBUG` | | `false` | `true` enables Swagger UI at `/api/docs`. Never true in production. |
| `ALLOWED_ORIGINS` | | `http://localhost:3000` | Comma-separated CORS origins. |
| `OPEN_REGISTRATION` | | `false` | `true` allows self-registration with the lowest role (`client_readonly`). Keep false in production. |
| `TRUSTED_PROXIES` | | `172.16.0.0/12` (Compose) | IPs or CIDRs of reverse proxies allowed to set `X-Forwarded-For`. Used for rate limits and audit entries. |

### Engagement & Scope

| Variable | Default | Description |
|----------|---------|-------------|
| `ALLOW_RFC1918` | `false` | Set `true` so that a lead can allow private targets on individual engagements. **Off by default.** Both settings are needed. |
| `ENABLE_CLOUD_MODULES` | `false` | Set `true` to enable cloud security assessment plugins (Prowler, ScoutSuite, CloudSploit). Requires cloud credentials configured separately. |

### Database

| Variable | Required | Description |
|----------|----------|-------------|
| `DATABASE_URL` | Yes | `postgresql+asyncpg://drift:<password>@db:5432/drift` -- must match `POSTGRES_PASSWORD`. |
| `POSTGRES_PASSWORD` | Yes | PostgreSQL password for the `drift` user. |

### Redis

| Variable | Required | Description |
|----------|----------|-------------|
| `REDIS_URL` | Yes | `redis://:<password>@redis:6379/0` -- must match `REDIS_PASSWORD`. |
| `REDIS_PASSWORD` | Yes | Redis auth password. |

### MinIO (Object Storage)

| Variable | Default | Description |
|----------|---------|-------------|
| `MINIO_ENDPOINT` | `minio:9000` | MinIO host:port (internal Docker hostname). |
| `MINIO_ROOT_USER` | `drift` | MinIO admin username. |
| `MINIO_ROOT_PASSWORD` | **required** | MinIO admin password. |
| `MINIO_BUCKET_ARTIFACTS` | `artifacts` | Bucket for scan evidence and tool output. |
| `MINIO_BUCKET_REPORTS` | `reports` | Not used: reports are generated on request. |
| `MINIO_BUCKET_AUDIT` | `audit-archive` | Not used yet. |
| `MINIO_SECURE` | `false` | Set `true` if MinIO is behind TLS. |

### Encryption

| Variable | Required | Description |
|----------|----------|-------------|
| `VAULT_MASTER_KEY` | Yes | 32-byte urlsafe-base64 key for AES-256-GCM field encryption (MFA secrets, vault, passwords given to scans). Back it up: without it they cannot be read. |

### Audit Log

| Variable | Default | Description |
|----------|---------|-------------|
| `AUDIT_LOG_PATH` | `/var/drift/audit/audit.jsonl` | Local JSONL mirror of the audit log. |
| `AUDIT_RETENTION_DAYS` | `365` | Not used yet: entries are never deleted. |

### Scan worker

| Variable | Default | Description |
|----------|---------|-------------|
| `WORKER_CONCURRENCY` | `2` | Runs that one worker handles at the same time. Each engagement also has its own limit. |
| `ENRICH_CVES` | `true` | Look up CVEs at NVD, FIRST and CISA. Only the CVE number is sent. |

---

## First-Run Setup

### Services started

| Service | Internal port | Exposed | Description |
|---------|--------------|---------|-------------|
| `ui` (nginx) | 80 | 3000 | Web UI; passes `/api` and `/ws` on to the API |
| `api` (FastAPI) | 8000 | 127.0.0.1:8000 | REST API + WebSocket |
| `worker` | -- | -- | Runs scans. Has the Docker socket, serves no requests |
| `db` (PostgreSQL 16) | 5432 | -- | Primary database |
| `redis` (Redis 7) | 6379 | -- | Rate limit counters |
| `minio` (object storage) | 9000 | -- | Artifact/report storage |
| `minio` console | 9001 | 127.0.0.1:9001 | MinIO web console |
| `tools` (Kali-based) | -- | -- | Security tools container |

### Stop / restart

```bash
DC="docker compose -f deploy/docker-compose.yml --env-file .env"

# Stop (preserves data)
$DC down

# Stop and wipe all data
$DC down -v

# Restart
$DC up -d
```

### Update after code changes

```bash
bash scripts/update.sh
```

Or manually:

```bash
DC="docker compose -f deploy/docker-compose.yml --env-file .env"
git pull && $DC build && $DC run --rm api alembic upgrade head && $DC up -d
```

### View logs

```bash
DC="docker compose -f deploy/docker-compose.yml --env-file .env"
$DC logs -f          # all services
$DC logs -f api      # API only
$DC logs -f worker   # scans
```

### MinIO console

On the server itself, open `http://localhost:9001` (or use an SSH tunnel) and log in with `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD`.

---

## Development Mode

Enables hot-reload, Swagger UI, and open registration:

```bash
docker compose \
  -f deploy/docker-compose.yml \
  -f deploy/docker-compose.dev.yml \
  --env-file .env \
  up
```

- Swagger UI: `http://localhost:8000/api/docs`
- ReDoc: `http://localhost:8000/api/redoc`
- OpenAPI JSON: `http://localhost:8000/api/openapi.json`

---

## Running Tests

The tests need an empty PostgreSQL database with `test` in its name. **Everything in it is deleted.**

```bash
export TEST_DATABASE_URL=postgresql+asyncpg://user:password@localhost:5432/drift_test  # pragma: allowlist secret

cd backend
pip install -r requirements-dev.txt
pytest tests/

cd ../clients/ts
npm ci
npm run lint && npm test
npx playwright install chromium
npm run e2e     # browser tests against the real API and worker
```

Scanners are never started. To check real ones, see `scripts/run-e2e.sh`.

---

## Roles & Access Control

| Role | Description |
|------|-------------|
| `admin` | Full access -- user management, audit log, all endpoints |
| `lead` | Every engagement; confirms authorization letters, allows private targets, signs reports |
| `tester` | Own engagements and those they were added to: scope, scans, findings, vault, reports |
| `viewer` | Reads the engagements they were added to |
| `client_readonly` | Downloads signed client reports of the engagements they were added to |

Role hierarchy: `admin > lead > tester > viewer > client_readonly`

Users cannot elevate their own role. All role changes are audit-logged.

---

## Engagement Workflow

1. **Create an engagement** with its client and dates
2. **Add the scope**: domains, wildcards, addresses, ranges and URLs. Put `!` in front of what must never be tested
3. **Upload the authorization letter** with who signed it and until when it is valid. A lead confirms it. Until then only passive tools run
4. **Add the team**, and the client if they should get the reports
5. **Start a scan**: pick a goal or tools. The dialog shows the exact order and why a scan would be refused
6. **Watch it live.** Tools also test what earlier ones discovered, as long as it is in scope. A stopped or failed scan continues from the last finished tool
7. **Review findings.** What tools report is a suggestion until a person accepts it. Results from Nmap, Burp and Nessus can be imported
8. **Retest** a finding with the same tool after the client fixed it
9. **Write and approve the report.** It contains reviewed findings only. A lead's approval freezes a version, which clients can then download

Completing or archiving an engagement deletes its stored credentials.

### Scope hard-blocks (enforced in all phases, cannot be overridden)

The following are always blocked regardless of scope items:

| Category | Blocked ranges |
|----------|---------------|
| RFC-1918 private | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |
| Loopback | `127.0.0.0/8`, `::1/128` |
| Link-local | `169.254.0.0/16`, `fe80::/10` |
| CGNAT | `100.64.0.0/10` |
| Cloud metadata | `169.254.169.254/32`, `fd00:ec2::254/128` |
| TLDs | `.gov`, `.mil` |
| Cloud metadata domains | `metadata.google.internal`, `metadata.azure.com` |

To test private ranges (for example, an authorized internal pentest), set `ALLOW_RFC1918=true` in `.env`, then have a lead or admin tick **Allow private addresses** when editing that engagement.

How scope is applied:

- Every target is checked when a run is requested and again just before each tool starts. Hard blocks also apply to the addresses a hostname resolves to.
- A `domain` item covers its subdomains. A `url` item covers only that URL and the paths below it, not the whole host.
- Exclusions always win. A CIDR that contains an excluded address is refused as a whole.
- Runs are refused before the engagement's start date and after its end date.
- Not covered: a tool resolves the hostname again itself, and may follow links or redirects. Use an egress firewall on the tools container if you need a hard guarantee.

---

## Modules

Drift ships 33 built-in plugins, of which some are marked experimental in the app: their output format has not been checked against a recorded run. `GET /api/modules` lists them all.

### Passive Recon (safe mode allowed)

| Plugin | Tool | Description |
|--------|------|-------------|
| `subfinder` | Subfinder 2.6.6 | Subdomain discovery via passive sources |
| `amass` | Amass 4.x | Subdomain + ASN enumeration |
| `assetfinder` | Assetfinder | Related domain/subdomain discovery |
| `dnsx` | dnsx | DNS resolution and validation |
| `httpx` | httpx | HTTP probing -- alive hosts, status codes, tech fingerprint |
| `waybackurls` | Waybackurls | URL discovery from Wayback Machine |
| `gau` | gau | URL discovery from various archives |
| `theharvester` | theHarvester | Email, subdomain, name harvesting from public sources |
| `sherlock` | Sherlock | Username enumeration across social platforms |
| `katana` | Katana | JS-aware web crawler for endpoint discovery |
| `sslyze` | sslyze | TLS/SSL configuration analysis |
| `testssl` | testssl.sh | Comprehensive TLS/SSL testing |

### Active Recon (requires authorization confirmation)

| Plugin | Tool | Description |
|--------|------|-------------|
| `nmap` | Nmap | Port scanning with service/version detection (`-sV -sC`) |
| `masscan` | Masscan | Fast port discovery at high speed |
| `naabu` | Naabu | Fast port scanner from ProjectDiscovery |
| `rustscan` | RustScan | Ultra-fast port scanner |

### Web Testing (requires authorization confirmation)

| Plugin | Tool | Description |
|--------|------|-------------|
| `nuclei` | Nuclei 3.x | Template-based vulnerability scanner (community templates) |
| `zap` | OWASP ZAP 2.14 | Passive + active web application scanner |
| `ffuf` | ffuf | Fast web fuzzer for directory/parameter discovery |
| `feroxbuster` | Feroxbuster | Recursive content/directory discovery |
| `gobuster` | Gobuster | Directory/DNS/vhost brute-forcer |
| `wapiti` | Wapiti | Web application vulnerability scanner |
| `nikto` | Nikto | Web server misconfiguration scanner |

### Network Testing (requires authorization confirmation)

| Plugin | Tool | Description |
|--------|------|-------------|
| `enum4linux-ng` | enum4linux-ng | SMB/RPC/LDAP enumeration |
| `netexec` | NetExec (nxc) | SMB/WinRM/LDAP/SSH network exec framework |
| `smbmap` | smbmap | SMB share enumeration and access testing |
| `ldapsearch` | ldapsearch | LDAP directory enumeration |
| `onesixtyone` | onesixtyone | SNMP community string brute-forcer |

### Cloud Security (PLANNED - opt-in via `ENABLE_CLOUD_MODULES=true`)

| Plugin | Tool | Description |
|--------|------|-------------|
| `prowler` | Prowler 4.x | AWS/Azure/GCP security posture assessment *(PLANNED)* |
| `scoutsuite` | ScoutSuite | Multi-cloud security auditing *(PLANNED)* |
| `cloudsploit` | CloudSploit | Cloud infrastructure misconfiguration scanner *(PLANNED)* |

---

## API

Base URL: `http://localhost:8000/api`

### Authentication

**JWT Bearer:**
```
Authorization: Bearer <access_token>
```

**API key:**
```
Authorization: Bearer drk_<key>
```

All endpoints, their parameters and answers are described at `/api/docs` when `DEBUG=true`, and in [`clients/ts/openapi.json`](clients/ts/openapi.json). The role each one needs is listed, and tested, in [`backend/tests/test_access.py`](backend/tests/test_access.py).

---

## WebSocket

`ws://<host>/ws/runs/{run_id}?after=0` sends a run's output from the beginning and then follows it until it ends. Offer two subprotocols, `drift` and a JWT access token, so that the token stays out of URLs and logs:

```js
new WebSocket(url, ['drift', accessToken])
```

```json
{"type": "events", "events": [{"id": 41, "step": "nuclei", "kind": "output", "text": "...", "created_at": "..."}]}
{"type": "run", "run": {"id": "...", "status": "running", "checkpoint": {}}}
```

`kind` is `output`, `status` or `error`. To reconnect, pass the last `id` as `after`.

---

## Production Hardening

```bash
# .env settings for production
ENVIRONMENT=production
DEBUG=false
OPEN_REGISTRATION=false
ALLOWED_ORIGINS=https://yourdomain.com
```

Checklist before go-live:

- [ ] All `CHANGE_ME` values replaced with strong generated secrets
- [ ] `ENVIRONMENT=production` (enables HSTS, disables docs)
- [ ] `DEBUG=false`
- [ ] `ALLOWED_ORIGINS` set to your actual domain only
- [ ] A reverse proxy with a valid TLS certificate in front of the `ui` service. In production mode browsers only keep the session over HTTPS
- [ ] Firewall: only ports 80/443 open externally
- [ ] Backups of the PostgreSQL and MinIO volumes, and of `VAULT_MASTER_KEY`
- [ ] `ALLOW_RFC1918=false` unless explicitly needed for internal testing

Security controls active in all environments:

- Argon2id password hashing (64 MB RAM, 3 iterations, 4 lanes)
- 5-failure brute-force lockout per username per 15 minutes
- Rate limits per client address: 10 logins and 20 run requests a minute, 300 requests a minute per endpoint
- Rotating refresh tokens (httpOnly, Secure, SameSite=Strict)
- AES-256-GCM encryption of MFA secrets, stored credentials and passwords given to scans
- Hash-chained audit log -- checked daily by the worker, and on demand on the audit screen or with `python -m app.cli verify-audit`
- `X-Frame-Options: DENY`, CSP, `X-Content-Type-Options` on all responses
- Scope hard-blocks enforced before any tool execution

---

## License

[AGPLv3](LICENSE) -- if you run a modified version as a network service, you must publish your source.
