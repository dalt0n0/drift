# Changelog

All notable changes to Drift are documented here.  
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/); versioning follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

### Security
- Self-registration is refused unless `OPEN_REGISTRATION=true`, and can no longer choose a role
- Scope, exclusions, engagement dates and authorization are enforced before every tool starts
- Hard blocks apply to URLs, CIDRs, alternative IP spellings and the addresses hostnames resolve to
- Run parameters are checked against an allow-list for each tool; targets cannot be read as options
- Failed logins now count towards the lockout and appear in the audit log
- API keys work again, and expired keys are refused
- Rate limits are applied, and `X-Forwarded-For` is read only from trusted proxies
- A required password change is enforced by the server, and password rules apply everywhere
- The app refuses to start with the example secrets from `.env.example`
- People only see engagements they own or were added to. Leads and admins see all
- Authorization needs the stored letter, its signatory and a lead's confirmation, and can expire
- The API no longer has the Docker socket. The tools container has no secrets
- Client reports leave internal details out in every format; CSV exports escape formulas; PDF rendering cannot fetch URLs
- MFA cannot be set up again while it is on
- The UI's pages have a Content-Security-Policy and may not be framed. Before, only API answers had security headers. The policy of the API no longer allows any scripts
- `katana` no longer fills in and submits forms. It could do so before the authorization letter was confirmed

### Added
- Scan worker with a durable queue: runs survive restarts, and can be stopped, continued and repeated
- Live output with replay, stored raw output, and limits per engagement
- Assets; tools use what earlier ones discovered; import from Nmap, Burp and Nessus
- Findings: review queue, bulk changes, merging, assignees, remediation, retests
- Reports: saved text, preview, and versions approved by a lead that clients can download
- Scans can have several targets (`targets`), several goals and a gentle speed (`requests_per_second`)
- Failed tools can run again slower, or be left out, without repeating the others (`tools` and `requests_per_second` in `POST /runs/{id}/resume`)
- Vault for credentials, deleted when an engagement closes
- Sessions, API keys and MFA in the UI
- `python -m app.cli verify-audit`, `check-tools` and `openapi`

### Changed
- New look and layout. Each engagement has four stages (Setup, Scan, Review, Report) and opens at the one the work is in; a line at the bottom shows the running scan. Findings, assets and the vault are now called Review, Targets and Logins, and old links still work
- Scans record when each tool started and finished
- The Scan screen shows the tools on a timeline, with marks where new findings were saved, the output below and the chosen tool on the right. It says why a tool failed and what to do about it
- New scans are planned on a page of their own. The check beforehand uses the same rules as the scan, so it also names tools that cannot keep to the engagement's speed limit or have nothing to test. The scan starts without them
- `POST /engagements/{id}/runs/dry-run` says for each tool why it is `blocked`, and how fast it will be
- `nmap`, `naabu` and `nuclei` get more time when they are slowed down. Before, a limit of 10 requests a second made `naabu` run out of time on a single host
- Review shows hosts, findings and the open finding side by side, with the output of a running scan below. The last decision can be undone, and results appear each time a tool ends. Run `alembic upgrade head`
- `GET /engagements/{id}/findings` can filter by `host` and `run_id`, and counts findings per host
- **Action needed:** authorization has to be confirmed again for every engagement, because earlier confirmations have no letter
- **Action needed:** add viewers, testers and clients to the engagements they work on. They no longer see all of them
- **Action needed:** remove the `CELERY_*` settings and start the new `worker` service
- The API (8000) and the MinIO console (9001) are only reachable from the server itself. Use the UI's address, port 3000
- Unknown roles in the database become `viewer`
- The WebSocket address is `/ws/runs/{run_id}`, with the token as a subprotocol
- The UI was rebuilt. Each engagement and finding has its own address
- **Action needed for internal tests:** `ALLOW_RFC1918=true` is no longer enough. A lead must also allow private targets on each engagement. Run `alembic upgrade head`
- **Action needed:** the scope item `*.example.com` no longer covers `example.com` itself, only its subdomains. Engagements that relied on it need `example.com` as an item of its own, if the client allows testing it. Exclusions still cover both
- **Action needed behind a proxy:** set `TRUSTED_PROXIES` to your proxy's address
- A `url` scope item no longer authorizes the whole host. Add a `domain` or `ip` item for that
- Cancelling a run stops it before the next tool, and it stays cancelled
- Unknown run parameters, including `flags`, are rejected. `flags` never had any effect
- The documentation was checked against the code and rewritten. Setup, usage, tools and the API have their own pages in `docs/`, and `LICENSE` contains the full text of the AGPL

### Fixed
- Address ranges no longer go to tools that cannot take them, such as `smbmap` and `nikto`. These test the hosts found in the range. Tools that look up domain names no longer get addresses
- `ffuf`, `feroxbuster`, `gobuster` and `katana` notice when a site refuses requests because there are too many (429). Before, `ffuf` finished as if it had found nothing, and `gobuster` and `feroxbuster` listed every refused path as a page. `ffuf` now sends 10 requests at a time instead of 40, because it hid the refusals otherwise
- The API documentation at `/api/docs` stayed empty, because the security policy blocked it

### Removed
- `scripts/run-e2e.sh` with its tests and Compose files. It scanned `localhost`, which Drift always blocks
- Celery, and the `workers/` folder
- Placeholder vault screen, notifications and activity panel, which showed placeholder data

---

## [0.1.0] - 2026-04-21

### Added

#### Core platform
- FastAPI backend with async SQLAlchemy 2.x, PostgreSQL 16, Redis 7, Celery 5, MinIO object storage
- JWT + refresh-token auth, RBAC (admin / operator / viewer), API key support
- Hash-chained tamper-evident audit log with JSONL storage and configurable retention
- Rate limiting via slowapi; `X-Request-ID`, security headers middleware
- WebSocket real-time feed per engagement (JWT-authenticated, Redis pub/sub)

#### Engagements & scope
- Engagement lifecycle (draft → active → completed → archived)
- Scope items with per-target allow/deny rules; strict scope guard enforced on every plugin invocation
- Engagement runs with status tracking, stdout/stderr capture, artifact upload to MinIO

#### Plugin system
- Extensible plugin registry; plugins declare scope requirements and receive a sandboxed runner
- **Passive recon:** subfinder, assetfinder, dnsx, httpx, gau, waybackurls, theHarvester, Amass
- **Active recon:** nmap, masscan, naabu, RustScan, nikto, wapiti, ZAP baseline/full, testssl.sh, sslyze, gobuster, ffuf, feroxbuster, katana, nuclei
- **Network enumeration:** smbclient, smbmap, enum4linux-ng, NetExec (nxc), onesixtyone, ldap-utils
- Screenshot evidence capture via Playwright/Chromium; evidence stored in MinIO with SHA-256 digest

#### Findings & intelligence
- Finding model with severity (critical/high/medium/low/info), status, CVSS 3.1 base score
- CVE correlation against NVD; MITRE ATT&CK technique tagging
- Automated report generation (Markdown + JSON) with per-engagement artifact bundles

#### SBOM & supply-chain
- CycloneDX 1.5 and SPDX 2.3 SBOM generation from `importlib.metadata`; `/api/sbom` endpoint
- GitHub Actions CI: Syft SBOM, Grype CVE scan, cosign image signing (keyless, Sigstore), SLSA provenance via `slsa-github-generator`
- Dependabot for Python and Go dependency updates

#### Deployment
- Docker Compose stack: API, Celery worker, tools container (Kali-based), PostgreSQL, Redis, MinIO
- Helm chart (`deploy/helm/drift/`) with HPA (autoscaling/v2), PVC audit retention, CronJobs for audit integrity check and Nuclei template updates, cert-manager Ingress TLS, optional external secret support
- `scripts/setup.sh`: full out-of-box setup - auto-detects OS, installs Docker CE + Compose v2, generates secrets, runs migrations, creates admin user
- `scripts/update.sh`: pull latest images, migrate, restart

#### Documentation
- `README.md` - quickstart, env reference, API overview
- `ARCHITECTURE.md` - component diagram, data flow, security boundaries
- `THREAT_MODEL.md` - STRIDE analysis, mitigations, trust boundaries
- `SOC2_CONTROLS.md` - control mapping for CC6/CC7/CC8
- `SECURITY.md` - responsible disclosure policy
- `SBOM.md` - supply-chain transparency note
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `DISCLAIMER.md`

### Security

- `readOnlyRootFilesystem: true` on all Kubernetes containers; `emptyDir` for `/tmp`
- Kali base image apt bootstrap fixed: wipe mirror lists, bootstrap `ca-certificates` before enabling SSL peer verification, lock to `kali.download` with redirect blocking
- `libpcap-dev` + `gcc` added for CGO naabu/gopacket build

[0.1.0]: https://github.com/dalt0n0/drift/releases/tag/v0.1.0
[Unreleased]: https://github.com/dalt0n0/drift/compare/v0.1.0...HEAD
