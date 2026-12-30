# Threat model

## Scope
This document covers Drift itself, not the systems that are tested with it. **Open** marks what is not solved.

## Trust Boundaries
1. Browser ↔ your reverse proxy (TLS) ↔ Nginx
2. Nginx ↔ FastAPI (Docker internal network)
3. FastAPI ↔ PostgreSQL (Docker internal network, password auth)
4. FastAPI ↔ Redis and MinIO (Docker network, password auth)
5. Worker ↔ PostgreSQL (work queue) and Docker socket
6. Tools container ↔ targets (hostile input: everything a target returns)

## Threats and Mitigations

### Authentication
| Threat | Mitigation |
|--------|-----------|
| Brute force login | 5 failures lock the username for 15 minutes, from any address; 10 logins a minute per address. **Open:** anyone who knows a username can keep it locked |
| Credential stuffing | Same lockout + Argon2id (slow hash, 64MB memory) |
| Token theft (XSS) | `HttpOnly` refresh cookie; access tokens last 15 minutes. **Open:** the UI keeps the access token in `localStorage`, where a script could read it, and its pages are served without a Content-Security-Policy |
| Clickjacking | API answers forbid framing. **Open:** the UI's pages do not, unless your reverse proxy adds the header |
| Session fixation | New refresh token on every rotation; old token immediately revoked |
| MFA bypass | TOTP required before token issuance; secret AES-256-GCM encrypted |

### Authorization
| Threat | Mitigation |
|--------|-----------|
| Privilege escalation | A test checks every route against every role; users cannot set their own role |
| IDOR | One module (`core/access.py`) decides for all routes; a test walks every route with every role |
| Horizontal escalation | Only leads and admins can open another person's profile. Testers can list people, to add them to an engagement |

### Injection
| Threat | Mitigation |
|--------|-----------|
| SQL injection | SQLAlchemy with bound parameters; no SQL is built from input |
| Audit log injection | Canonical JSON serialization; no interpolation in chain hash |
| Command injection | List arguments only, allow-listed parameters, no value may start with `-` |
| Hostile tool output or import files | Parsed with defusedxml; escaped in HTML, PDF and CSV; PDF rendering cannot fetch URLs |

### Audit Log
| Threat | Mitigation |
|--------|-----------|
| Log tampering | Hash-chained entries; daily integrity verification |
| Log deletion | Gaps are detected; a JSONL copy on disk. **Open:** the app's database user can delete rows, and nothing ships the copy elsewhere |
| Log flooding | Rate limiting on endpoints |

### Secrets
| Threat | Mitigation |
|--------|-----------|
| Secret leakage in logs | Sensitive keys redacted in audit log (`_SENSITIVE_KEYS` set) |
| Secret leakage in errors | Generic error messages; DEBUG=false in production |
| Env var exposure | Secrets via env vars; no secrets in code or Docker layers |
| VAULT_MASTER_KEY compromise | AES-256-GCM with per-record nonces. **Open:** the key cannot be replaced |

### Infrastructure
| Threat | Mitigation |
|--------|-----------|
| Container escape | The API, worker and tools run as a normal user with `no-new-privileges`; the tools container also drops all capabilities except `NET_RAW` and `NET_ADMIN`. **Open:** the UI and MinIO containers start as root |
| Docker socket (root on the host) | Only the worker has it, and it serves no requests. **Open:** a compromised worker owns the host |
| Testing outside the scope | Checked at request time and before each tool, with resolved addresses. **Open:** a tool may follow redirects or resolve a name again |
| Contact before authorization | Intrusive tools need a confirmed letter. **Open:** `httpx`, `katana`, `sslyze` and `testssl` do not count as intrusive but contact the target, and `katana` fills in forms |
| Network lateral movement | PostgreSQL and Redis on an internal Docker network; the tools container on another |
| Supply chain | Pinned dependencies, and pinned actions in the main CI workflow; Trivy and Grype in CI; images signed with cosign. **Open:** the tools image installs the newest versions, and some downloads are not verified |
| Dependency vulnerability | pip-audit, npm audit, Bandit and Trivy in CI |
