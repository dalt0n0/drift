# Drift Threat Model

## Scope
This document covers the Drift application itself (not the target systems being tested).

## Trust Boundaries
1. Browser ↔ Nginx (TLS)
2. Nginx ↔ FastAPI (Docker internal network)
3. FastAPI ↔ PostgreSQL (Docker internal network, password auth)
4. FastAPI ↔ Redis (Docker internal network, password auth)
5. Worker ↔ PostgreSQL (work queue) and Docker socket
6. Tools container ↔ targets (hostile input: everything a target returns)

## Threats and Mitigations

### Authentication
| Threat | Mitigation |
|--------|-----------|
| Brute force login | 5-failure lockout per username+IP/15min; rate limiting in the API |
| Credential stuffing | Same lockout + Argon2id (slow hash, 64MB memory) |
| Token theft (XSS) | httpOnly refresh cookie; short-lived (15min) access tokens |
| Session fixation | New refresh token on every rotation; old token immediately revoked |
| MFA bypass | TOTP required before token issuance; secret AES-256-GCM encrypted |

### Authorization
| Threat | Mitigation |
|--------|-----------|
| Privilege escalation | Role hierarchy enforced in every endpoint; users cannot set their own role |
| IDOR | One module (`core/access.py`) decides for all routes; a test walks every route with every role |
| Horizontal escalation | User can only access own profile unless role >= lead |

### Injection
| Threat | Mitigation |
|--------|-----------|
| SQL injection | SQLAlchemy ORM with parameterized queries; no raw SQL |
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
| VAULT_MASTER_KEY compromise | AES-256-GCM with per-record nonces. **Open:** no key rotation |

### Infrastructure
| Threat | Mitigation |
|--------|-----------|
| Container escape | Non-root user; `no-new-privileges` |
| Docker socket (root on the host) | Only the worker has it, and it serves no requests. **Open:** a compromised worker owns the host |
| Testing outside the scope | Checked at request time and before each tool, with resolved addresses. **Open:** a tool may follow redirects or resolve a name again |
| Network lateral movement | DB/Redis on isolated internal Docker network; API on both |
| Supply chain | Pinned dependencies and CI actions; Trivy and Grype in CI; images signed with cosign. **Open:** some downloads in the tools image are not verified |
| Dependency vulnerability | Dependabot; pip-audit, npm audit and Bandit in CI |
