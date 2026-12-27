# Security Policy

## Reporting Vulnerabilities

**Do not open public issues for security vulnerabilities.**

Email: security@Driftsec.io (or open a GitHub Security Advisory)

Include: description, reproduction steps, impact assessment, suggested fix.

We will respond within 72 hours and aim to patch within 14 days.

## Security Controls

### Authentication
- Argon2id (time=3, mem=64MB, par=4) password hashing
- 15-minute JWT access tokens with jti claim
- 30-day rotating refresh tokens (SHA-256 stored, httpOnly cookie)
- TOTP MFA (RFC 6238, ±30s window)
- API keys with drk_ prefix, SHA-256 stored

### Authorization
- 5-tier RBAC: admin > lead > tester > viewer > client_readonly
- Every endpoint declares minimum role; people only reach engagements they own or were added to
- Users cannot escalate their own role

### Brute Force Protection
- 5 failed attempts per username+IP in 15 minutes → lockout
- Same error message for unknown user vs wrong password (no enumeration)
- Rate limits per address: 300 requests a minute per endpoint, 10 for login

### Audit Log
- Hash-chained (SHA-256 of previous entry's canonical JSON)
- The app never changes or deletes entries
- Mirrored as JSONL on disk
- Sensitive fields (passwords, tokens, secrets) always redacted
- Checked daily by the worker

### Transport Security
- TLS is up to your reverse proxy
- HSTS (1 year, includeSubDomains, preload) in production
- X-Frame-Options: DENY
- Content-Security-Policy
- Referrer-Policy: strict-origin-when-cross-origin

### Secrets Management
- All secrets via environment variables
- VAULT_MASTER_KEY for AES-256-GCM field encryption (MFA secrets, stored credentials, passwords given to scans)
- Never logged. Stored credentials are shown to testers on request only, which is audited

### Container Security
- Non-root user (drift, uid 1000)
- Multi-stage Docker build
- Trivy scan in CI
