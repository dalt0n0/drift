# Security policy

## Report a vulnerability

**Do not open a public issue for a vulnerability.** [Report it privately on GitHub](https://github.com/dalt0n0/drift/security/advisories/new) (you need a GitHub account) with a description, the steps to reproduce it, its impact and, if you have one, a fix.

We will respond within 72 hours and aim to patch within 14 days.

## Supported versions

Fixes go to `main` only. Do not use the release v0.1.0: many of the fixes in the [changelog](CHANGELOG.md) came after it.

## Controls

The [threat model](THREAT_MODEL.md) lists what these do not cover.

### Authentication
- Argon2id (time=3, mem=64MB, par=4) password hashing
- 15-minute JWT access tokens with jti claim
- 30-day rotating refresh tokens (SHA-256 stored, httpOnly cookie)
- TOTP MFA (RFC 6238, ±30s window)
- API keys with drk_ prefix, SHA-256 stored

### Authorization
- 5-tier RBAC: admin > lead > tester > viewer > client_readonly
- A test checks every endpoint against every role; people only reach engagements they own or were added to
- Users cannot escalate their own role

### Brute Force Protection
- 5 failed attempts within 15 minutes lock the username, from any address
- Same error message for unknown user vs wrong password (no enumeration)
- Rate limits per address: 300 requests a minute per endpoint, 20 for scans, 10 for login

### Audit Log
- Hash-chained (SHA-256 of previous entry's canonical JSON)
- The app never changes or deletes entries
- Mirrored as JSONL on disk
- Sensitive fields (passwords, tokens, secrets) always redacted
- Checked daily by the worker

### Transport Security
- TLS is up to your reverse proxy
- HSTS (1 year) on API answers in production
- `X-Frame-Options`, `Content-Security-Policy`, `X-Content-Type-Options` and `Referrer-Policy` on API answers. The UI's pages come without them, so [add them in your proxy](docs/setup.md#production)

### Secrets Management
- All secrets via environment variables
- VAULT_MASTER_KEY for AES-256-GCM field encryption (MFA secrets, stored credentials, passwords given to scans)
- Never logged. Stored credentials are shown to testers on request only, which is audited

### Container Security
- The API, worker and tools run as a normal user (uid 1000). The UI and MinIO containers start as root
- Only the worker has the Docker socket
- Trivy scans the repository in CI, and Grype the published API image
