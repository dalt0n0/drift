# SOC 2 mapping

How Drift's features relate to the SOC 2 Trust Services Criteria (TSC). This is not an audit or a certification.

## CC6 - Logical and Physical Access Controls

### CC6.1 - Access Control Policies
- **Implementation**: Role-based access control (RBAC) with 5 tiers (admin/lead/tester/viewer/client_readonly)
- **Code**: `backend/app/core/permissions.py` - `Role` IntEnum, `require_role()`
- **Enforcement**: Endpoints call `require_role()`, and `core/access.py` limits people to their engagements. `tests/test_access.py` checks every route against every role

### CC6.2 - Authentication
- **Implementation**: Argon2id password hashing (64MB RAM, 3 iterations, 4 lanes); JWT access tokens (15min); rotating refresh tokens (`HttpOnly`, `Secure`, `SameSite=Strict` cookie; only a SHA-256 hash is stored); TOTP MFA (RFC 6238)
- **Code**: `backend/app/core/security.py`, `backend/app/routers/auth.py`
- **Brute force**: 5 failures lock the username for 15 minutes; same error for unknown user vs wrong password

### CC6.3 - Access Restrictions
- **Implementation**: The API answers 403 if the role is too low, and 404 for engagements the person has no access to
- **Code**: `backend/app/core/permissions.py`, `backend/app/core/access.py`

## CC7 - System Operations

### CC7.2 - Monitoring
- **Implementation**: Structured JSON logging via structlog; request IDs on all requests; audit log for every security event
- **Code**: `backend/app/core/middleware.py` - `RequestIDMiddleware`; `backend/app/core/audit.py`

### CC7.3 - Change Tracking
- **Implementation**: `before_state` / `after_state` JSONB fields in audit_log; changes to engagements, findings, users and scope record what changed
- **Code**: `backend/app/models/audit.py`, all router files

## CC8 - Change Management

### CC8.1 - Change Management Process
- **Implementation**: Alembic migrations with version-controlled scripts; CI pipeline with lint/test/scan gates
- **Code**: `backend/alembic/versions/`, `.github/workflows/ci.yml`

## CC9 - Risk Mitigation

### CC9.1 - Risk Mitigation
- **Implementation**: Rate limiting (300 requests a minute per endpoint and address, 10 for login); brute-force lockout; CORS; CSP and HSTS on API answers; API, worker and tools run as a normal user; dependency scanning (Bandit, pip-audit, npm audit, Trivy in CI)
- **Code**: `backend/app/core/middleware.py`, `backend/app/routers/auth.py`, `.github/workflows/ci.yml`

## CC1-CC5 - Organization and Risk Assessment

These controls (governance, risk assessment, vendor management) are organizational processes. Technical implementations that support them:
- **CC1**: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `LICENSE`
- **CC3**: `THREAT_MODEL.md` - documented threat model
- **CC4/CC5**: `SECURITY.md` - vulnerability disclosure; dependency scanning in CI. Known gaps are marked *Open* in `THREAT_MODEL.md`
