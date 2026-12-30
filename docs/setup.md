# Setup and operation

All commands run in the project folder. Those that use `$DC` need this first:

```bash
DC="docker compose -f deploy/docker-compose.yml --env-file .env"
```

- [Requirements](#requirements)
- [Install](#install)
- [Settings](#settings)
- [Production](#production)
- [Update](#update)
- [Back up and restore](#back-up-and-restore)
- [Everyday commands](#everyday-commands)
- [Problems](#problems)

## Requirements

- Linux on x86-64. One of the scanners is only installed for that processor type
- About 40 GB of free disk space. The images take about 10 GB, and building them more than that
- 4 GB of memory at least. The tools container alone may use 2 GB
- Docker 24 or newer with Compose v2, Git, Python 3 and OpenSSL

## Install

```bash
bash scripts/setup.sh
```

The script installs Docker if needed (run it with `sudo` then), writes `.env` with new secrets, builds and starts everything, and prints the password of `admin` once. An existing `.env` is kept.

### By hand

```bash
cp .env.example .env
```

Replace every `CHANGE_ME` in `.env`. The database and Redis passwords occur twice, once in the address:

| Setting | Create it with |
|---|---|
| `SECRET_KEY` | `openssl rand -hex 32` |
| `JWT_SECRET` | `openssl rand -hex 64` |
| `VAULT_MASTER_KEY` | `python3 -c "import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"` |
| Passwords | `openssl rand -hex 24` |
| `DOCKER_GID` | `stat -c '%g' /var/run/docker.sock` |

```bash
$DC build
$DC up -d db redis minio
$DC run --rm api alembic upgrade head
$DC up -d
bash scripts/reset-admin.sh   # creates the admin user and prints its password
```

### Check it

```bash
curl http://localhost:8000/api/health
$DC exec worker python -m app.cli check-tools
```

The first prints `{"status":"ok",...}`, the second `All 30 programs found.`

## Settings

They are in `.env`. After a change, run `$DC up -d`.

| Setting | Default | Meaning |
|---|---|---|
| `ENVIRONMENT` | `development` | `production` keeps the session cookie to HTTPS and sends HSTS |
| `DEBUG` | `false` | `true` shows the API documentation at `/api/docs` and logs database queries. Never in production |
| `ALLOWED_ORIGINS` | `http://localhost:3000`, `http://localhost:8080` | Addresses of other web apps that may call the API, separated by commas |
| `OPEN_REGISTRATION` | `false` | `true` lets anyone register, with the lowest role |
| `TRUSTED_PROXIES` | `172.16.0.0/12` | Proxies whose `X-Forwarded-For` is believed, as addresses or ranges |
| `ALLOW_RFC1918` | `false` | Lets leads allow private targets [on an engagement](using-drift.md#what-is-always-blocked) |
| `ENABLE_CLOUD_MODULES` | `false` | Lists the cloud tools, which [do not work yet](tools.md#cloud-tools) |
| `WORKER_CONCURRENCY` | `2` | Scans at the same time, over all engagements |
| `ENRICH_CVES` | `true` | Looks CVEs up at NVD, FIRST and CISA. Only CVE numbers are sent |
| `DOCKER_GID` | `999` | The host's `docker` group, which the worker needs to start tools |
| `TOOLS_CONTAINER` | `deploy-tools-1` | Name of the tools container |

Secrets and addresses:

| Setting | Meaning |
|---|---|
| `JWT_SECRET` | Signs sessions. Changing it signs everyone out |
| `VAULT_MASTER_KEY` | Encrypts stored logins and two-step sign-in secrets. **They are lost without it**, and it cannot be changed later |
| `SECRET_KEY` | Not used at the moment, but Drift does not start with the example value |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD` | Compose builds the database and Redis addresses from these |
| `DATABASE_URL`, `REDIS_URL` | Only used when you run Drift without Compose |
| `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD` | Login for the file storage and its console |
| `MINIO_ENDPOINT`, `MINIO_SECURE` | Address of the file storage, and whether it uses TLS |
| `MINIO_BUCKET_ARTIFACTS` | Tool output and authorization letters |
| `MINIO_BUCKET_REPORTS` | A copy of every downloaded report |
| `AUDIT_LOG_PATH` | A copy of the audit log, as a file |

`MINIO_BUCKET_AUDIT` and `AUDIT_RETENTION_DAYS` have no effect yet. Audit entries are never deleted.

## Production

```bash
ENVIRONMENT=production
DEBUG=false
OPEN_REGISTRATION=false
ALLOWED_ORIGINS=https://drift.example.com
```

1. Put a reverse proxy with a valid certificate in front of port 3000. It must pass WebSockets on (`/ws/`) and allow uploads of 60 MB. **Over plain HTTP, `ENVIRONMENT=production` breaks staying signed in.**
2. Add the proxy's address to `TRUSTED_PROXIES`, after `172.16.0.0/12`. Otherwise everyone shares one rate limit, and the audit log shows the proxy's address.
3. Let the proxy add `Strict-Transport-Security` to the pages. Drift itself only sends it with API responses. The other security headers are there already.
4. Block port 3000 for everyone but the proxy. Docker opens it on all addresses, and may bypass the host's own firewall. Ports 8000 and 9001 are only open on the machine itself.
5. Keep Drift off the public internet if you can, for example behind a VPN. It holds the weaknesses and logins of your clients.
6. Give Drift a machine of its own. The worker controls Docker, which amounts to root on the host.
7. Set up [backups](#back-up-and-restore), and turn on two-step sign-in for every admin and lead.

There is a Helm chart in `deploy/helm`, but it is out of date and does not start the worker or the UI. Use Docker Compose.

## Update

Read the [changelog](../CHANGELOG.md) for steps marked *Action needed*, make a [backup](#back-up-and-restore), and run:

```bash
bash scripts/update.sh
```

It pulls the newest code, rebuilds the API, the worker and the UI, and updates the database. Running scans continue afterwards. [The scanners](tools.md#update-the-scanners) are updated separately.

## Back up and restore

You need all three parts. Store them outside the machine, and protect them: they contain client data and secrets.

```bash
# 1. Database
$DC exec -T db pg_dump -Fc -U drift drift > drift-db.dump
# 2. Files: tool output, letters and reports
docker run --rm -v deploy_miniodata:/data:ro postgres:16-alpine tar cz -C /data . > drift-files.tgz
# 3. Settings, with the key for the stored logins
cp .env drift-env.backup
```

A copy of the whole virtual machine covers them too.

### Restore

> **Warning:** This deletes the current database and files. Make a backup of them first if you might still need them.

Put the backed up `.env` in place, and use the version of the code that made the backup or a newer one.

```bash
$DC stop api worker minio
$DC up -d --wait db

# Database
$DC exec -T db dropdb -U drift --force drift
$DC exec -T db createdb -U drift drift
$DC exec -T db pg_restore -U drift -d drift < drift-db.dump

# Files
docker run --rm -i -v deploy_miniodata:/data postgres:16-alpine \
  sh -c 'find /data -mindepth 1 -delete && tar xz -C /data' < drift-files.tgz

$DC run --rm api alembic upgrade head
$DC up -d
```

Then check that the audit log is complete: `$DC exec api python -m app.cli verify-audit`.

## Everyday commands

| To | Run |
|---|---|
| Follow the logs | `$DC logs -f api worker` |
| Stop, and keep all data | `$DC down` |
| Start | `$DC up -d` |
| Set a new password for `admin` | `bash scripts/reset-admin.sh` |
| Check the audit log for tampering | `$DC exec api python -m app.cli verify-audit` |

`$DC down -v` **deletes all data for good.**

The console of the file storage is at `http://localhost:9001` on the machine itself. From elsewhere, use an SSH tunnel: `ssh -L 9001:localhost:9001 <machine>`.

## Problems

| You see | Do this |
|---|---|
| `Set real values before starting` in the log | Replace the `CHANGE_ME` values in `.env` |
| Every tool fails at once, with `permission denied` for the Docker socket | Set `DOCKER_GID` as [above](#by-hand), then `$DC up -d worker` |
| `No such container` | Look the name up with `$DC ps tools`, and set `TOOLS_CONTAINER` |
| You are signed out again and again | You use HTTP with `ENVIRONMENT=production`. Use HTTPS |
| *Account Locked* | Wait 15 minutes. Five wrong passwords lock a name, from any address |
| A scan stays queued | Check `$DC logs worker`. The scan limit of the engagement or `WORKER_CONCURRENCY` may also be reached |
| *No target is allowed by the engagement scope* | The target resolves to a blocked or excluded address, or is not in scope |
| `Control server error` when the API starts | Harmless |
