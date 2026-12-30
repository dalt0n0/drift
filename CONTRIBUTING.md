# Contributing

Thank you for helping. Please read the [code of conduct](CODE_OF_CONDUCT.md). Open an issue before you start on something large.

- **Bugs and ideas:** open an issue. For a bug, add the steps to reproduce it. Leave out client names, targets and secrets.
- **Vulnerabilities:** never in an issue. See the [security policy](SECURITY.md).

## Development setup

You need Docker, Python 3.11 and Node.js 24.

```bash
git clone https://github.com/dalt0n0/drift.git
cd drift
bash scripts/setup.sh
```

Then start the development version. It reloads the API when you change it, shows the API documentation at `http://localhost:8000/api/docs`, and **lets anyone register**, so keep it on your own machine:

```bash
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.dev.yml --env-file .env up -d
```

After a change to the worker, restart it: the same command with `restart worker` at the end instead of `up -d`.

For the UI, run `npm ci` and `npm run dev` in `clients/ts`. See [its README](clients/ts/README.md).

[Architecture](ARCHITECTURE.md) shows where things are.

## Tests

The backend and browser tests need an empty PostgreSQL 16 database with `test` in its name. **Everything in it is deleted.**

```bash
export TEST_DATABASE_URL=postgresql+asyncpg://user:password@localhost:5432/drift_test  # pragma: allowlist secret

cd backend
pip install -r requirements-dev.txt
ruff check app tests && ruff format --check app tests
pytest tests/

cd ../clients/ts
npm ci
npm run lint && npm test && npm run build
npx playwright install chromium
npm run e2e     # browser tests against the real API and worker
```

CI runs these too, along with `bandit -r app -ll`, `pip-audit`, `npm audit`, Trivy and a search for secrets. If that search stops on something harmless, add `pragma: allowlist secret` to its line.

The tests never start a scanner. How Drift reads their output is tested with recorded output in `backend/tests/recorded`. The browser tests use the built UI with the security headers from `clients/ts/nginx.conf`.

## Rules

- A new endpoint needs type annotations, a role check, an audit log entry if it changes something, and a line in `ACCESS` in `backend/tests/test_access.py`.
- A new tool builds its command as a list, never uses a shell, and lists its settings in `backend/app/plugins/params.py`. Add real output to `backend/tests/recorded`, or mark the tool experimental.
- New behaviour needs a test, and a line under *Unreleased* in the [changelog](CHANGELOG.md). Update the pages in `docs/` that describe it.
- No secrets in code. Settings come from environment variables.
- Pull requests that weaken a security control are not accepted. Changes to encryption need a maintainer's review.

### After an API change

The UI's types are generated, and CI fails when they are out of date:

```bash
(cd backend && python -m app.cli openapi > ../clients/ts/openapi.json)
(cd clients/ts && npm run types)
```

### After a change to a table

Add a migration to `backend/alembic/versions`. The previous version of Drift must still be able to run on the new database, because it is running while the update is made.

## Pull requests

1. Fork the repository, and create a branch from `main`.
2. Make the change, with tests.
3. Run the checks above.
4. Open the pull request. Say what changes for users and why.
