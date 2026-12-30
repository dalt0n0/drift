# API

The UI uses the same API, at `/api` on the address of the UI. On the machine itself it also answers at `http://localhost:8000/api`.

- **Every endpoint**, with parameters and answers: [`clients/ts/openapi.json`](../clients/ts/openapi.json). With `DEBUG=true` you can browse them at `http://localhost:8000/api/docs`.
- **The role each one needs:** [`backend/tests/test_access.py`](../backend/tests/test_access.py).

## Sign in

Create an API key under your account in the UI. It is shown once and can do what you can.

```bash
export DRIFT=http://localhost:8000/api
export KEY=drk_...

curl -H "Authorization: Bearer $KEY" $DRIFT/engagements
```

An access token from `POST /api/auth/login` works the same way, for 15 minutes.

## Start a scan and read the findings

```bash
# Check it first: the order of the tools, and why it would be refused
curl -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"plugin_names": ["subfinder", "httpx"], "params": {"target": "example.com"}}' \
  $DRIFT/engagements/$ENGAGEMENT/runs/dry-run

# The same request without /dry-run starts it, and returns its id
curl -H "Authorization: Bearer $KEY" $DRIFT/runs/$RUN
curl -H "Authorization: Bearer $KEY" "$DRIFT/engagements/$ENGAGEMENT/findings?run_id=$RUN"
```

Always send `plugin_names`. Without it, every tool runs.

## Limits

Per address and minute: 300 requests to each endpoint, 20 scan requests and 10 logins. More are answered with status 429.

## Live output

`/ws/runs/{run_id}?after=0` is a WebSocket that sends a scan's output from the start and follows it to the end. It needs an access token, not an API key. Offer the token as a second subprotocol, which keeps it out of URLs and logs:

```js
new WebSocket(url, ['drift', accessToken])
```

```json
{"type": "events", "events": [{"id": 41, "step": "nuclei", "kind": "output", "text": "...", "created_at": "..."}]}
{"type": "run", "run": {"id": "...", "status": "running", "checkpoint": {}}}
```

`kind` is `output`, `status` or `error`. The connection also closes when the token expires. To continue, connect with a new token and pass the last `id` as `after`.
