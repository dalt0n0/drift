# Drift UI

The web UI, built with React, TypeScript and Vite.

```bash
npm ci
npm run dev
```

This serves the UI at the address it prints, and passes requests on to the API at `http://localhost:8000`. Set `DRIFT_API` to use another one.

| Command | Does |
|---|---|
| `npm run lint` | Checks the code |
| `npm test` | Runs the unit tests |
| `npm run e2e` | Runs the browser tests against the real API and worker. See [Tests](../../CONTRIBUTING.md#tests) |
| `npm run build` | Checks the types and builds the UI into `dist` |
| `npm run types` | Creates `src/api/schema.ts` from `openapi.json`. See [After an API change](../../CONTRIBUTING.md#after-an-api-change) |

| Folder | Holds |
|---|---|
| `src/screens` | One file for each screen |
| `src/components` | Parts that screens share |
| `src/api` | Requests to the API, and the generated types |
| `src/lib` | Helpers without a UI, such as the scan goals in `tools.ts` |
