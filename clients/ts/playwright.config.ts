import { defineConfig } from '@playwright/test'

/** Runs the UI against the real API and worker. Needs a Postgres database for tests:
 *  TEST_DATABASE_URL=postgresql+asyncpg://…/drift_ui_test npm run e2e
 *  E2E_CHANNEL=chrome uses the installed Chrome instead of Playwright's own browser. */
export default defineConfig({
  testDir: 'e2e',
  workers: 1, // one database
  timeout: 60_000,
  forbidOnly: !!process.env.CI,
  reporter: 'list',
  use: {
    baseURL: 'http://localhost:3010',
    channel: process.env.E2E_CHANNEL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: [
    {
      command: `${process.env.PYTHON ?? 'python'} -m tests.ui_server`,
      cwd: process.env.DRIFT_BACKEND ?? '../../backend',
      url: 'http://localhost:8010/api/health',
      env: { PORT: '8010' },
    },
    {
      // The built UI with nginx's headers, because the policy decides what a page may load
      command: 'npx vite build && npx vite preview --port 3010 --strictPort',
      url: 'http://localhost:3010',
      env: { DRIFT_API: 'http://localhost:8010' },
    },
  ],
})
