import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env.E2E_PORT ?? 3100);
// Set E2E_EXTERNAL_SERVER=1 to test an already-running server instead of starting one.
const external = process.env.E2E_EXTERNAL_SERVER === '1';

export default defineConfig({
  testDir: 'tests/e2e',
  timeout: 60_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [['list']],
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: 'retain-on-failure' },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'mobile', use: { ...devices['Pixel 7'] }, grep: /@mobile/ },
  ],
  webServer: external ? undefined : {
    command: `pnpm --filter @verity/web exec next start -p ${PORT}`,
    url: `http://127.0.0.1:${PORT}/api/health`,
    reuseExistingServer: true,
    timeout: 120_000,
    env: { VERITY_MODE: 'demo', NEXT_TELEMETRY_DISABLED: '1' },
  },
});
