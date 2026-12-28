import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const pkg = (name: string) => fileURLToPath(new URL(`./packages/${name}/src/index.ts`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@verity/core': pkg('core'),
      '@verity/ui': pkg('ui'),
      '@verity/security': pkg('security'),
      '@verity/intelligence': pkg('intelligence'),
    },
  },
  test: {
    include: ['tests/unit/**/*.test.ts', 'tests/integration/**/*.test.ts', 'tests/eval/**/*.test.ts'],
    environment: 'node',
    testTimeout: 30_000,
  },
});
