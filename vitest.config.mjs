import { coverageConfigDefaults, defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    setupFiles: ['./scripts/test-setup.mjs'],
    // Let the setup file filter structured logger output from the real console.
    disableConsoleIntercept: true,
    // Fail on a stray `.only`, as mocha's --forbid-only did.
    allowOnly: false,
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      exclude: [...coverageConfigDefaults.exclude, 'src/**/*.test.ts'],
      reporter: ['text-summary', 'lcovonly'],
      reportsDirectory: './coverage',
      thresholds: {
        statements: 90,
        branches: 90,
        functions: 90,
        lines: 90,
      },
    },
  },
});
