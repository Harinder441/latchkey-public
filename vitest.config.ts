import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    testTimeout: 2000,
    hookTimeout: 15000,
    maxWorkers: 2,
  },
});
