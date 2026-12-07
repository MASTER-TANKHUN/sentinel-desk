import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
const config = {
  packageManager: "pnpm",
  plugins: [require.resolve("@stryker-mutator/vitest-runner")],
  testRunner: "vitest",
  coverageAnalysis: "perTest",
  vitest: {
    configFile: "vitest.stryker.config.ts",
  },
  incremental: true,
  incrementalFile: "reports/mutation/stryker-incremental.json",
  // TypeScript 7.0.2 (native tsgo) has no JS ts.parseConfigFileTextToJson API;
  // Vitest resolves paths via vitest.config.ts, so skip Stryker's tsconfig rewriter.
  tsconfigFile: "tsconfig.stryker-none.json",
  mutate: [
    "src/server/security/**/*.ts",
    "src/server/auth/**/*.ts",
    "!src/server/security/runtime.ts",
    "!src/server/auth/route-guard.ts",
    "!src/server/auth/types.ts",
    "!src/server/**/*.d.ts",
  ],
  ignorePatterns: [
    ".next",
    ".local-mail",
    ".local-audit",
    "reports",
    "playwright-report",
    "test-results",
  ],
  reporters: ["clear-text", "progress", "json"],
  thresholds: {
    high: 90,
    low: 80,
    break: 80,
  },
  concurrency: 4,
  timeoutMS: 4000,
  timeoutFactor: 1.5,
  maxTestRunnerReuse: 15,
  tempDirName: ".stryker-tmp",
};

export default config;
