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
  // OPUS-16: Disable incremental caching so gate runs never carry stale mutant scores forward
  incremental: false,
  // TypeScript 7.0.2 (native tsgo) has no JS ts.parseConfigFileTextToJson API;
  // Vitest resolves paths via vitest.config.ts, so skip Stryker's tsconfig rewriter.
  tsconfigFile: "tsconfig.stryker-none.json",
  mutate: [
    "src/server/**/*.ts",
    "src/proxy.ts",
    "src/env.ts",
    "!src/server/security/runtime.ts",
    "!src/server/security/data/**/*.ts",
    "!src/server/firebase/admin.ts",
    "!src/server/**/*.d.ts",
  ],
  ignorePatterns: [
    ".next",
    ".local-mail",
    ".local-audit",
    "reports",
    "playwright-report",
    "test-results",
    "Review",
    "corpus",
  ],
  reporters: ["clear-text", "progress", "json"],
  thresholds: {
    high: 90,
    low: 80,
    break: 80,
  },
  concurrency: 4,
  timeoutMS: 3000,
  timeoutFactor: 1.5,
  maxTestRunnerReuse: 15,
  tempDirName: ".stryker-tmp",
};

export default config;
