import path from "node:path";
import { defineConfig } from "vitest/config";

// Dedicated Vitest config for Stryker: excludes eslint-security.test.ts (shells out to ESLint)
// and auth-pbt-dst.test.ts (multi-trace Argon2id stateful simulation; runs on pnpm test:unit & CI
// in ~0.7s, but repeating 30+ native Argon2id hashes per mutant bloats Rust native RSS & runtime).
export default defineConfig({
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "src"),
      "server-only": path.resolve(import.meta.dirname, "tests/mocks/server-only.ts"),
    },
  },
  test: {
    environment: "node",
    include: ["tests/unit/**/*.test.ts"],
    exclude: ["tests/unit/eslint-security.test.ts", "tests/unit/auth-pbt-dst.test.ts"],
    fileParallelism: false,
    maxWorkers: 1,
    testTimeout: 6000,
    server: {
      deps: {
        inline: ["next-intl"],
      },
    },
  },
});
