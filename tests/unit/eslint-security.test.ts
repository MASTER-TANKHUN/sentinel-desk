import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

describe("Fix #1 — ESLint Security & Next.js Coverage on TypeScript (.ts/.tsx)", () => {
  it("loads security rules for src/env.ts (must not silently skip .ts files)", async () => {
    const eslint = new ESLint({ cwd: process.cwd() });
    const config = await eslint.calculateConfigForFile("src/env.ts");
    expect(config?.rules?.["security/detect-eval-with-expression"]).toBeDefined();
    expect(config?.rules?.["security/detect-non-literal-regexp"]).toBeDefined();
  });

  it("flags unsafe dynamic eval and non-literal RegExp inside TypeScript (.ts) code", async () => {
    const eslint = new ESLint({ cwd: process.cwd() });
    const unsafeTs = `
      export function vulnerable(userInput: string): unknown {
        const re = new RegExp(userInput);
        return eval(userInput + String(re));
      }
    `;
    const [result] = await eslint.lintText(unsafeTs, { filePath: "src/unsafe-sample.ts" });
    const ruleIds = (result?.messages ?? []).map((m) => m.ruleId);

    expect(ruleIds).toContain("security/detect-eval-with-expression");
    expect(ruleIds).toContain("security/detect-non-literal-regexp");
  });

  it("parses JSX/TSX components cleanly and flags Next.js anti-patterns", async () => {
    const eslint = new ESLint({ cwd: process.cwd() });
    const unsafeTsx = `
      export function BadImage(): React.JSX.Element {
        return <img src="/test.png" alt="test" />;
      }
    `;
    const [result] = await eslint.lintText(unsafeTsx, { filePath: "src/components/BadImage.tsx" });
    const fatalErrors = (result?.messages ?? []).filter((m) => m.fatal);
    expect(fatalErrors).toHaveLength(0);
    const ruleIds = (result?.messages ?? []).map((m) => m.ruleId);
    expect(ruleIds).toContain("@next/next/no-img-element");
  });
});
