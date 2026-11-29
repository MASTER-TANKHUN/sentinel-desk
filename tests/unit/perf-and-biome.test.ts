import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

describe("Fix #4 — Biome Client-SDK Patterns & Next.js Performance Guardrails", () => {
  it("blocks firebase/* and @firebase/* via Biome patterns and includes messages JSON", () => {
    const biome = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "biome.json"), "utf8"));
    expect(biome.files.includes).toContain("messages/**/*.json");
    const patterns = biome.linter.rules.style.noRestrictedImports.options.patterns;
    expect(Array.isArray(patterns)).toBe(true);
    const groups = patterns.flatMap((p: { group?: string[] }) => p.group ?? []);
    expect(groups).toContain("firebase/*");
    expect(groups).toContain("@firebase/*");
  });

  it("avoids global NextIntlClientProvider in root locale layout and uses localized generateMetadata", () => {
    const layout = fs.readFileSync(
      path.resolve(process.cwd(), "src/app/[locale]/layout.tsx"),
      "utf8",
    );
    expect(layout).not.toContain("NextIntlClientProvider");
    expect(layout).toContain("export async function generateMetadata");
  });

  it("enables optimizePackageImports for lucide-react and static i18n message loader map", () => {
    const nextCfg = fs.readFileSync(path.resolve(process.cwd(), "next.config.ts"), "utf8");
    expect(nextCfg).toContain("optimizePackageImports");
    expect(nextCfg).toContain("lucide-react");

    const i18nReq = fs.readFileSync(path.resolve(process.cwd(), "src/i18n/request.ts"), "utf8");
    expect(i18nReq).not.toMatch(/import\(`/);

    const page = fs.readFileSync(path.resolve(process.cwd(), "src/app/[locale]/page.tsx"), "utf8");
    expect(page).toContain("Promise.all");
    expect(page).not.toMatch(/\btracking-tight\b(?!.*:lang)/);
  });
});
