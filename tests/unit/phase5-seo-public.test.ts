import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  GET as getSecurityTxt,
  dynamic as securityTxtDynamic,
} from "@/app/.well-known/security.txt/route";
import { generateMetadata as generateRootMetadata } from "@/app/layout";
import robots, { dynamic as robotsDynamic } from "@/app/robots";
import sitemap, { dynamic as sitemapDynamic } from "@/app/sitemap";
import { ATTACK_TRACE_SPECS } from "@/components/public/demo-fixtures";
import {
  buildCreditsJsonLd,
  buildLandingJsonLd,
  buildPublicMetadata,
  CREATOR_GITHUB_URL,
  CREATOR_HANDLE,
  getCanonicalSiteOrigin,
  serializeJsonLd,
} from "@/lib/seo";

describe("Phase 5 SEO helpers, JSON-LD safety, robots/sitemap, and static public invariants", () => {
  it("normalizes canonical origin safely and falls back on malformed APP_BASE_URL", () => {
    expect(getCanonicalSiteOrigin({ APP_BASE_URL: "https://sentinel.example/some/path/" })).toBe(
      "https://sentinel.example",
    );
    expect(getCanonicalSiteOrigin({ APP_BASE_URL: "not-a-valid-url" })).toBe(
      "http://localhost:3000",
    );
    expect(getCanonicalSiteOrigin({})).toBe("http://localhost:3000");
  });

  it("escapes <, >, &, and Unicode line separators in serializeJsonLd and guards top-level undefined (ASVS V1.2)", () => {
    const hostile = {
      name: "</script><script>alert('xss')&1</script>\u2028\u2029",
    };
    const serialized = serializeJsonLd(hostile);

    expect(serialized).not.toContain("<");
    expect(serialized).not.toContain(">");
    expect(serialized).not.toContain("&");
    expect(serialized).not.toContain("\u2028");
    expect(serialized).not.toContain("\u2029");
    expect(serialized).toContain("\\u003c/script\\u003e");
    expect(serialized).toContain("\\u0026");
    expect(JSON.parse(serialized)).toEqual(hostile);
    expect(serializeJsonLd(undefined)).toBe("null");
  });

  it("builds bilingual metadata with canonical, hreflang alternates, OpenGraph image type, and absolute title option", () => {
    const landingMeta = buildPublicMetadata({
      locale: "en",
      routePath: "",
      title: "SentinelDesk — Triage",
      description: "Desc",
      useAbsoluteTitle: true,
      origin: "https://sentinel.example",
    });

    expect(landingMeta.title).toEqual({ absolute: "SentinelDesk — Triage" });
    expect(landingMeta.alternates?.canonical).toBe("https://sentinel.example/en");
    expect(landingMeta.alternates?.languages).toEqual({
      en: "https://sentinel.example/en",
      th: "https://sentinel.example/th",
      "x-default": "https://sentinel.example/en",
    });
    expect(landingMeta.openGraph?.locale).toBe("en_US");
    expect(landingMeta.openGraph?.images).toEqual([
      expect.objectContaining({
        url: "https://sentinel.example/opengraph-image",
        width: 1200,
        height: 630,
        type: "image/png",
      }),
    ]);
    expect(landingMeta.robots).toEqual({ index: true, follow: true });

    const thCreditsMeta = buildPublicMetadata({
      locale: "th",
      routePath: "/credits",
      title: "ผู้สร้าง",
      description: "รายละเอียด",
      origin: "https://sentinel.example",
    });
    expect(thCreditsMeta.title).toBe("ผู้สร้าง");
    expect(thCreditsMeta.alternates?.canonical).toBe("https://sentinel.example/th/credits");
    expect(thCreditsMeta.alternates?.languages).toEqual({
      en: "https://sentinel.example/en/credits",
      th: "https://sentinel.example/th/credits",
      "x-default": "https://sentinel.example/en/credits",
    });
    expect(thCreditsMeta.openGraph?.locale).toBe("th_TH");
  });

  it("builds Schema.org JSON-LD attributing solely Master T and MASTER-TANKHUN (Global Constraint #9)", () => {
    const landing = buildLandingJsonLd("en", "https://sentinel.example");
    expect(landing["@type"]).toBe("SoftwareApplication");
    expect(landing.author).toEqual({
      "@type": "Person",
      name: CREATOR_HANDLE,
      url: CREATOR_GITHUB_URL,
    });

    const credits = buildCreditsJsonLd("th", "https://sentinel.example");
    expect(credits["@type"]).toBe("AboutPage");
    expect(credits.inLanguage).toBe("th");
    expect(credits.mainEntity.name).toBe("Master T");
    expect(credits.mainEntity.url).toBe("https://github.com/MASTER-TANKHUN");
  });

  it("forces dynamic rendering on robots.ts, sitemap.ts, and security.txt and sets root metadataBase from APP_BASE_URL (DG5-01, DG5-02, DG5-03)", async () => {
    expect(robotsDynamic).toBe("force-dynamic");
    expect(sitemapDynamic).toBe("force-dynamic");
    expect(securityTxtDynamic).toBe("force-dynamic");

    const prevBase = process.env.APP_BASE_URL;
    try {
      process.env.APP_BASE_URL = "https://sentinel.example/ignored-path/";
      const rootMeta = generateRootMetadata();
      expect(new URL(String(rootMeta.metadataBase)).origin).toBe("https://sentinel.example");

      const result = robots();
      const rule = Array.isArray(result.rules) ? result.rules[0] : result.rules;
      const disallow = Array.isArray(rule?.disallow) ? rule.disallow : [];
      const allow = Array.isArray(rule?.allow) ? rule.allow : [];

      expect(result.sitemap).toBe("https://sentinel.example/sitemap.xml");
      expect(allow).toEqual(
        expect.arrayContaining([
          "/en",
          "/th",
          "/en/credits",
          "/th/credits",
          "/.well-known/security.txt",
        ]),
      );
      expect(disallow).toEqual(
        expect.arrayContaining([
          "/api",
          "/app",
          "/admin",
          "/auth",
          "/en/app",
          "/th/app",
          "/en/admin",
          "/th/admin",
          "/en/auth",
          "/th/auth",
        ]),
      );

      const entries = sitemap();
      expect(entries.map((e) => e.url)).toEqual([
        "https://sentinel.example/en",
        "https://sentinel.example/th",
        "https://sentinel.example/en/credits",
        "https://sentinel.example/th/credits",
      ]);
      for (const entry of entries) {
        expect(entry.url).not.toMatch(/\/(app|admin|auth|api)(\/|$)/);
        expect(entry.alternates?.languages?.en).toMatch(/^https:\/\/sentinel\.example\/en/);
        expect(entry.alternates?.languages?.th).toMatch(/^https:\/\/sentinel\.example\/th/);
        expect(entry.alternates?.languages?.["x-default"]).toMatch(
          /^https:\/\/sentinel\.example\/en/,
        );
      }

      const secRes = getSecurityTxt();
      const secBody = await secRes.text();
      expect(secBody).toContain("Canonical: https://sentinel.example/.well-known/security.txt");
      expect(secBody).toContain("Policy: https://sentinel.example/en/credits");
      expect(secRes.headers.get("cache-control")).toBeNull();

      // Empty APP_BASE_URL must still emit a valid absolute RFC 9116 URI
      process.env.APP_BASE_URL = "   ";
      const fallbackBody = await getSecurityTxt().text();
      expect(fallbackBody).toContain("Canonical: http://localhost:3000/.well-known/security.txt");
    } finally {
      if (prevBase === undefined) {
        delete process.env.APP_BASE_URL;
      } else {
        process.env.APP_BASE_URL = prevBase;
      }
    }
  });

  it("keeps public pages and root 404 pure RSC with 0 DB imports, ADR-01 <a> links, and real verified source paths (DG5-05, DG5-06)", () => {
    const publicFiles = [
      "src/app/[locale]/page.tsx",
      "src/app/[locale]/credits/page.tsx",
      "src/components/public/PublicShell.tsx",
      "src/components/public/demo-fixtures.ts",
      "src/app/not-found.tsx",
    ];

    for (const rel of publicFiles) {
      const src = fs.readFileSync(path.resolve(process.cwd(), rel), "utf8");
      expect(src, `${rel} must remain a Server Component (0 KB client JS)`).not.toMatch(
        /^\s*["']use client["']/m,
      );
      expect(src, `${rel} must not import Firestore/Firebase runtime`).not.toMatch(
        /from\s+["'](?:firebase|@firebase|firebase-admin|@\/server\/firebase)/,
      );
      expect(
        src,
        `${rel} must use full-document <a> links across CSP boundaries (ADR-01)`,
      ).not.toMatch(/from\s+["']next\/link["']/);
    }

    // Every source module path cited in the Attack Trace Inspector MUST exist on disk
    for (const trace of ATTACK_TRACE_SPECS) {
      const paths = trace.controlModule.split("·").map((p) => p.trim());
      for (const citedPath of paths) {
        expect(
          fs.existsSync(path.resolve(process.cwd(), citedPath)),
          `Cited control module missing on disk: ${citedPath}`,
        ).toBe(true);
      }
    }
  });
});
