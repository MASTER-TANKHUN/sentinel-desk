import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const PUBLIC_ROUTES = ["/en", "/th", "/en/credits", "/th/credits"] as const;
const BREAK_UI_VIEWPORTS = [
  { width: 320, height: 640 },
  { width: 390, height: 844 },
  { width: 780, height: 900 },
  { width: 1100, height: 900 },
  { width: 1440, height: 900 },
] as const;

test.describe("Phase 5: Bilingual Public SEO, Static Demo Ledger, Attack Trace, Axe AA & break-ui", () => {
  test("serves robots.txt, sitemap.xml, opengraph-image PNG, and RFC 9116 security.txt", async ({
    request,
  }) => {
    const robotsRes = await request.get("/robots.txt");
    expect(robotsRes.status()).toBe(200);
    const robotsText = await robotsRes.text();
    expect(robotsText).toContain("Disallow: /api");
    expect(robotsText).toContain("Disallow: /en/app");
    expect(robotsText).toContain("Disallow: /th/admin");
    expect(robotsText).toContain("Disallow: /en/auth");
    expect(robotsText).toContain("Sitemap:");
    expect(robotsText).toContain("/sitemap.xml");

    const sitemapRes = await request.get("/sitemap.xml");
    expect(sitemapRes.status()).toBe(200);
    const sitemapXml = await sitemapRes.text();
    expect(sitemapXml).toContain("/en");
    expect(sitemapXml).toContain("/th");
    expect(sitemapXml).toContain("/en/credits");
    expect(sitemapXml).toContain("/th/credits");
    expect(sitemapXml).toContain('hreflang="x-default"');
    expect(sitemapXml).not.toContain("/app");
    expect(sitemapXml).not.toContain("/admin");
    expect(sitemapXml).not.toContain("/auth");

    const ogRes = await request.get("/opengraph-image");
    expect(ogRes.status()).toBe(200);
    expect(ogRes.headers()["content-type"]).toContain("image/png");
    expect(ogRes.headers()["cross-origin-resource-policy"]).toBe("cross-origin");
    const ogBytes = await ogRes.body();
    expect(ogBytes.length).toBeGreaterThan(1000);
    // PNG magic header: 0x89 0x50 0x4E 0x47
    expect(Array.from(ogBytes.subarray(0, 4))).toEqual([0x89, 0x50, 0x4e, 0x47]);

    const secRes = await request.get("/.well-known/security.txt");
    expect(secRes.status()).toBe(200);
    const secText = await secRes.text();
    expect(secText).toContain("Contact: https://github.com/MASTER-TANKHUN");
    expect(secText).toContain("/en/credits");
  });

  test("renders bilingual SEO metadata, nonced JSON-LD, keyboard/click Attack Trace, Thai typography, locale switch, and ADR-01 cross-boundary links with 0 CSP violations", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));

    await page.addInitScript(() => {
      const list: Array<{ violatedDirective: string; blockedURI: string }> = [];
      (window as unknown as Record<string, unknown>).__cspViolations = list;
      window.addEventListener("securitypolicyviolation", (event) => {
        list.push({
          violatedDirective: event.violatedDirective,
          blockedURI: event.blockedURI,
        });
      });
    });

    for (const route of PUBLIC_ROUTES) {
      const res = await page.goto(route, { waitUntil: "networkidle" });
      expect(res?.status(), `${route} must return 200`).toBe(200);
      const headers = res?.headers() ?? {};
      expect(headers["cache-control"]).toBe("no-store, private");
      expect(headers["x-robots-tag"]).toBeUndefined();
      expect(headers["content-security-policy"]).toContain("'strict-dynamic'");
      expect(headers["content-security-policy"]).not.toContain("challenges.cloudflare.com");

      const seoCheck = await page.evaluate(() => {
        const canonical = document.querySelector('link[rel="canonical"]')?.getAttribute("href");
        const alternates = Array.from(
          document.querySelectorAll('link[rel="alternate"][hreflang]'),
        ).map((el) => ({
          hreflang: el.getAttribute("hreflang"),
          href: el.getAttribute("href"),
        }));
        const ogImage = document
          .querySelector('meta[property="og:image"]')
          ?.getAttribute("content");
        const ldScript = document.querySelector('script[type="application/ld+json"]');
        const ldJson = ldScript?.textContent ? JSON.parse(ldScript.textContent) : null;
        return { canonical, alternates, ogImage, ldJson };
      });

      expect(seoCheck.canonical).toContain(route);
      expect(seoCheck.ogImage).toContain("/opengraph-image");
      expect(seoCheck.alternates.map((a) => a.hreflang)).toEqual(
        expect.arrayContaining(["en", "th", "x-default"]),
      );
      expect(seoCheck.ldJson).toBeTruthy();
      expect(JSON.stringify(seoCheck.ldJson)).toContain("Master T");
      expect(JSON.stringify(seoCheck.ldJson)).toContain("https://github.com/MASTER-TANKHUN");

      const violations = await page.evaluate(
        () =>
          ((window as unknown as Record<string, unknown>).__cspViolations as Array<unknown>) ?? [],
      );
      expect(violations, `CSP violations on ${route}`).toEqual([]);
    }

    // Interactive Light/Dark ThemeToggle + cookie persistence across reload (0-FOUC, 0 CSP violations)
    await page.emulateMedia({ colorScheme: "light" });
    await page.goto("/en", { waitUntil: "networkidle" });
    await expect(page.getByText("SD-DEMO-014")).toBeVisible();
    await expect(page.getByText("SD-DEMO-033")).toBeVisible();

    const toggle = page.getByTestId("theme-toggle");
    await toggle.click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.reload({ waitUntil: "networkidle" });
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    const persistedDarkBg = await page.evaluate(
      () => window.getComputedStyle(document.documentElement).backgroundColor,
    );
    expect(persistedDarkBg).toBe("rgb(11, 13, 17)");

    // Toggle back to light and verify persistence
    await page.getByTestId("theme-toggle").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await page.reload({ waitUntil: "networkidle" });
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await page.context().clearCookies();

    const skipLink = page.locator('a[href="#main"]');
    await skipLink.focus();
    await page.keyboard.press("Enter");
    const activeId = await page.evaluate(() => document.activeElement?.id ?? "");
    expect(activeId).toBe("main");

    const trace1 = page.locator('details[data-trace-id="direct-firestore-sdk"]');
    const trace3 = page.locator('details[data-trace-id="refresh-token-replay"]');
    const trace5 = page.locator('details[data-trace-id="audit-tamper-aad-swap"]');
    await expect(trace1).toHaveAttribute("open", "");
    await expect(trace3).not.toHaveAttribute("open", "");

    await trace3.locator("summary").click();
    await expect(trace3).toHaveAttribute("open", "");
    await expect(trace1).not.toHaveAttribute("open", "");
    await expect(trace3.getByText(/auth\.refresh\.replay_detected/)).toBeVisible();

    // Keyboard toggle onto trace 5 (Enter opens trace 5 and collapses trace 3)
    await trace5.locator("summary").focus();
    await page.keyboard.press("Enter");
    await expect(trace5).toHaveAttribute("open", "");
    await expect(trace3).not.toHaveAttribute("open", "");
    await expect(trace5.getByText(/src\/server\/security\/envelope\.ts/)).toBeVisible();

    // Locale switch /en -> /th
    await page.locator('header a[href="/th"]').click();
    await page.waitForURL("**/th");

    // Thai typography protection check on /th (h1, body paragraph, table cell, and mono-data fallback)
    const thTypo = await page.evaluate(() => {
      const h1 = document.querySelector("h1");
      const lead = document.querySelector("main p.text-base");
      const tableCell = document.querySelector("tbody td");
      const mono = document.querySelector(".font-mono-data");
      const ratio = (el: Element | null) => {
        if (!el) return 0;
        const cs = window.getComputedStyle(el);
        return Number.parseFloat(cs.lineHeight) / Number.parseFloat(cs.fontSize);
      };
      const h1Cs = h1 ? window.getComputedStyle(h1) : null;
      const monoCs = mono ? window.getComputedStyle(mono) : null;
      return {
        h1FontStyle: h1Cs?.fontStyle,
        h1TextTransform: h1Cs?.textTransform,
        h1LetterSpacing: h1Cs?.letterSpacing,
        leadLineRatio: ratio(lead),
        tableCellLineRatio: ratio(tableCell),
        monoFontFamily: monoCs?.fontFamily ?? "",
      };
    });
    expect(thTypo.h1FontStyle).toBe("normal");
    expect(thTypo.h1TextTransform).toBe("none");
    expect(["normal", "0px"]).toContain(thTypo.h1LetterSpacing);
    expect(thTypo.leadLineRatio).toBeGreaterThanOrEqual(1.6);
    expect(thTypo.tableCellLineRatio).toBeGreaterThanOrEqual(1.6);
    expect(thTypo.monoFontFamily.toLowerCase()).toContain("anuphan");

    // Credits page + locale switch /th/credits -> /en/credits
    await page.goto("/th/credits", { waitUntil: "networkidle" });
    await page.locator('header a[href="/en/credits"]').click();
    await page.waitForURL("**/en/credits");
    await expect(page.getByText("Master T", { exact: true }).first()).toBeVisible();
    await expect(page.getByText("PQode 555M")).toBeVisible();
    await expect(page.getByText("Champion — AI Hackathon: Route Optimization 2026")).toBeVisible();

    // ADR-01 + DG5-04: Full-document cross-boundary navigation from /en -> /en/auth/login loads Auth CSP + X-Robots-Tag noindex
    await page.goto("/en", { waitUntil: "networkidle" });
    const [loginNavResponse] = await Promise.all([
      page.waitForResponse(
        (r) => r.request().isNavigationRequest() && r.url().includes("/en/auth/login"),
      ),
      page.locator('header a[href="/en/auth/login"]').click(),
    ]);
    expect(loginNavResponse.status()).toBe(200);
    expect(loginNavResponse.headers()["content-security-policy"]).toContain(
      "challenges.cloudflare.com",
    );
    expect(loginNavResponse.headers()["x-robots-tag"]).toBe("noindex, nofollow");

    expect(pageErrors).toEqual([]);
  });

  test("passes @axe-core/playwright WCAG 2.2 AA (Desktop + 320px Mobile + OS Dark Mode) and break-ui overflow across 320px-1440px and 200% zoom", async ({
    page,
  }) => {
    for (const route of PUBLIC_ROUTES) {
      // 1. Light mode Desktop Axe WCAG 2.2 AA
      await page.emulateMedia({ colorScheme: "light" });
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.goto(route, { waitUntil: "networkidle" });

      const lightAxe = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      const lightBad = lightAxe.violations.filter(
        (v) => v.impact === "critical" || v.impact === "serious",
      );
      expect(lightBad, `Light desktop Axe violations on ${route}`).toEqual([]);

      // 2. Real OS Dark Mode (prefers-color-scheme: dark) Axe WCAG 2.2 AA (DG5-11)
      await page.emulateMedia({ colorScheme: "dark" });
      const darkBg = await page.evaluate(
        () => window.getComputedStyle(document.documentElement).backgroundColor,
      );
      expect(darkBg, `OS dark mode must activate carbon-slate background on ${route}`).toBe(
        "rgb(11, 13, 17)",
      );
      const darkAxe = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      const darkBad = darkAxe.violations.filter(
        (v) => v.impact === "critical" || v.impact === "serious",
      );
      expect(darkBad, `OS dark mode Axe violations on ${route}`).toEqual([]);

      // 3. Mobile 320px Axe WCAG 2.2 AA (catches WCAG 2.5.8 target-size & scrollable-region-focusable)
      await page.emulateMedia({ colorScheme: "light" });
      await page.setViewportSize({ width: 320, height: 640 });
      const mobileAxe = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      const mobileBad = mobileAxe.violations.filter(
        (v) => v.impact === "critical" || v.impact === "serious",
      );
      expect(mobileBad, `320px mobile Axe violations on ${route}`).toEqual([]);

      // Verify data table wrapper is horizontally scrollable at 320px while document stays overflow-free
      const tableRegionScrollable = await page.evaluate(() => {
        const region = document.querySelector("section[tabindex='0']");
        return region ? region.scrollWidth > region.clientWidth : false;
      });
      expect(tableRegionScrollable, `Expected scrollable table region at 320px on ${route}`).toBe(
        true,
      );

      // 4. break-ui sweep across 320, 390, 780, 1100, 1440px
      for (const vp of BREAK_UI_VIEWPORTS) {
        await page.setViewportSize(vp);
        const overflow = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
        }));
        expect(
          overflow.scrollWidth,
          `Horizontal overflow on ${route} at ${vp.width}px (${overflow.scrollWidth} > ${overflow.innerWidth})`,
        ).toBeLessThanOrEqual(overflow.innerWidth + 1);
      }

      // 5. 200% text-scale zoom stress check at 640px CSS viewport (= 1280px desktop at 200% browser zoom)
      await page.setViewportSize({ width: 640, height: 900 });
      await page.evaluate(() => {
        document.documentElement.style.fontSize = "200%";
      });
      const zoomOverflow = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
      }));
      expect(
        zoomOverflow.scrollWidth,
        `200% zoom horizontal overflow on ${route} (${zoomOverflow.scrollWidth} > ${zoomOverflow.innerWidth})`,
      ).toBeLessThanOrEqual(zoomOverflow.innerWidth + 1);
      await page.evaluate(() => {
        document.documentElement.style.fontSize = "";
      });
    }
  });
});
