import { expect, test } from "@playwright/test";

function extractNonceFromCsp(csp: string | undefined): string | null {
  if (!csp) {
    return null;
  }
  const match = csp.match(/'nonce-([^']+)'/);
  return match?.[1] ?? null;
}

test.describe("Phase 1 Perimeter: Split CSP, Per-Request Nonce, and Security Headers", () => {
  test("serves /en and /th with fresh per-request nonces, no-store cache, and 0 securitypolicyviolation events", async ({
    page,
  }) => {
    const violations: Array<{ violatedDirective: string; blockedURI: string }> = [];
    const pageErrors: string[] = [];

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

    page.on("pageerror", (err) => pageErrors.push(err.message));

    const resEn = await page.goto("/en", { waitUntil: "networkidle" });
    expect(resEn?.status()).toBe(200);

    const headersEn = resEn?.headers() ?? {};
    const cspEn = headersEn["content-security-policy"];
    const nonceEn = extractNonceFromCsp(cspEn);

    expect(cspEn).toBeTruthy();
    expect(nonceEn).toBeTruthy();
    expect(cspEn).toContain("'strict-dynamic'");
    expect(cspEn).not.toContain("unsafe-eval");
    expect(cspEn).not.toContain("challenges.cloudflare.com");
    expect(cspEn).toContain("object-src 'none'");
    expect(cspEn).toContain("frame-ancestors 'none'");
    expect(headersEn["cache-control"]).toBe("no-store, private");
    expect(headersEn["x-frame-options"]).toBe("DENY");
    expect(headersEn["x-content-type-options"]).toBe("nosniff");
    expect(headersEn["referrer-policy"]).toBe("strict-origin-when-cross-origin");
    expect(headersEn["permissions-policy"]).toContain("camera=()");
    expect(headersEn["x-powered-by"]).toBeUndefined();
    expect(headersEn["x-request-id"]).toBeTruthy();

    const enViolations = await page.evaluate(
      () =>
        ((window as unknown as Record<string, unknown>).__cspViolations as Array<{
          violatedDirective: string;
          blockedURI: string;
        }>) ?? [],
    );
    violations.push(...enViolations);

    const resTh = await page.goto("/th", { waitUntil: "networkidle" });
    expect(resTh?.status()).toBe(200);
    const cspTh = resTh?.headers()["content-security-policy"];
    const nonceTh = extractNonceFromCsp(cspTh);

    expect(nonceTh).toBeTruthy();
    expect(nonceTh).not.toBe(nonceEn);

    const thViolations = await page.evaluate(
      () =>
        ((window as unknown as Record<string, unknown>).__cspViolations as Array<{
          violatedDirective: string;
          blockedURI: string;
        }>) ?? [],
    );
    violations.push(...thViolations);

    expect(violations).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test("blocks X-Forwarded-Host & double-slash Link poisoning, enforces encoded route policies, and covers extension paths", async ({
    request,
  }) => {
    const spoofed = await request.get("/en", {
      headers: {
        "x-nonce": "attacker-fixed-nonce",
        "x-user-id": "admin-spoof",
        "x-role": "admin",
        "x-forwarded-host": "evil.example",
        "x-forwarded-proto": "https",
        "x-middleware-subrequest": "src/proxy:src/proxy",
      },
    });
    expect(spoofed.status()).toBe(200);
    const csp = spoofed.headers()["content-security-policy"] ?? "";
    expect(csp).not.toContain("attacker-fixed-nonce");
    expect(extractNonceFromCsp(csp)).toBeTruthy();
    expect(spoofed.headers().link ?? "").not.toContain("evil.example");
    expect(spoofed.headers()["cache-control"]).toBe("no-store, private");

    // Double-slash Link poisoning defense (Next.js 308s // to single slash, and final response is hardened)
    const doubleSlashRaw = await request.get("/en//evil.example", { maxRedirects: 0 });
    expect(doubleSlashRaw.headers().link ?? "").not.toContain("evil.example");
    const doubleSlashFinal = await request.get("/en//evil.example");
    expect(doubleSlashFinal.headers().link ?? "").not.toContain("evil.example");
    expect(doubleSlashFinal.headers()["x-frame-options"]).toBe("DENY");

    // Encoded reset-password path still gets no-referrer and non-public no-store/private cache
    const encodedReset = await request.get("/en/auth/%72eset-password", { maxRedirects: 0 });
    expect(encodedReset.headers()["referrer-policy"]).toBe("no-referrer");
    const encodedResetCc = encodedReset.headers()["cache-control"] ?? "";
    expect(encodedResetCc).toContain("no-store");
    expect(encodedResetCc).toContain("private");
    expect(encodedResetCc).not.toContain("public");

    // Extension & unanchored filename matcher bypass defenses
    const apiPng = await request.get("/api/v1/assets/foo.png", { maxRedirects: 0 });
    expect(apiPng.headers()["x-frame-options"]).toBe("DENY");
    expect(apiPng.headers()["x-content-type-options"]).toBe("nosniff");

    const robotsSubpath = await request.get("/robots.txt/anything", { maxRedirects: 0 });
    expect(robotsSubpath.headers()["x-frame-options"]).toBe("DENY");
    expect(robotsSubpath.headers()["x-content-type-options"]).toBe("nosniff");

    const secTxt = await request.get("/.well-known/security.txt");
    expect(secTxt.status()).toBe(200);
    expect(secTxt.headers()["x-frame-options"]).toBe("DENY");
    expect(secTxt.headers()["referrer-policy"]).toBe("no-referrer");
    expect(secTxt.headers()["content-security-policy"]).toContain("default-src 'none'");
  });

  test("redirects / to locale route with security headers", async ({ request }) => {
    const rootRes = await request.get("/", { maxRedirects: 0 });
    expect(rootRes.status()).toBeGreaterThanOrEqual(300);
    expect(rootRes.status()).toBeLessThan(400);
    expect(rootRes.headers().location).toMatch(/\/(en|th)$/);
    expect(rootRes.headers()["x-frame-options"]).toBe("DENY");
    expect(rootRes.headers()["x-content-type-options"]).toBe("nosniff");
  });
});
