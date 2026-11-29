import { describe, expect, it } from "vitest";
import {
  isForbiddenStaticAsset,
  MODERN_JS_GZIP_BUDGET_KB,
  scanTextForForbiddenLeaks,
} from "../../scripts/scan-client-bundle";

describe("Fix #4 — Hardened Client Bundle & RSC Output Leak Scanner (SEC-3)", () => {
  it("detects all server secret names, @firebase/*, and securetoken endpoints", () => {
    const samples = [
      "const k = 'CSRF_SECRET';",
      "const k = 'IP_HMAC_SECRET';",
      "const k = 'EMAIL_HMAC_SECRET';",
      "const k = 'GCP_SERVICE_ACCOUNT_JSON';",
      "const k = 'RESEND_API_KEY';",
      "const k = 'UPSTASH_REDIS_REST_TOKEN';",
      "const k = 'TURNSTILE_SECRET_KEY';",
      "import '@firebase/app';",
      "fetch('https://securetoken.googleapis.com/v1/token');",
    ];
    for (const sample of samples) {
      expect(
        scanTextForForbiddenLeaks(sample).length,
        `Expected scanner to flag: ${sample}`,
      ).toBeGreaterThan(0);
    }
  });

  it("flags leaked browser source map (.map) files in .next/static", () => {
    expect(isForbiddenStaticAsset(".next/static/chunks/app.js.map")).toBe(true);
    expect(isForbiddenStaticAsset(".next/static/chunks/app.js")).toBe(false);
  });

  it("defines a concrete CI gzipped modern JS budget", () => {
    expect(MODERN_JS_GZIP_BUDGET_KB).toBeGreaterThan(100);
    expect(MODERN_JS_GZIP_BUDGET_KB).toBeLessThanOrEqual(250);
  });
});
