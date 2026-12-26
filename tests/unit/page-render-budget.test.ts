import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { VerifiedSession } from "@/server/auth/session";
import { requireWorkspacePage, requireWorkspacePageSession } from "@/server/domain/page-session";
import {
  LocalSlidingWindowRateLimiter,
  type RateLimiter,
  ROUTE_RATE_LIMITS,
} from "@/server/security/rate-limit";

const signedIn = vi.hoisted(() => ({ uid: "usr_1" }));
vi.mock("@/server/auth/session", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/server/auth/session")>()),
  requireSession: async () => ({ uid: signedIn.uid }) as VerifiedSession,
}));

const LIMIT = ROUTE_RATE_LIMITS.pageRenderUser.limit;
const WORKSPACE_ROUTES = path.resolve(import.meta.dirname, "../../src/app/[locale]/app");
const useLimiter = (limiter: RateLimiter | undefined) =>
  Object.assign(globalThis, { __sentinelDeskRateLimiter: limiter });
const openPage = () => requireWorkspacePage("en", "/en/app");

describe("Server-rendered workspace pages have a per-user budget", () => {
  beforeEach(() => {
    signedIn.uid = "usr_1";
    useLimiter(new LocalSlidingWindowRateLimiter());
  });
  afterEach(() => {
    useLimiter(undefined);
  });

  it("refuses the render after the budget without throwing HTTP 500, and only for that user (BUG-03)", async () => {
    for (let i = 0; i < LIMIT; i++) {
      const res = await openPage();
      expect(res.ok).toBe(true);
      if (res.ok) expect(res.session.uid).toBe("usr_1");
    }
    const throttled = await openPage();
    expect(throttled.ok).toBe(false);
    if (!throttled.ok) {
      expect(throttled.locale).toBe("en");
      expect(throttled.retryAfterSeconds).toBeGreaterThanOrEqual(1);
    }

    signedIn.uid = "usr_2";
    const otherUser = await openPage();
    expect(otherUser.ok).toBe(true);
    if (otherUser.ok) expect(otherUser.session.uid).toBe("usr_2");
  });

  it("does not charge the layout, which <Link> prefetch renders ahead of navigation", async () => {
    for (let i = 0; i < LIMIT * 2; i++) {
      await requireWorkspacePageSession("en", "/en/app");
    }
    const res = await openPage();
    expect(res.ok).toBe(true);
    if (res.ok) expect(res.session.uid).toBe("usr_1");
  });

  it("keeps pages open when the limiter backend is down", async () => {
    useLimiter({
      consume: async () => ({
        allowed: false,
        limit: LIMIT,
        remaining: 0,
        resetAtMs: 0,
        retryAfterSeconds: 5,
        unavailable: true,
      }),
    });
    const res = await openPage();
    expect(res.ok).toBe(true);
    if (res.ok) expect(res.session.uid).toBe("usr_1");
  });

  it("covers every page under /app and renders WorkspaceRateLimited on !page.ok (BUG-03)", () => {
    const pages = fs
      .readdirSync(WORKSPACE_ROUTES, { recursive: true, encoding: "utf8" })
      .filter((file) => path.basename(file) === "page.tsx");
    expect(pages.length).toBeGreaterThanOrEqual(10);
    for (const page of pages) {
      const source = fs.readFileSync(path.join(WORKSPACE_ROUTES, page), "utf8");
      expect(source, page).toMatch(/await requireWorkspacePage\(/);
      expect(source, page).toMatch(/<WorkspaceRateLimited\b/);
    }
  });
});
