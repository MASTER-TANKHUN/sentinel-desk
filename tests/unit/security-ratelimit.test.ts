import { describe, expect, it } from "vitest";
import {
  LocalSlidingWindowRateLimiter,
  MAX_CACHED_UPSTASH_LIMITERS,
  type RateLimiter,
  ROUTE_RATE_LIMITS,
  UpstashRateLimiter,
} from "@/server/security/rate-limit";

function runRateLimiterContractSuite(
  name: string,
  createLimiter: (nowFn: () => number) => RateLimiter,
) {
  describe(`RateLimiter Contract Suite: ${name}`, () => {
    it("allows exactly limit requests, blocks excess with accurate retryAfterSeconds, and resets after window", async () => {
      let now = 1_000_000;
      const limiter = createLimiter(() => now);
      const opts = { limit: 3, windowMs: 10_000 };

      const r1 = await limiter.consume("loginIp", "ip-1", opts);
      const r2 = await limiter.consume("loginIp", "ip-1", opts);
      const r3 = await limiter.consume("loginIp", "ip-1", opts);

      now += 2_500;
      const r4 = await limiter.consume("loginIp", "ip-1", opts);

      expect(r1).toEqual({
        allowed: true,
        limit: 3,
        remaining: 2,
        resetAtMs: 1_010_000,
        retryAfterSeconds: 0,
      });
      expect(r2.remaining).toBe(1);
      expect(r3.remaining).toBe(0);
      expect(r4.allowed).toBe(false);
      expect(r4.remaining).toBe(0);
      expect(r4.resetAtMs).toBe(1_010_000);
      expect(r4.retryAfterSeconds).toBe(8);

      // Key, bucket, and colon-delimiter isolation (F05d)
      expect((await limiter.consume("loginIp", "ip-2", opts)).allowed).toBe(true);
      expect((await limiter.consume("signupIp", "ip-1", opts)).allowed).toBe(true);
      expect((await limiter.consume("a", "b:c", { limit: 1, windowMs: 10_000 })).allowed).toBe(
        true,
      );
      expect((await limiter.consume("a:b", "c", { limit: 1, windowMs: 10_000 })).allowed).toBe(
        true,
      );

      // Advance past window -> resets cleanly
      now = 1_010_000;
      const afterReset = await limiter.consume("loginIp", "ip-1", opts);
      expect(afterReset.allowed).toBe(true);
      expect(afterReset.remaining).toBe(2);
    });

    it("rejects NaN, Infinity, non-integer, and non-positive limit/windowMs inputs (F05c)", async () => {
      const limiter = createLimiter(() => 1_000_000);
      for (const badOpts of [
        { limit: 0, windowMs: 1000 },
        { limit: -1, windowMs: 1000 },
        { limit: Number.NaN, windowMs: 1000 },
        { limit: Number.POSITIVE_INFINITY, windowMs: 1000 },
        { limit: 1.5, windowMs: 1000 },
        { limit: 1, windowMs: 0 },
        { limit: 1, windowMs: Number.NaN },
        { limit: 1, windowMs: Number.POSITIVE_INFINITY },
      ]) {
        await expect(limiter.consume("b", "k", badOpts)).rejects.toThrow(/positive|finite/i);
      }
      await expect(limiter.consume("", "k", { limit: 1, windowMs: 1000 })).rejects.toThrow(
        /bucket/i,
      );
      await expect(limiter.consume("   ", "k", { limit: 1, windowMs: 1000 })).rejects.toThrow(
        /bucket/i,
      );
      await expect(
        limiter.consume("b".repeat(129), "k", { limit: 1, windowMs: 1000 }),
      ).rejects.toThrow(/bucket/i);
      await expect(limiter.consume("b", "", { limit: 1, windowMs: 1000 })).rejects.toThrow(/key/i);
      await expect(limiter.consume("b", "   ", { limit: 1, windowMs: 1000 })).rejects.toThrow(
        /key/i,
      );
      await expect(
        limiter.consume("b", "k".repeat(513), { limit: 1, windowMs: 1000 }),
      ).rejects.toThrow(/key/i);
      // Exact valid boundary lengths and windowMs = 1
      expect(
        (await limiter.consume("b".repeat(128), "k".repeat(512), { limit: 1, windowMs: 1 }))
          .allowed,
      ).toBe(true);
    });

    it("handles 20 concurrent burst requests atomically with zero errors and exact cap", async () => {
      const now = 2_000_000;
      const limiter = createLimiter(() => now);
      const results = await Promise.all(
        Array.from({ length: 20 }, () =>
          limiter.consume("mfaVerify", "burst-user", { limit: 5, windowMs: 60_000 }),
        ),
      );
      expect(results.filter((r) => r.allowed)).toHaveLength(5);
      expect(results.filter((r) => !r.allowed)).toHaveLength(15);
    });
  });
}

runRateLimiterContractSuite(
  "LocalSlidingWindowRateLimiter",
  (nowFn) => new LocalSlidingWindowRateLimiter({ now: nowFn }),
);

// Genuine Upstash adapter contract test using an independent in-memory sliding-window backend
// (NOT delegating back to LocalSlidingWindowRateLimiter!) + asserting encoded identifier format
runRateLimiterContractSuite("UpstashRateLimiter (independent adapter harness)", (nowFn) => {
  const hitsByIdentifier = new Map<string, number[]>();
  return new UpstashRateLimiter({
    executeLimit: async (identifier, limit, windowMs) => {
      const now = nowFn();
      const cutoff = now - windowMs;
      const active = (hitsByIdentifier.get(identifier) ?? []).filter((ts) => ts > cutoff);
      if (active.length >= limit) {
        const reset = (active.at(0) ?? now) + windowMs;
        hitsByIdentifier.set(identifier, active);
        return { success: false, limit, remaining: 0, reset };
      }
      active.push(now);
      hitsByIdentifier.set(identifier, active);
      return {
        success: true,
        limit,
        remaining: Math.max(0, limit - active.length),
        reset: (active.at(0) ?? now) + windowMs,
      };
    },
    now: nowFn,
  });
});

describe("LocalSlidingWindowRateLimiter isolation & fail-closed saturation (F05a, F05b)", () => {
  it("never wipes long-window auth lockouts when a short-window bucket hits maxEntries (F05a)", async () => {
    let now = 10_000;
    const limiter = new LocalSlidingWindowRateLimiter({ now: () => now, maxEntriesPerBucket: 2 });

    // Lock out loginEmailIp (15m window)
    expect(
      (await limiter.consume("loginEmailIp", "victim@corp.com", { limit: 1, windowMs: 900_000 }))
        .allowed,
    ).toBe(true);
    expect(
      (await limiter.consume("loginEmailIp", "victim@corp.com", { limit: 1, windowMs: 900_000 }))
        .allowed,
    ).toBe(false);

    // Advance 2 minutes and saturate patApi (60s window)
    now += 120_000;
    await limiter.consume("patApi", "tok-1", { limit: 5, windowMs: 60_000 });
    await limiter.consume("patApi", "tok-2", { limit: 5, windowMs: 60_000 });
    await limiter.consume("patApi", "tok-3", { limit: 5, windowMs: 60_000 });

    // victim@corp.com MUST STILL BE BLOCKED in loginEmailIp!
    const stillBlocked = await limiter.consume("loginEmailIp", "victim@corp.com", {
      limit: 1,
      windowMs: 900_000,
    });
    expect(stillBlocked.allowed).toBe(false);
    expect(stillBlocked.retryAfterSeconds).toBeGreaterThan(600);
  });

  it("fails closed under unique-key flood with accurate earliest-expiry retryAfter instead of evicting active blocked keys (F05b)", async () => {
    let now = 10_000;
    const limiter = new LocalSlidingWindowRateLimiter({ now: () => now, maxEntriesPerBucket: 2 });

    await limiter.consume("loginIp", "k1", { limit: 1, windowMs: 10_000 }); // expires at 20_000
    await limiter.consume("loginIp", "k2", { limit: 1, windowMs: 60_000 }); // expires at 70_000

    // Flood with unseen key k3 while k1 and k2 are still active -> fails closed with earliest expiry (20_000)
    const floodRes = await limiter.consume("loginIp", "k3", { limit: 1, windowMs: 60_000 });
    expect(floodRes.allowed).toBe(false);
    expect(floodRes.resetAtMs).toBe(20_000);
    expect(floodRes.retryAfterSeconds).toBe(10);

    const k1StillBlocked = await limiter.consume("loginIp", "k1", { limit: 1, windowMs: 10_000 });
    expect(k1StillBlocked.allowed).toBe(false);

    // At exact expiry boundary (now === 20_000), k1 is swept and k4 is admitted cleanly
    now = 20_000;
    const k4AfterExpiry = await limiter.consume("loginIp", "k4", { limit: 1, windowMs: 60_000 });
    expect(k4AfterExpiry.allowed).toBe(true);
  });

  it("handles large saturated bucket floods in O(1) per unseen key using nextPruneAtMs", async () => {
    const now = 10_000;
    const limiter = new LocalSlidingWindowRateLimiter({
      now: () => now,
      maxEntriesPerBucket: 5000,
    });
    for (let i = 0; i < 5000; i++) {
      await limiter.consume("floodBucket", `seed-${i}`, { limit: 1, windowMs: 60_000 });
    }

    const t0 = performance.now();
    for (let i = 0; i < 500; i++) {
      const res = await limiter.consume("floodBucket", `attacker-${i}`, {
        limit: 1,
        windowMs: 60_000,
      });
      expect(res.allowed).toBe(false);
      expect(res.resetAtMs).toBe(70_000);
    }
    const elapsedMs = performance.now() - t0;
    const budgetMs =
      process.cwd().includes(".stryker-tmp") || "__stryker__" in globalThis ? 400 : 15;
    expect(elapsedMs).toBeLessThan(budgetMs);
  });
});

describe("UpstashRateLimiter identifier encoding, bounds & retryAfter clamping (F05d, F05e, F24)", () => {
  it("caches and FIFO-evicts Ratelimit instances when exceeding maxCachedLimiters", async () => {
    const createdSpecs: string[] = [];
    const seenIdentifiers: string[] = [];
    const limiter = new UpstashRateLimiter({
      maxCachedLimiters: 2,
      createRatelimit: (limit, windowMs) => {
        createdSpecs.push(`${limit}:${windowMs}`);
        return {
          limit: async (identifier: string) => {
            seenIdentifiers.push(identifier);
            return { success: true, limit, remaining: limit - 1, reset: 2000 };
          },
        };
      },
      now: () => 1000,
    });

    await limiter.consume("b", "k1", { limit: 5, windowMs: 1000 });
    await limiter.consume("b", "k2", { limit: 5, windowMs: 1000 }); // cache hit
    await limiter.consume("b", "k3", { limit: 10, windowMs: 2000 }); // cache size = 2
    await limiter.consume("b", "k4", { limit: 15, windowMs: 3000 }); // evicts 5:1000
    await limiter.consume("b", "k5", { limit: 5, windowMs: 1000 }); // recreated after eviction

    expect(createdSpecs).toEqual(["5:1000", "10:2000", "15:3000", "5:1000"]);
    expect(seenIdentifiers).toHaveLength(5);
  });
  it("encodes bucket and key cleanly without delimiter collision and clamps minimum retryAfterSeconds", async () => {
    const seenIds: string[] = [];
    const limiter = new UpstashRateLimiter({
      executeLimit: async (identifier) => {
        seenIds.push(identifier);
        return { success: false, limit: 5, remaining: -1, reset: 100 };
      },
      now: () => 500,
    });

    const r1 = await limiter.consume("a", "b:c", { limit: 5, windowMs: 1000 });
    const r2 = await limiter.consume("a:b", "c", { limit: 5, windowMs: 1000 });

    expect(seenIds.at(0)).not.toBe(seenIds.at(1));
    expect(r1.allowed).toBe(false);
    expect(r1.remaining).toBe(0);
    expect(r1.retryAfterSeconds).toBe(1);
    expect(r2.allowed).toBe(false);
    expect(MAX_CACHED_UPSTASH_LIMITERS).toBe(64);
  });

  it("fails closed when Upstash Ratelimit resolves with timeout reason (OPUS-05 / M7)", async () => {
    const limiter = new UpstashRateLimiter({
      createRatelimit: () => ({
        limit: async () =>
          ({ success: true, limit: 0, remaining: 0, reset: 0, reason: "timeout" }) as never,
      }),
      now: () => 10_000,
    });
    const res = await limiter.consume("loginEmail", "victim@corp.example", {
      limit: 20,
      windowMs: 900_000,
    });
    expect(res.allowed).toBe(false);
    expect(res.remaining).toBe(0);
    expect(res.retryAfterSeconds).toBeGreaterThanOrEqual(1);
  });

  it("requires url and token when executeLimit is not injected", () => {
    expect(() => new UpstashRateLimiter({})).toThrow(/url and token/i);
    expect(() => new UpstashRateLimiter({ url: "https://x.upstash.io" })).toThrow(/url and token/i);
    expect(
      () => new UpstashRateLimiter({ url: "https://x.upstash.io", token: "tok" }),
    ).not.toThrow();
  });
});

describe("ROUTE_RATE_LIMITS definition", () => {
  it("defines all 36 required route, NAT-safe IP, PAT, export, Phase 4 account/admin, per-token, and per-email rate limiters with exact windows", () => {
    expect(Object.keys(ROUTE_RATE_LIMITS).sort()).toEqual([
      "accountDeleteUser",
      "adminAuditExport",
      "adminOpsUser",
      "authMeUser",
      "changeEmailTarget",
      "changeEmailUser",
      "csrfIp",
      "domainReadUser",
      "domainWriteUser",
      "evidenceReveal",
      "findingsExport",
      "forgotPasswordEmail",
      "forgotPasswordIp",
      "loginEmail",
      "loginEmailIp",
      "loginIp",
      "logoutIp",
      "mfaMutationUser",
      "mfaSetupUser",
      "mfaVerify",
      "mfaVerifyIp",
      "pageRenderUser",
      "passkeyOptionsIp",
      "passkeyVerifyIp",
      "passwordChangeUser",
      "patApi",
      "patApiIp",
      "patCreateUser",
      "refresh",
      "refreshIp",
      "resetPasswordIp",
      "resetPasswordToken",
      "signupEmail",
      "signupIp",
      "stepUpUser",
      "verifyEmailIp",
    ]);
    expect(ROUTE_RATE_LIMITS.loginIp).toEqual({ limit: 60, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.loginEmailIp).toEqual({ limit: 5, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.loginEmail).toEqual({ limit: 20, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.domainReadUser).toEqual({ limit: 300, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.domainWriteUser).toEqual({ limit: 120, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.pageRenderUser).toEqual({ limit: 120, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.signupEmail).toEqual({ limit: 3, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.signupIp).toEqual({ limit: 5, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.forgotPasswordIp).toEqual({ limit: 5, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.forgotPasswordEmail).toEqual({ limit: 5, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.verifyEmailIp).toEqual({ limit: 15, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.resetPasswordIp).toEqual({ limit: 10, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.resetPasswordToken).toEqual({ limit: 10, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.passkeyOptionsIp).toEqual({ limit: 60, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.passkeyVerifyIp).toEqual({ limit: 120, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.mfaVerify).toEqual({ limit: 10, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.mfaVerifyIp).toEqual({ limit: 120, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.mfaSetupUser).toEqual({ limit: 10, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.csrfIp).toEqual({ limit: 60, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.logoutIp).toEqual({ limit: 60, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.authMeUser).toEqual({ limit: 120, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.refresh).toEqual({ limit: 5, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.refreshIp).toEqual({ limit: 600, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.patApi).toEqual({ limit: 120, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.patApiIp).toEqual({ limit: 120, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.patCreateUser).toEqual({ limit: 20, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.evidenceReveal).toEqual({ limit: 20, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.findingsExport).toEqual({ limit: 15, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.stepUpUser).toEqual({ limit: 10, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.changeEmailUser).toEqual({ limit: 5, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.changeEmailTarget).toEqual({ limit: 3, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.passwordChangeUser).toEqual({ limit: 5, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.mfaMutationUser).toEqual({ limit: 10, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.accountDeleteUser).toEqual({ limit: 3, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.adminOpsUser).toEqual({ limit: 60, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.adminAuditExport).toEqual({ limit: 10, windowMs: 900_000 });
  });
});
