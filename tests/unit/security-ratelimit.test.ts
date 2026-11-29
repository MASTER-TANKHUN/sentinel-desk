import { describe, expect, it } from "vitest";
import {
  LocalSlidingWindowRateLimiter,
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

      // Different key or bucket stays isolated
      const otherKey = await limiter.consume("loginIp", "ip-2", opts);
      const otherBucket = await limiter.consume("signupIp", "ip-1", opts);
      expect(otherKey.allowed).toBe(true);
      expect(otherBucket.allowed).toBe(true);

      // Exactly at window boundary (ts === cutoff) should expire old entries
      now = 1_010_000;
      const afterReset = await limiter.consume("loginIp", "ip-1", opts);
      expect(afterReset.allowed).toBe(true);
      expect(afterReset.remaining).toBe(2);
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

runRateLimiterContractSuite("UpstashRateLimiter (adapter contract)", (nowFn) => {
  const backing = new LocalSlidingWindowRateLimiter({ now: nowFn });
  return new UpstashRateLimiter({
    executeLimit: async (identifier, limit, windowMs) => {
      const sep = identifier.indexOf(":");
      const bucket = identifier.slice(0, sep);
      const key = identifier.slice(sep + 1);
      const res = await backing.consume(bucket, key, { limit, windowMs });
      return {
        success: res.allowed,
        limit: res.limit,
        remaining: res.remaining,
        reset: res.resetAtMs,
      };
    },
    now: nowFn,
  });
});

describe("LocalSlidingWindowRateLimiter edge cases and DoS eviction", () => {
  it("validates positive limit and windowMs", async () => {
    const limiter = new LocalSlidingWindowRateLimiter();
    await expect(limiter.consume("b", "k", { limit: 0, windowMs: 1000 })).rejects.toThrow(
      /positive/i,
    );
    await expect(limiter.consume("b", "k", { limit: 1, windowMs: 0 })).rejects.toThrow(/positive/i);
  });

  it("evicts expired entries first and drops oldest active entry when maxEntries is reached", async () => {
    let now = 10_000;
    const limiter = new LocalSlidingWindowRateLimiter({ now: () => now, maxEntries: 2 });

    await limiter.consume("b", "k1", { limit: 1, windowMs: 1_000 });
    await limiter.consume("b", "k2", { limit: 1, windowMs: 1_000 });

    // Still within window: adding k3 must drop oldest active key (k1) so k1 is fresh again
    await limiter.consume("b", "k3", { limit: 1, windowMs: 1_000 });
    const k1AfterDrop = await limiter.consume("b", "k1", { limit: 1, windowMs: 1_000 });
    expect(k1AfterDrop.allowed).toBe(true);

    // After window expires, adding a new key evicts expired entries cleanly
    now += 2_000;
    const k4 = await limiter.consume("b", "k4", { limit: 1, windowMs: 1_000 });
    expect(k4.allowed).toBe(true);
    expect(k4.resetAtMs).toBe(now + 1_000);
  });

  it("clamps minimum retryAfterSeconds to 1 when reset is in the past", async () => {
    const limiter = new UpstashRateLimiter({
      executeLimit: async () => ({ success: false, limit: 5, remaining: -1, reset: 100 }),
      now: () => 500,
    });
    const res = await limiter.consume("b", "k", { limit: 5, windowMs: 1000 });
    expect(res.allowed).toBe(false);
    expect(res.remaining).toBe(0);
    expect(res.retryAfterSeconds).toBe(1);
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
  it("defines all 8 required route-specific rate limiters with exact windows", () => {
    expect(Object.keys(ROUTE_RATE_LIMITS).sort()).toEqual([
      "evidenceReveal",
      "forgotPasswordIp",
      "loginEmailIp",
      "loginIp",
      "mfaVerify",
      "patApi",
      "refresh",
      "signupIp",
    ]);
    expect(ROUTE_RATE_LIMITS.loginIp).toEqual({ limit: 20, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.loginEmailIp).toEqual({ limit: 8, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.signupIp).toEqual({ limit: 5, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.forgotPasswordIp).toEqual({ limit: 5, windowMs: 3_600_000 });
    expect(ROUTE_RATE_LIMITS.mfaVerify).toEqual({ limit: 10, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.refresh).toEqual({ limit: 30, windowMs: 900_000 });
    expect(ROUTE_RATE_LIMITS.patApi).toEqual({ limit: 120, windowMs: 60_000 });
    expect(ROUTE_RATE_LIMITS.evidenceReveal).toEqual({ limit: 20, windowMs: 900_000 });
  });
});
