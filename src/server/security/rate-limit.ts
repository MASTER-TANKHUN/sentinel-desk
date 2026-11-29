import "server-only";
import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

export interface RateLimitWindow {
  limit: number;
  windowMs: number;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtMs: number;
  retryAfterSeconds: number;
}

export interface RateLimiter {
  consume(bucket: string, key: string, opts: RateLimitWindow): Promise<RateLimitResult>;
}

export const ROUTE_RATE_LIMITS = {
  loginIp: { limit: 20, windowMs: 15 * 60_000 },
  loginEmailIp: { limit: 8, windowMs: 15 * 60_000 },
  signupIp: { limit: 5, windowMs: 60 * 60_000 },
  forgotPasswordIp: { limit: 5, windowMs: 60 * 60_000 },
  mfaVerify: { limit: 10, windowMs: 15 * 60_000 },
  refresh: { limit: 30, windowMs: 15 * 60_000 },
  patApi: { limit: 120, windowMs: 60_000 },
  evidenceReveal: { limit: 20, windowMs: 15 * 60_000 },
} as const satisfies Record<string, RateLimitWindow>;

export type RouteRateLimitBucket = keyof typeof ROUTE_RATE_LIMITS;

export interface LocalRateLimiterOptions {
  now?: () => number;
  maxEntries?: number;
}

export class LocalSlidingWindowRateLimiter implements RateLimiter {
  private readonly store = new Map<string, number[]>();
  private readonly now: () => number;
  private readonly maxEntries: number;

  constructor(options: LocalRateLimiterOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.maxEntries = options.maxEntries ?? 10_000;
  }

  private evictIfNeeded(nowMs: number, windowMs: number): void {
    if (this.store.size < this.maxEntries) {
      return;
    }
    const cutoff = nowMs - windowMs;
    for (const [k, timestamps] of this.store) {
      const latest = timestamps.at(-1);
      if (latest === undefined || latest <= cutoff) {
        this.store.delete(k);
      }
      if (this.store.size < this.maxEntries) {
        return;
      }
    }
    // If still full under sustained unique-key flood, drop oldest Map insertion key
    const firstKey = this.store.keys().next().value;
    if (firstKey !== undefined) {
      this.store.delete(firstKey);
    }
  }

  async consume(bucket: string, key: string, opts: RateLimitWindow): Promise<RateLimitResult> {
    if (opts.limit < 1 || opts.windowMs < 1) {
      throw new Error("Rate limit and windowMs must be positive numbers.");
    }

    const nowMs = this.now();
    const cutoff = nowMs - opts.windowMs;
    const compositeKey = `${bucket}:${key}`;

    const existing = this.store.get(compositeKey);
    const active = existing ? existing.filter((ts) => ts > cutoff) : [];

    if (active.length >= opts.limit) {
      const oldestActive = active.at(0) ?? nowMs;
      const resetAtMs = oldestActive + opts.windowMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));
      this.store.set(compositeKey, active);
      return {
        allowed: false,
        limit: opts.limit,
        remaining: 0,
        resetAtMs,
        retryAfterSeconds,
      };
    }

    if (!existing) {
      this.evictIfNeeded(nowMs, opts.windowMs);
    }
    active.push(nowMs);
    this.store.set(compositeKey, active);

    const oldestActive = active.at(0) ?? nowMs;
    return {
      allowed: true,
      limit: opts.limit,
      remaining: Math.max(0, opts.limit - active.length),
      resetAtMs: oldestActive + opts.windowMs,
      retryAfterSeconds: 0,
    };
  }
}

export interface UpstashLimitResponse {
  success: boolean;
  limit: number;
  remaining: number;
  reset: number;
}

export interface UpstashRateLimiterOptions {
  url?: string;
  token?: string;
  executeLimit?: (
    identifier: string,
    limit: number,
    windowMs: number,
  ) => Promise<UpstashLimitResponse>;
  now?: () => number;
}

export class UpstashRateLimiter implements RateLimiter {
  private readonly redis: Redis | null;
  private readonly limiters = new Map<string, Ratelimit>();
  private readonly executeLimit?: UpstashRateLimiterOptions["executeLimit"];
  private readonly now: () => number;

  constructor(options: UpstashRateLimiterOptions) {
    this.now = options.now ?? (() => Date.now());
    this.executeLimit = options.executeLimit;
    if (options.executeLimit) {
      this.redis = null;
    } else {
      if (!options.url || !options.token) {
        throw new Error("UpstashRateLimiter requires url and token when executeLimit is absent.");
      }
      this.redis = new Redis({ url: options.url, token: options.token });
    }
  }

  private getOrCreateRatelimit(limit: number, windowMs: number): Ratelimit {
    const cacheKey = `${limit}:${windowMs}`;
    const cached = this.limiters.get(cacheKey);
    if (cached) {
      return cached;
    }
    if (!this.redis) {
      throw new Error("Redis client not initialized.");
    }
    const windowSeconds = Math.max(1, Math.ceil(windowMs / 1000));
    const created = new Ratelimit({
      redis: this.redis,
      limiter: Ratelimit.slidingWindow(limit, `${windowSeconds} s`),
      prefix: "sentineldesk:rl",
    });
    this.limiters.set(cacheKey, created);
    return created;
  }

  async consume(bucket: string, key: string, opts: RateLimitWindow): Promise<RateLimitResult> {
    const identifier = `${bucket}:${key}`;
    const raw = this.executeLimit
      ? await this.executeLimit(identifier, opts.limit, opts.windowMs)
      : await this.getOrCreateRatelimit(opts.limit, opts.windowMs).limit(identifier);

    const nowMs = this.now();
    const retryAfterSeconds = raw.success ? 0 : Math.max(1, Math.ceil((raw.reset - nowMs) / 1000));

    return {
      allowed: raw.success,
      limit: raw.limit,
      remaining: Math.max(0, raw.remaining),
      resetAtMs: raw.reset,
      retryAfterSeconds,
    };
  }
}
