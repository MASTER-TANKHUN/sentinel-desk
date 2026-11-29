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

export const MAX_CACHED_UPSTASH_LIMITERS = 64;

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

function validateRateLimitInputs(bucket: string, key: string, opts: RateLimitWindow): void {
  if (bucket.trim().length === 0 || bucket.length > 128) {
    throw new Error("Rate limit bucket must be a non-empty string.");
  }
  if (key.trim().length === 0 || key.length > 512) {
    throw new Error("Rate limit key must be a non-empty string.");
  }
  if (!Number.isSafeInteger(opts.limit) || opts.limit < 1) {
    throw new Error("Rate limit must be a positive finite integer.");
  }
  if (!Number.isFinite(opts.windowMs) || opts.windowMs < 1) {
    throw new Error("Rate limit windowMs must be a positive finite number.");
  }
}

interface BucketEntry {
  timestamps: number[];
  expiresAtMs: number;
}

export interface LocalRateLimiterOptions {
  now?: () => number;
  maxEntriesPerBucket?: number;
}

export class LocalSlidingWindowRateLimiter implements RateLimiter {
  private readonly buckets = new Map<string, Map<string, BucketEntry>>();
  private readonly now: () => number;
  private readonly maxEntriesPerBucket: number;

  constructor(options: LocalRateLimiterOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.maxEntriesPerBucket = options.maxEntriesPerBucket ?? 10_000;
  }

  private getBucketMap(bucket: string): Map<string, BucketEntry> {
    let bucketMap = this.buckets.get(bucket);
    if (!bucketMap) {
      bucketMap = new Map<string, BucketEntry>();
      this.buckets.set(bucket, bucketMap);
    }
    return bucketMap;
  }

  private sweepExpired(bucketMap: Map<string, BucketEntry>, nowMs: number): number {
    let earliestExpiry = Number.POSITIVE_INFINITY;
    for (const [k, entry] of bucketMap) {
      if (entry.expiresAtMs <= nowMs) {
        bucketMap.delete(k);
      } else if (entry.expiresAtMs < earliestExpiry) {
        earliestExpiry = entry.expiresAtMs;
      }
    }
    return earliestExpiry;
  }

  async consume(bucket: string, key: string, opts: RateLimitWindow): Promise<RateLimitResult> {
    validateRateLimitInputs(bucket, key, opts);

    const nowMs = this.now();
    const cutoff = nowMs - opts.windowMs;
    const bucketMap = this.getBucketMap(bucket);
    const existing = bucketMap.get(key);

    if (!existing && bucketMap.size >= this.maxEntriesPerBucket) {
      const earliestExpiry = this.sweepExpired(bucketMap, nowMs);
      // Fail closed under active unique-key saturation — NEVER evict active blocked entries (F05b)
      if (bucketMap.size >= this.maxEntriesPerBucket) {
        const resetAtMs = Number.isFinite(earliestExpiry) ? earliestExpiry : nowMs + opts.windowMs;
        const retryAfterSeconds = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));
        return {
          allowed: false,
          limit: opts.limit,
          remaining: 0,
          resetAtMs,
          retryAfterSeconds,
        };
      }
    }

    const active = existing ? existing.timestamps.filter((ts) => ts > cutoff) : [];

    if (active.length >= opts.limit) {
      const oldestActive = active.at(0) ?? nowMs;
      const latestActive = active.at(-1) ?? nowMs;
      const resetAtMs = oldestActive + opts.windowMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));
      bucketMap.set(key, { timestamps: active, expiresAtMs: latestActive + opts.windowMs });
      return {
        allowed: false,
        limit: opts.limit,
        remaining: 0,
        resetAtMs,
        retryAfterSeconds,
      };
    }

    active.push(nowMs);
    bucketMap.set(key, { timestamps: active, expiresAtMs: nowMs + opts.windowMs });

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
    if (this.limiters.size >= MAX_CACHED_UPSTASH_LIMITERS) {
      const oldestKey = this.limiters.keys().next().value;
      if (oldestKey !== undefined) {
        this.limiters.delete(oldestKey);
      }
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
    validateRateLimitInputs(bucket, key, opts);
    const identifier = `${encodeURIComponent(bucket)}:${encodeURIComponent(key)}`;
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
