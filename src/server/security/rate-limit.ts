import "server-only";
import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";
import { getSecurityLogger } from "./logger";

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
  /** The backend did not answer. Denied by default; abuse budgets of signed-in users may let it pass. */
  unavailable?: boolean;
}

export interface RateLimiter {
  consume(bucket: string, key: string, opts: RateLimitWindow): Promise<RateLimitResult>;
}

export const MAX_CACHED_UPSTASH_LIMITERS = 64;

export const UPSTASH_RATELIMIT_TIMEOUT_MS = 3_000;
export const UPSTASH_TIMEOUT_RETRY_AFTER_SECONDS = 5;

export const ROUTE_RATE_LIMITS = {
  loginIp: { limit: 60, windowMs: 15 * 60_000 },
  loginEmailIp: { limit: 5, windowMs: 15 * 60_000 },
  loginEmail: { limit: 20, windowMs: 15 * 60_000 },
  signupIp: { limit: 5, windowMs: 60 * 60_000 },
  signupEmail: { limit: 3, windowMs: 60 * 60_000 },
  forgotPasswordIp: { limit: 5, windowMs: 60 * 60_000 },
  forgotPasswordEmail: { limit: 5, windowMs: 60 * 60_000 },
  verifyEmailIp: { limit: 15, windowMs: 15 * 60_000 },
  resetPasswordIp: { limit: 10, windowMs: 15 * 60_000 },
  resetPasswordToken: { limit: 10, windowMs: 15 * 60_000 },
  passkeyOptionsIp: { limit: 60, windowMs: 15 * 60_000 },
  passkeyVerifyIp: { limit: 120, windowMs: 15 * 60_000 },
  mfaVerify: { limit: 10, windowMs: 15 * 60_000 },
  mfaVerifyIp: { limit: 120, windowMs: 15 * 60_000 },
  mfaSetupUser: { limit: 10, windowMs: 15 * 60_000 },
  csrfIp: { limit: 60, windowMs: 60_000 },
  logoutIp: { limit: 60, windowMs: 15 * 60_000 },
  authMeUser: { limit: 120, windowMs: 60_000 },
  refresh: { limit: 5, windowMs: 60_000 },
  refreshIp: { limit: 600, windowMs: 15 * 60_000 },
  patApi: { limit: 120, windowMs: 60_000 },
  patApiIp: { limit: 120, windowMs: 60_000 },
  domainReadUser: { limit: 300, windowMs: 60_000 },
  domainWriteUser: { limit: 120, windowMs: 60_000 },
  pageRenderUser: { limit: 120, windowMs: 60_000 },
  patCreateUser: { limit: 20, windowMs: 15 * 60_000 },
  evidenceReveal: { limit: 20, windowMs: 15 * 60_000 },
  findingsExport: { limit: 15, windowMs: 15 * 60_000 },
  stepUpUser: { limit: 10, windowMs: 15 * 60_000 },
  changeEmailUser: { limit: 5, windowMs: 60 * 60_000 },
  changeEmailTarget: { limit: 3, windowMs: 60 * 60_000 },
  passwordChangeUser: { limit: 5, windowMs: 60 * 60_000 },
  mfaMutationUser: { limit: 10, windowMs: 15 * 60_000 },
  accountDeleteUser: { limit: 3, windowMs: 60 * 60_000 },
  adminOpsUser: { limit: 60, windowMs: 15 * 60_000 },
  adminAuditExport: { limit: 10, windowMs: 15 * 60_000 },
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

interface BucketState {
  entries: Map<string, BucketEntry>;
  nextPruneAtMs: number;
}

export interface LocalRateLimiterOptions {
  now?: () => number;
  maxEntriesPerBucket?: number;
}

export class LocalSlidingWindowRateLimiter implements RateLimiter {
  private readonly buckets = new Map<string, BucketState>();
  private readonly now: () => number;
  private readonly maxEntriesPerBucket: number;

  constructor(options: LocalRateLimiterOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.maxEntriesPerBucket = options.maxEntriesPerBucket ?? 10_000;
  }

  private getBucketState(bucket: string): BucketState {
    let state = this.buckets.get(bucket);
    if (!state) {
      state = { entries: new Map<string, BucketEntry>(), nextPruneAtMs: Number.POSITIVE_INFINITY };
      this.buckets.set(bucket, state);
    }
    return state;
  }

  private sweepExpired(state: BucketState, nowMs: number): number {
    let earliestExpiry = Number.POSITIVE_INFINITY;
    for (const [k, entry] of state.entries) {
      if (entry.expiresAtMs <= nowMs) {
        state.entries.delete(k);
      } else if (entry.expiresAtMs < earliestExpiry) {
        earliestExpiry = entry.expiresAtMs;
      }
    }
    state.nextPruneAtMs = earliestExpiry;
    return earliestExpiry;
  }

  async consume(bucket: string, key: string, opts: RateLimitWindow): Promise<RateLimitResult> {
    validateRateLimitInputs(bucket, key, opts);

    const nowMs = this.now();
    const cutoff = nowMs - opts.windowMs;
    const state = this.getBucketState(bucket);
    const bucketMap = state.entries;
    const existing = bucketMap.get(key);

    if (!existing && bucketMap.size >= this.maxEntriesPerBucket) {
      const earliestExpiry =
        nowMs >= state.nextPruneAtMs ? this.sweepExpired(state, nowMs) : state.nextPruneAtMs;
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
      const expiresAtMs = latestActive + opts.windowMs;
      const resetAtMs = oldestActive + opts.windowMs;
      const retryAfterSeconds = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1000));
      bucketMap.set(key, { timestamps: active, expiresAtMs });
      if (expiresAtMs < state.nextPruneAtMs) {
        state.nextPruneAtMs = expiresAtMs;
      }
      return {
        allowed: false,
        limit: opts.limit,
        remaining: 0,
        resetAtMs,
        retryAfterSeconds,
      };
    }

    active.push(nowMs);
    const expiresAtMs = nowMs + opts.windowMs;
    bucketMap.set(key, { timestamps: active, expiresAtMs });
    if (expiresAtMs < state.nextPruneAtMs) {
      state.nextPruneAtMs = expiresAtMs;
    }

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
  reason?: string;
}

export interface UpstashLimitHandle {
  limit(identifier: string): Promise<UpstashLimitResponse>;
}

export interface UpstashRateLimiterOptions {
  url?: string;
  token?: string;
  executeLimit?: (
    identifier: string,
    limit: number,
    windowMs: number,
  ) => Promise<UpstashLimitResponse>;
  createRatelimit?: (limit: number, windowMs: number) => UpstashLimitHandle;
  maxCachedLimiters?: number;
  now?: () => number;
}

export class UpstashRateLimiter implements RateLimiter {
  private readonly redis: Redis | null;
  private readonly limiters = new Map<string, UpstashLimitHandle>();
  private readonly executeLimit?: UpstashRateLimiterOptions["executeLimit"];
  private readonly createRatelimit?: UpstashRateLimiterOptions["createRatelimit"];
  private readonly maxCachedLimiters: number;
  private readonly now: () => number;

  constructor(options: UpstashRateLimiterOptions) {
    this.now = options.now ?? (() => Date.now());
    this.executeLimit = options.executeLimit;
    this.createRatelimit = options.createRatelimit;
    this.maxCachedLimiters = options.maxCachedLimiters ?? MAX_CACHED_UPSTASH_LIMITERS;
    if (options.executeLimit || options.createRatelimit) {
      this.redis = null;
    } else {
      if (!options.url || !options.token) {
        throw new Error("UpstashRateLimiter requires url and token when executeLimit is absent.");
      }
      // DG-M4: Bound Redis retries + attach AbortSignal so @upstash/ratelimit timeout never leaves
      // an orphaned retrying promise that triggers unhandledRejection crashes on Node.js 26+.
      this.redis = new Redis({
        url: options.url,
        token: options.token,
        retry: { retries: 1, backoff: () => 200 },
        signal: () => AbortSignal.timeout(UPSTASH_RATELIMIT_TIMEOUT_MS),
      });
    }
  }

  private getOrCreateRatelimit(limit: number, windowMs: number): UpstashLimitHandle {
    const cacheKey = `${limit}:${windowMs}`;
    const cached = this.limiters.get(cacheKey);
    if (cached) {
      return cached;
    }
    if (this.limiters.size >= this.maxCachedLimiters) {
      const oldestKey = this.limiters.keys().next().value;
      if (oldestKey !== undefined) {
        this.limiters.delete(oldestKey);
      }
    }
    let created: UpstashLimitHandle;
    if (this.createRatelimit) {
      created = this.createRatelimit(limit, windowMs);
    } else {
      if (!this.redis) {
        throw new Error("Redis client not initialized.");
      }
      const windowSeconds = Math.max(1, Math.ceil(windowMs / 1000));
      created = new Ratelimit({
        redis: this.redis,
        limiter: Ratelimit.slidingWindow(limit, `${windowSeconds} s`),
        prefix: "sentineldesk:rl",
        timeout: UPSTASH_RATELIMIT_TIMEOUT_MS,
      });
    }
    this.limiters.set(cacheKey, created);
    return created;
  }

  async consume(bucket: string, key: string, opts: RateLimitWindow): Promise<RateLimitResult> {
    validateRateLimitInputs(bucket, key, opts);
    const identifier = `${encodeURIComponent(bucket)}:${encodeURIComponent(key)}`;
    const nowMs = this.now();
    let raw: Awaited<ReturnType<UpstashLimitHandle["limit"]>>;
    try {
      raw = this.executeLimit
        ? await this.executeLimit(identifier, opts.limit, opts.windowMs)
        : await this.getOrCreateRatelimit(opts.limit, opts.windowMs).limit(identifier);
    } catch (err) {
      // DG-M4: Fail closed with clean 429 + Retry-After instead of leaking raw UpstashError as 500
      getSecurityLogger().warn(
        { bucket, errName: err instanceof Error ? err.name : "UnknownError" },
        "upstash_ratelimit_error_fail_closed",
      );
      return {
        allowed: false,
        limit: opts.limit,
        remaining: 0,
        resetAtMs: nowMs + UPSTASH_TIMEOUT_RETRY_AFTER_SECONDS * 1000,
        retryAfterSeconds: UPSTASH_TIMEOUT_RETRY_AFTER_SECONDS,
        unavailable: true,
      };
    }

    // OPUS-05 / M7: @upstash/ratelimit resolves { success: true, limit: 0, reset: 0, reason: "timeout" }
    // on timeout — fail CLOSED instead of allowing traffic through unthrottled.
    const timedOut =
      raw.reason === "timeout" || (raw.success && raw.limit === 0 && raw.reset === 0);
    if (timedOut) {
      getSecurityLogger().warn(
        { bucket, reason: raw.reason ?? "zero_limit_timeout" },
        "upstash_ratelimit_timeout_fail_closed",
      );
      return {
        allowed: false,
        limit: opts.limit,
        remaining: 0,
        resetAtMs: nowMs + UPSTASH_TIMEOUT_RETRY_AFTER_SECONDS * 1000,
        retryAfterSeconds: UPSTASH_TIMEOUT_RETRY_AFTER_SECONDS,
        unavailable: true,
      };
    }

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
