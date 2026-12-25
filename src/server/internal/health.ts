import "server-only";
import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { getServerEnv } from "@/env";
import { getAdminDb } from "@/server/firebase/admin";
import type { KmsProvider } from "@/server/security/kms";
import { getSecurityLogger } from "@/server/security/logger";
import type { RateLimiter } from "@/server/security/rate-limit";
import { getKmsProvider, getRateLimiter } from "@/server/security/runtime";
import { verifyBearerSecret } from "./cron";

export const DEFAULT_HEALTH_PROBE_TIMEOUT_MS = 5_000;
export const KMS_HEALTH_CACHE_TTL_MS = 30_000;

let lastKmsOkAtMs: number | null = null;

export function resetHealthProbeCacheForTests(): void {
  lastKmsOkAtMs = null;
}

export type ProbeStatus = "ok" | "degraded" | "timeout";

export interface DependencyProbeReport {
  status: ProbeStatus;
  latencyMs: number;
}

export interface OutboxHealthReport {
  emailDeadLetters: number | null;
  auditDeadLetters: number | null;
}

export type DeepHealthResult =
  | {
      ok: false;
      status: 401;
      code: "UNAUTHORIZED";
    }
  | {
      ok: true;
      status: 200;
      state: "healthy";
      requestId: string;
      timestamp: string;
      checks: {
        firestore: DependencyProbeReport;
        kms: DependencyProbeReport;
        rateLimiter: DependencyProbeReport;
        outbox: OutboxHealthReport;
      };
    }
  | {
      ok: false;
      status: 503;
      state: "degraded";
      requestId: string;
      timestamp: string;
      checks: {
        firestore: DependencyProbeReport;
        kms: DependencyProbeReport;
        rateLimiter: DependencyProbeReport;
        outbox: OutboxHealthReport;
      };
    };

export interface DeepHealthDeps {
  healthCheckSecret?: string;
  cronSecret?: string;
  fresh?: boolean;
  db?: Firestore;
  kms?: KmsProvider;
  rateLimiter?: RateLimiter;
  probeTimeoutMs?: number;
  requestId?: string;
  now?: () => number;
}

class ProbeTimeoutError extends Error {
  constructor(label: string, timeoutMs: number) {
    super(`Health probe ${label} timed out after ${timeoutMs}ms`);
    this.name = "ProbeTimeoutError";
  }
}

async function withBoundedTimeout<T>(
  label: string,
  timeoutMs: number,
  fn: (state: { readonly timedOut: boolean }) => Promise<T>,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const state = { timedOut: false };
  try {
    return await Promise.race([
      fn(state),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          state.timedOut = true;
          reject(new ProbeTimeoutError(label, timeoutMs));
        }, timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

async function runProbe(
  label: string,
  timeoutMs: number,
  fn: (state: { readonly timedOut: boolean }) => Promise<void>,
): Promise<DependencyProbeReport> {
  const start = Date.now();
  try {
    await withBoundedTimeout(label, timeoutMs, fn);
    return { status: "ok", latencyMs: Math.max(0, Date.now() - start) };
  } catch (err) {
    const latencyMs = Math.max(0, Date.now() - start);
    const isTimeout = err instanceof ProbeTimeoutError;
    getSecurityLogger().warn(
      {
        probe: label,
        status: isTimeout ? "timeout" : "degraded",
        latencyMs,
        errName: err instanceof Error ? err.name : "UnknownError",
      },
      "internal_health_probe_failed",
    );
    return { status: isTimeout ? "timeout" : "degraded", latencyMs };
  }
}

async function readDeadLetterCounts(
  resolveDb: () => Firestore,
  timeoutMs: number,
): Promise<OutboxHealthReport> {
  try {
    return await withBoundedTimeout("outbox", timeoutMs, async () => {
      const db = resolveDb();
      const [emailSnap, auditSnap] = await Promise.all([
        db.collection("email_outbox").where("status", "==", "dead_letter").count().get(),
        db.collection("audit_outbox").where("status", "==", "dead_letter").count().get(),
      ]);
      return {
        emailDeadLetters: emailSnap.data().count,
        auditDeadLetters: auditSnap.data().count,
      };
    });
  } catch (err) {
    getSecurityLogger().warn(
      {
        probe: "outbox",
        errName: err instanceof Error ? err.name : "UnknownError",
      },
      "internal_health_outbox_count_failed",
    );
    return { emailDeadLetters: null, auditDeadLetters: null };
  }
}

export async function runDeepHealthCheck(
  authHeader: string | null,
  deps: DeepHealthDeps = {},
): Promise<DeepHealthResult> {
  // RT1-05: Prefer dedicated HEALTH_CHECK_SECRET when configured, falling back to CRON_SECRET only when unset
  let expectedSecret: string | undefined;
  if ("healthCheckSecret" in deps) {
    expectedSecret = deps.healthCheckSecret;
  } else if ("cronSecret" in deps) {
    expectedSecret = deps.cronSecret;
  } else {
    const env = getServerEnv();
    expectedSecret = env.HEALTH_CHECK_SECRET ?? env.CRON_SECRET;
  }
  if (!verifyBearerSecret(authHeader, expectedSecret)) {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  const timeoutMs =
    deps.probeTimeoutMs && Number.isFinite(deps.probeTimeoutMs) && deps.probeTimeoutMs > 0
      ? deps.probeTimeoutMs
      : DEFAULT_HEALTH_PROBE_TIMEOUT_MS;
  const nowMs = (deps.now ?? (() => Date.now()))();
  const requestId = deps.requestId ?? crypto.randomUUID();
  // RT2-05 / RT3-05: Resolve Admin Firestore lazily inside probes so init errors return 503 instead of 500
  const resolveDb = (): Firestore => deps.db ?? getAdminDb();

  const useKmsCache = !deps.fresh && deps.kms === undefined;
  const kmsCacheHit =
    useKmsCache &&
    lastKmsOkAtMs !== null &&
    nowMs >= lastKmsOkAtMs &&
    nowMs - lastKmsOkAtMs < KMS_HEALTH_CACHE_TTL_MS;

  const [firestore, kms, rateLimiter, outbox] = await Promise.all([
    runProbe("firestore", timeoutMs, async () => {
      await resolveDb().collection("audit_heads").doc("shard_0").get();
    }),
    kmsCacheHit
      ? Promise.resolve<DependencyProbeReport>({ status: "ok", latencyMs: 0 })
      : runProbe("kms", timeoutMs, async (state) => {
          const kmsProvider = deps.kms ?? getKmsProvider();
          const probeDek = crypto.randomBytes(32);
          let unwrapped: Buffer | null = null;
          try {
            const wrapped = await kmsProvider.wrapKey(probeDek);
            // RT2-05: Never fire an orphan unwrapKey RPC if wrapKey already timed out
            if (state.timedOut) {
              return;
            }
            unwrapped = await kmsProvider.unwrapKey(wrapped.wrappedDek, wrapped.kekVersion);
            if (state.timedOut) {
              return;
            }
            if (
              unwrapped.length !== probeDek.length ||
              !crypto.timingSafeEqual(unwrapped, probeDek)
            ) {
              throw new Error("KMS round-trip mismatch.");
            }
          } finally {
            probeDek.fill(0);
            unwrapped?.fill(0);
          }
        }).then((report) => {
          if (useKmsCache) {
            lastKmsOkAtMs = report.status === "ok" ? nowMs : null;
          }
          return report;
        }),
    runProbe("rateLimiter", timeoutMs, async () => {
      const limiter = deps.rateLimiter ?? getRateLimiter();
      const result = await limiter.consume("healthProbe", "internal-health", {
        limit: 10_000,
        windowMs: 60_000,
      });
      if (result.unavailable) {
        throw new Error("Rate limiter backend unavailable.");
      }
    }),
    readDeadLetterCounts(resolveDb, timeoutMs),
  ]);

  const healthy = firestore.status === "ok" && kms.status === "ok" && rateLimiter.status === "ok";

  const payload = {
    requestId,
    timestamp: new Date(nowMs).toISOString(),
    checks: {
      firestore,
      kms,
      rateLimiter,
      outbox,
    },
  };

  if (healthy) {
    return { ok: true, status: 200, state: "healthy", ...payload };
  }
  return { ok: false, status: 503, state: "degraded", ...payload };
}
