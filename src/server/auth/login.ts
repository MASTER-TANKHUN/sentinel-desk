import "server-only";
import crypto from "node:crypto";
import type { Timestamp } from "firebase-admin/firestore";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { ttlAtFromMs } from "@/server/firebase/admin";
import {
  verifyDummyPassword,
  verifyPassword,
  withConstantTimeFloor,
} from "@/server/security/argon2";
import { generateCsrfToken } from "@/server/security/csrf";
import { hmacHex } from "@/server/security/hkdf";
import { signMfaSetupToken } from "@/server/security/jwt";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { verifyTurnstileToken } from "@/server/security/turnstile";
import { readDeviceId } from "./device";
import {
  generateOpaqueToken,
  hashTokenSha256,
  hmacEmail,
  normalizeEmail,
  type RequestMeta,
} from "./helpers";
import type { UserDocument } from "./session";
import {
  type AuthServiceDeps,
  drainOrScheduleAuditOutbox,
  recordStandaloneAuditEvent,
  resolveAuthDeps,
} from "./types";

export const LOGIN_THROTTLE_MAX_FAILURES = 5;
const BASE_LOCKOUT_MS = 15 * 60_000;
const MAX_LOCKOUT_MS = 60 * 60_000;
const LOGIN_THROTTLE_TTL_MS = 24 * 60 * 60_000;
const MFA_CHALLENGE_TTL_MS = 5 * 60_000;

interface LoginThrottleDoc {
  sourceKeyHash: string;
  failedCount: number;
  lockedUntil: string | null;
  lastFailedAt: string;
  totalHistoricalFailures: number;
  ttlAt?: Timestamp;
}

export interface LoginInput {
  email: string;
  password: string;
  turnstileToken?: string;
  /** `sd_device` cookie of the calling browser, if any. */
  deviceToken?: string;
}

export type LoginResult =
  | {
      ok: true;
      nextStep: "mfa_setup";
      mfaSetupToken: string;
      csrfToken: string;
    }
  | {
      ok: true;
      nextStep: "mfa_verify";
      challengeToken: string;
      availableMethods: {
        totp: boolean;
        passkey: boolean;
        backup: boolean;
      };
    }
  | {
      ok: false;
      status: 400 | 401 | 429;
      code: "INVALID_CREDENTIALS" | "TURNSTILE_FAILED" | "RATE_LIMITED";
      retryAfterSeconds?: number;
    };

export function computeSourceThrottleKey(
  normalizedEmail: string,
  source: string,
  ipHmacSecretHex: string,
): string {
  return hmacHex(
    Buffer.from(ipHmacSecretHex, "hex"),
    `login-throttle:v1:${normalizedEmail}:${source}`,
  );
}

export async function loginWithPassword(
  input: LoginInput,
  reqMeta: RequestMeta,
  rawDeps: AuthServiceDeps = {},
): Promise<LoginResult> {
  const deps = resolveAuthDeps(rawDeps);
  const email = normalizeEmail(input.email);
  const emailHash = hmacEmail(email, deps.emailHmacSecretHex);
  const emailIndexRef = deps.db.collection("email_index").doc(emailHash);

  // OPUS-01 / M7: Only attacker-controlled IP bucket runs pre-Turnstile; per-email buckets run AFTER Turnstile
  const ipRl = await deps.rateLimiter.consume("loginIp", reqMeta.ip64, ROUTE_RATE_LIMITS.loginIp);
  if (!ipRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: ipRl.retryAfterSeconds,
    };
  }

  const turnstile = await verifyTurnstileToken({
    token: input.turnstileToken,
    remoteIp: reqMeta.clientIp,
    secretKey: deps.turnstileSecretKey,
    allowBypassInLocalMode: deps.allowLocalTurnstileBypass,
    expectedAction: "login",
    expectedHostname: new URL(deps.appBaseUrl).hostname,
  });
  if (!turnstile.ok) {
    return { ok: false, status: 400, code: "TURNSTILE_FAILED" };
  }

  // A browser that already signed in to this account is its own source: strangers behind other networks,
  // or behind the same NAT, cannot spend its attempts. Bound to sessionVersion (DG1-M2).
  const rawKnownIndex = input.deviceToken
    ? ((await emailIndexRef.get()).data() as
        | { uid?: string; status?: string; sessionVersion?: number }
        | undefined)
    : undefined;
  const knownIndex = rawKnownIndex?.status === "reserved" ? undefined : rawKnownIndex;
  const deviceId = knownIndex?.uid
    ? readDeviceId(
        input.deviceToken,
        knownIndex.uid,
        deps.deviceKey,
        deps.now(),
        knownIndex.sessionVersion ?? 1,
      )
    : null;
  const sourceKeyHash = computeSourceThrottleKey(
    email,
    deviceId ? `device:${deviceId}` : reqMeta.ip64,
    deps.ipHmacSecretHex,
  );

  // DG-L1: Check per-(email, ip64) bucket and throttle lockout BEFORE consuming victim's global loginEmail quota
  const pairRl = await deps.rateLimiter.consume(
    "loginEmailIp",
    sourceKeyHash,
    ROUTE_RATE_LIMITS.loginEmailIp,
  );
  if (!pairRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: pairRl.retryAfterSeconds,
    };
  }

  const throttleRef = deps.db.collection("login_throttle").doc(sourceKeyHash);
  const nowMs = deps.now();
  const throttleSnap = await throttleRef.get();
  if (throttleSnap.exists) {
    const tData = throttleSnap.data() as LoginThrottleDoc;
    if (tData.lockedUntil) {
      const lockMs = Date.parse(tData.lockedUntil);
      if (Number.isFinite(lockMs) && lockMs > nowMs) {
        return {
          ok: false,
          status: 429,
          code: "RATE_LIMITED",
          retryAfterSeconds: Math.max(1, Math.ceil((lockMs - nowMs) / 1000)),
        };
      }
    }
  }

  // Shared by every unknown source. Known devices are already capped by loginEmailIp + login_throttle above.
  const emailRl = deviceId
    ? null
    : await deps.rateLimiter.consume("loginEmail", emailHash, ROUTE_RATE_LIMITS.loginEmail);
  if (emailRl && !emailRl.allowed) {
    return {
      ok: false,
      status: 429,
      code: "RATE_LIMITED",
      retryAfterSeconds: emailRl.retryAfterSeconds,
    };
  }

  const recordFailure = async (targetUid: string | null, reason: string) => {
    const failNowMs = deps.now();
    const failIso = new Date(failNowMs).toISOString();
    const auditOutboxId = await deps.db.runTransaction(async (tx) => {
      const snap = await tx.get(throttleRef);
      const prev = snap.exists ? (snap.data() as LoginThrottleDoc) : undefined;
      const failedCount = (prev?.failedCount ?? 0) + 1;
      const totalHistoricalFailures = (prev?.totalHistoricalFailures ?? 0) + 1;
      let lockedUntil: string | null = null;
      if (failedCount >= LOGIN_THROTTLE_MAX_FAILURES) {
        const multiplier = Math.min(4, 1 << Math.min(2, Math.floor(failedCount / 5) - 1));
        const lockDuration = Math.min(MAX_LOCKOUT_MS, BASE_LOCKOUT_MS * multiplier);
        lockedUntil = new Date(failNowMs + lockDuration).toISOString();
      }
      tx.set(throttleRef, {
        sourceKeyHash,
        failedCount,
        lockedUntil,
        lastFailedAt: failIso,
        totalHistoricalFailures,
        ttlAt: ttlAtFromMs(failNowMs + LOGIN_THROTTLE_TTL_MS),
      } satisfies LoginThrottleDoc);

      // ADR-03: Unauthenticated failures MUST pass actorUid: null so selectAuditShard spreads load across all 16 shards
      return enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.login.failed",
          actorUid: null,
          targetType: "auth",
          targetId: targetUid ?? "anonymous",
          outcome: "failure",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
          metadata: { reason },
        },
        failNowMs,
      );
    });

    await drainOrScheduleAuditOutbox(auditOutboxId, deps);
  };

  return withConstantTimeFloor(async (): Promise<LoginResult> => {
    const indexSnap = await emailIndexRef.get();
    const indexData = indexSnap.exists
      ? (indexSnap.data() as { uid?: string; status?: string })
      : undefined;
    if (!indexData?.uid || indexData.status === "reserved") {
      await verifyDummyPassword(input.password);
      await recordFailure(null, "invalid_credentials");
      return { ok: false, status: 401, code: "INVALID_CREDENTIALS" };
    }

    const userSnap = await deps.db.collection("users").doc(indexData.uid).get();
    if (!userSnap.exists) {
      await verifyDummyPassword(input.password);
      await recordFailure(null, "invalid_credentials");
      return { ok: false, status: 401, code: "INVALID_CREDENTIALS" };
    }

    const user = userSnap.data() as UserDocument;
    if (user.status !== "active" || !user.emailVerified) {
      await verifyDummyPassword(input.password);
      await recordFailure(user.uid, "account_unavailable");
      return { ok: false, status: 401, code: "INVALID_CREDENTIALS" };
    }

    const passwordOk = await verifyPassword(user.passwordHash, input.password);
    if (!passwordOk) {
      await recordFailure(user.uid, "invalid_password");
      return { ok: false, status: 401, code: "INVALID_CREDENTIALS" };
    }

    // Clear source failure streak after valid password (ignore concurrent delete from confirmPasswordReset)
    if (throttleSnap.exists) {
      await throttleRef
        .update({
          failedCount: 0,
          lockedUntil: null,
          ttlAt: ttlAtFromMs(deps.now() + LOGIN_THROTTLE_TTL_MS),
        })
        .catch(() => {
          // Concurrent password reset may have already deleted login_throttle doc — safe to ignore
        });
    }

    // Mandatory MFA Policy (ASVS 5.0 V6.3.3 L2+L3): never issue full access JWT without MFA
    if (!user.mfaEnabled) {
      const preSid = `mfa_${crypto.randomUUID()}`;
      const mfaSetupToken = await signMfaSetupToken(
        {
          uid: user.uid,
          sid: preSid,
          sessionVersion: user.sessionVersion,
          uaHash: reqMeta.uaHash,
        },
        deps.jwtSecretHex,
      );
      const csrfToken = generateCsrfToken(deps.csrfSecretHex, preSid);

      await recordStandaloneAuditEvent(
        {
          eventType: "auth.login.mfa_setup_required",
          actorUid: user.uid,
          targetType: "user",
          targetId: user.uid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
        },
        deps,
      );

      return {
        ok: true,
        nextStep: "mfa_setup",
        mfaSetupToken,
        csrfToken,
      };
    }

    const challengeToken = generateOpaqueToken(32);
    const challengeHash = hashTokenSha256(challengeToken);
    const issueMs = deps.now();
    const challengeExpMs = issueMs + MFA_CHALLENGE_TTL_MS;

    const passkeySnap = await deps.db
      .collection("passkeys")
      .where("uid", "==", user.uid)
      .limit(1)
      .get();

    const auditOutboxId = await deps.db.runTransaction(async (tx) => {
      tx.create(deps.db.collection("mfa_challenges").doc(challengeHash), {
        challengeHash,
        uid: user.uid,
        uaHash: reqMeta.uaHash,
        sessionVersion: user.sessionVersion,
        attempts: 0,
        expiresAt: new Date(challengeExpMs).toISOString(),
        ttlAt: ttlAtFromMs(challengeExpMs),
        consumedAt: null,
        createdAt: new Date(issueMs).toISOString(),
      });
      return enqueueAuditOutboxInTransaction(
        tx,
        deps.db,
        {
          eventType: "auth.login.mfa_challenge_issued",
          actorUid: user.uid,
          targetType: "user",
          targetId: user.uid,
          outcome: "success",
          ipHash: reqMeta.ipHash,
          userAgentSummary: reqMeta.userAgentSummary,
          requestId: reqMeta.requestId,
        },
        issueMs,
      );
    });

    await drainOrScheduleAuditOutbox(auditOutboxId, deps);

    return {
      ok: true,
      nextStep: "mfa_verify",
      challengeToken,
      availableMethods: {
        totp: Boolean(user.totpSecretEnc),
        passkey: !passkeySnap.empty,
        backup: (user.backupCodeHashes?.length ?? 0) > 0,
      },
    };
  }, deps.constantTimeFloorMs);
}
