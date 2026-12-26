import "server-only";
import { after, type NextRequest, NextResponse } from "next/server";
import { getServerEnv, isRealProductionRuntime } from "@/env";
import { drainAuditOutboxEntry } from "@/server/audit/log";
import { dispatchOutboxEntry } from "@/server/mail/outbox";
import { verifyCsrfPrerequisites, verifyCsrfRequest } from "@/server/security/csrf";
import { getSecurityLogger } from "@/server/security/logger";
import { getAuthCookieValue } from "./cookies";
import { extractRequestMeta, type RequestMeta } from "./helpers";
import {
  AuthError,
  assertStepUpFresh,
  requireMfaSetupSessionCore,
  requireSessionCore,
  resolveSessionStepUpScope,
  verifyRefreshCookieForSessionBinding,
} from "./session";

export function verifyRouteCsrfPrerequisites(
  request: NextRequest,
  requireJsonContentType = true,
): NextResponse | null {
  const env = getServerEnv();
  const cookieToken = getAuthCookieValue(request.cookies, "csrf");
  const check = verifyCsrfPrerequisites({
    method: request.method,
    headers: request.headers,
    cookieToken,
    allowedOrigin: env.APP_BASE_URL,
    requireJsonContentType,
  });

  if (!check.ok) {
    return NextResponse.json(
      { ok: false, code: check.reason },
      { status: 403, headers: { "Cache-Control": "no-store, private" } },
    );
  }
  return null;
}

export function verifyRouteCsrf(
  request: NextRequest,
  sessionBinding = "anon",
  requireJsonContentType = true,
): NextResponse | null {
  const env = getServerEnv();
  const cookieToken = getAuthCookieValue(request.cookies, "csrf");
  const check = verifyCsrfRequest({
    method: request.method,
    headers: request.headers,
    cookieToken,
    allowedOrigin: env.APP_BASE_URL,
    csrfSecretHex: env.CSRF_SECRET,
    sessionBinding,
    requireJsonContentType,
  });

  if (!check.ok) {
    return NextResponse.json(
      { ok: false, code: check.reason },
      { status: 403, headers: { "Cache-Control": "no-store, private" } },
    );
  }
  return null;
}

/**
 * Verifies CSRF on pre-auth endpoints (`signup`, `login`, `forgot-password`, `reset-password`,
 * `verify-email`, `mfa/verify`, `passkeys/login/*`). Accepts an `"anon"`-bound CSRF token OR
 * a CSRF token bound to the caller's verified active `session.sid`, verified `sd_refresh` `sid`,
 * or valid `sd_mfa_setup` `setup.sid` (P2-18: avoids 10m pre-auth deadlock during onboarding).
 *
 * SEC-04: Structural CSRF and server-HMAC session-binding checks execute strictly in memory (0 DB reads)
 * BEFORE any Firestore lookup, preventing unauthenticated Firestore read amplification.
 */
export async function verifyPreAuthRouteCsrf(
  request: NextRequest,
  requireJsonContentType = true,
): Promise<NextResponse | null> {
  // 1. Pure in-memory structural checks (Origin / Sec-Fetch-Site / Content-Type / double-submit match) -> 0 DB reads
  const prereqError = verifyRouteCsrfPrerequisites(request, requireJsonContentType);
  if (prereqError) {
    return prereqError;
  }

  // 2. Pure in-memory "anon" HMAC check -> 0 DB reads
  const anonResult = verifyRouteCsrf(request, "anon", requireJsonContentType);
  if (!anonResult) {
    return null;
  }

  const reqMeta = getRouteRequestMeta(request);

  // 3. Stateless JWT verification + in-memory CSRF HMAC match via beforeDbRead BEFORE touching Firestore
  const accessCookie = getAuthCookieValue(request.cookies, "access");
  if (accessCookie) {
    try {
      const session = await requireSessionCore({
        accessToken: accessCookie,
        currentUaHash: reqMeta.uaHash,
        beforeDbRead: ({ sid }) => {
          if (verifyRouteCsrf(request, sid, requireJsonContentType)) {
            throw new AuthError("CSRF_INVALID", 403);
          }
        },
      });
      const res = verifyRouteCsrf(request, session.sid, requireJsonContentType);
      if (!res) return null;
    } catch {
      // Fall through to refresh / mfaSetup binding checks
    }
  }

  // 4. In-memory refresh sid parse + CSRF HMAC match via beforeDbRead BEFORE hitting Firestore sessions/{sid}
  const refreshCookie = getAuthCookieValue(request.cookies, "refresh");
  if (refreshCookie) {
    const verifiedRefresh = await verifyRefreshCookieForSessionBinding({
      rawRefreshCookie: refreshCookie,
      currentUaHash: reqMeta.uaHash,
      beforeDbRead: ({ sid }) => !verifyRouteCsrf(request, sid, requireJsonContentType),
    });
    if (verifiedRefresh) {
      const res = verifyRouteCsrf(request, verifiedRefresh.sid, requireJsonContentType);
      if (!res) return null;
    }
  }

  // 5. Stateless MFA setup JWT verification + in-memory CSRF HMAC match via beforeDbRead BEFORE hitting Firestore
  const mfaSetupCookie = getAuthCookieValue(request.cookies, "mfaSetup");
  if (mfaSetupCookie) {
    try {
      const setup = await requireMfaSetupSessionCore({
        mfaSetupToken: mfaSetupCookie,
        currentUaHash: reqMeta.uaHash,
        beforeDbRead: ({ sid }) => {
          if (verifyRouteCsrf(request, sid, requireJsonContentType)) {
            throw new AuthError("CSRF_INVALID", 403);
          }
        },
      });
      return verifyRouteCsrf(request, setup.sid, requireJsonContentType);
    } catch {
      return anonResult;
    }
  }

  return anonResult;
}

export interface EnrollmentActor {
  uid: string;
  email: string;
  displayName: string;
  sid: string;
  sessionVersion: number;
  isMfaSetupFlow: boolean;
  /** True when enrolling under a backup-code / recovery "mfa_enroll" session (triggers 24h probation on new factor). */
  isRecoveryEnrollment: boolean;
}

/**
 * Resolves the authenticated actor for MFA / Passkey enrollment routes (`P2-01`, `P2-02`, `P2-03`, `SD-11`).
 * - Fails closed (`401`) if `sd_access` and `sd_mfa_setup` coexist (shared-browser collision).
 * - Requires fresh step-up (`assertStepUpFresh`) on active-session (`sd_access`) changes.
 * - Rejects `sd_mfa_setup` once `user.mfaEnabled === true` (via `requireMfaSetupSessionCore`).
 */
export async function resolveEnrollmentActor(
  request: NextRequest,
  uaHash: string,
  requireJsonContentType = false,
): Promise<EnrollmentActor> {
  const accessCookie = getAuthCookieValue(request.cookies, "access");
  const setupCookie = getAuthCookieValue(request.cookies, "mfaSetup");

  if (accessCookie && setupCookie) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  if (accessCookie) {
    const session = await requireSessionCore({
      accessToken: accessCookie,
      currentUaHash: uaHash,
      beforeDbRead: async ({ sid }) => {
        const csrfError = verifyRouteCsrf(request, sid, requireJsonContentType);
        if (csrfError) {
          const errBody = (await csrfError.json().catch(() => ({}))) as { code?: string };
          throw new AuthError(errBody.code ?? "CSRF_INVALID", 403);
        }
      },
    });
    // Device enrollment (adding a new passkey/TOTP) permits backup-code login's 5m recovery window ("mfa_enroll")
    assertStepUpFresh(session, Date.now(), "mfa_enroll");
    return {
      uid: session.uid,
      email: session.email,
      displayName: session.displayName,
      sid: session.sid,
      sessionVersion: session.sessionVersion,
      isMfaSetupFlow: false,
      isRecoveryEnrollment: resolveSessionStepUpScope(session) !== "full",
    };
  }

  if (setupCookie) {
    const setup = await requireMfaSetupSessionCore({
      mfaSetupToken: setupCookie,
      currentUaHash: uaHash,
      beforeDbRead: async ({ sid }) => {
        const csrfError = verifyRouteCsrf(request, sid, requireJsonContentType);
        if (csrfError) {
          const errBody = (await csrfError.json().catch(() => ({}))) as { code?: string };
          throw new AuthError(errBody.code ?? "CSRF_INVALID", 403);
        }
      },
    });
    return {
      uid: setup.uid,
      email: setup.email,
      displayName: setup.displayName,
      sid: setup.sid,
      sessionVersion: setup.sessionVersion,
      isMfaSetupFlow: true,
      isRecoveryEnrollment: false,
    };
  }

  throw new AuthError("UNAUTHORIZED", 401);
}

export function getRouteRequestMeta(request: NextRequest): RequestMeta {
  const env = getServerEnv();
  let socketIp: string | undefined;
  if (env.TRUST_PROXY_MODE === "none") {
    if (!isRealProductionRuntime(env)) {
      socketIp = "127.0.0.1";
    }
  } else if (env.TRUST_PROXY_MODE === "whitelist") {
    // Next.js Fetch Request does not expose TCP socket.remoteAddress; whitelist deployments sit
    // strictly behind firewalled TRUST_PROXY_IPS ingress proxies whose right-to-left XFF walk
    // extracts the real external peer IP.
    const firstTrustedProxy = (env.TRUST_PROXY_IPS ?? "")
      .split(",")
      .map((s) => s.trim())
      .find((s) => s.length > 0);
    socketIp = firstTrustedProxy;
  }
  return extractRequestMeta(request.headers, {
    socketIp,
    rejectFallbackToSocket: env.TRUST_PROXY_MODE === "whitelist",
  });
}

export function scheduleOutboxDispatch(outboxId: string | null | undefined): void {
  if (!outboxId) {
    return;
  }
  after(async () => {
    try {
      await dispatchOutboxEntry(outboxId);
    } catch (err) {
      getSecurityLogger().warn({ err, outboxId }, "email_outbox_after_dispatch_deferred");
    }
  });
}

export function scheduleAuditOutboxDispatch(outboxId: string | null | undefined): void {
  if (!outboxId) {
    return;
  }
  after(async () => {
    try {
      await drainAuditOutboxEntry(outboxId);
    } catch (err) {
      getSecurityLogger().warn({ err, outboxId }, "audit_outbox_after_drain_deferred");
    }
  });
}

export function getRouteAuthDeps(): { scheduleAuditDrain: (outboxId: string) => void } {
  return { scheduleAuditDrain: scheduleAuditOutboxDispatch };
}

/**
 * CQ-2: Standardized JSON error response builder attaching `Retry-After` whenever provided.
 */
export function jsonAuthError(result: {
  status: number;
  code: string;
  retryAfterSeconds?: number;
  reasons?: unknown;
}): NextResponse {
  const headers: HeadersInit = result.retryAfterSeconds
    ? { "Retry-After": String(result.retryAfterSeconds) }
    : {};
  const body: Record<string, unknown> = { ok: false, code: result.code };
  if (result.reasons !== undefined) {
    body.reasons = result.reasons;
  }
  return NextResponse.json(body, { status: result.status, headers });
}

export function handleAuthRouteError(err: unknown, route: string): NextResponse {
  if (err instanceof AuthError) {
    const headers: HeadersInit = err.retryAfterSeconds
      ? { "Retry-After": String(err.retryAfterSeconds) }
      : {};
    return NextResponse.json({ ok: false, code: err.code }, { status: err.status, headers });
  }
  getSecurityLogger().error({ err, route }, "unexpected auth route error");
  return NextResponse.json({ ok: false, code: "INTERNAL_ERROR" }, { status: 500 });
}
