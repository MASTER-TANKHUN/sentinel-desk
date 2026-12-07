import "server-only";
import { after, type NextRequest, NextResponse } from "next/server";
import { getServerEnv } from "@/env";
import { dispatchOutboxEntry } from "@/server/mail/outbox";
import { verifyCsrfRequest } from "@/server/security/csrf";
import { getSecurityLogger } from "@/server/security/logger";
import { COOKIE_NAMES } from "./cookies";
import { extractRequestMeta, type RequestMeta } from "./helpers";
import {
  AuthError,
  assertStepUpFresh,
  requireMfaSetupSessionCore,
  requireSessionCore,
  verifyRefreshCookieForSessionBinding,
} from "./session";

export function verifyRouteCsrf(
  request: NextRequest,
  sessionBinding = "anon",
  requireJsonContentType = true,
): NextResponse | null {
  const env = getServerEnv();
  const cookieToken = request.cookies.get(COOKIE_NAMES.csrf)?.value;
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
    return NextResponse.json({ ok: false, code: check.reason }, { status: 403 });
  }
  return null;
}

/**
 * Verifies CSRF on pre-auth endpoints (`signup`, `login`, `forgot-password`, `reset-password`,
 * `verify-email`, `mfa/verify`, `passkeys/login/*`). Accepts an `"anon"`-bound CSRF token OR
 * a CSRF token bound to the caller's verified active `session.sid`, verified `sd_refresh` `sid`,
 * or valid `sd_mfa_setup` `setup.sid` (P2-18: avoids 10m pre-auth deadlock during onboarding).
 */
export async function verifyPreAuthRouteCsrf(
  request: NextRequest,
  requireJsonContentType = true,
): Promise<NextResponse | null> {
  const anonResult = verifyRouteCsrf(request, "anon", requireJsonContentType);
  if (!anonResult) {
    return null;
  }

  const reqMeta = getRouteRequestMeta(request);
  const accessCookie = request.cookies.get(COOKIE_NAMES.access)?.value;
  if (accessCookie) {
    try {
      const session = await requireSessionCore({
        accessToken: accessCookie,
        currentUaHash: reqMeta.uaHash,
      });
      const res = verifyRouteCsrf(request, session.sid, requireJsonContentType);
      if (!res) return null;
    } catch {
      // Fall through to refresh / mfaSetup binding checks
    }
  }

  const refreshCookie = request.cookies.get(COOKIE_NAMES.refresh)?.value;
  if (refreshCookie) {
    const verifiedRefresh = await verifyRefreshCookieForSessionBinding({
      rawRefreshCookie: refreshCookie,
      currentUaHash: reqMeta.uaHash,
    });
    if (verifiedRefresh) {
      const res = verifyRouteCsrf(request, verifiedRefresh.sid, requireJsonContentType);
      if (!res) return null;
    }
  }

  const mfaSetupCookie = request.cookies.get(COOKIE_NAMES.mfaSetup)?.value;
  if (mfaSetupCookie) {
    try {
      const setup = await requireMfaSetupSessionCore({
        mfaSetupToken: mfaSetupCookie,
        currentUaHash: reqMeta.uaHash,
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
  isMfaSetupFlow: boolean;
}

/**
 * Resolves the authenticated actor for MFA / Passkey enrollment routes (`P2-01`, `P2-02`, `P2-03`).
 * - Fails closed (`401`) if `sd_access` and `sd_mfa_setup` coexist (shared-browser collision).
 * - Requires fresh step-up (`assertStepUpFresh`) on active-session (`sd_access`) changes.
 * - Rejects `sd_mfa_setup` once `user.mfaEnabled === true` (via `requireMfaSetupSessionCore`).
 */
export async function resolveEnrollmentActor(
  request: NextRequest,
  uaHash: string,
): Promise<EnrollmentActor> {
  const accessCookie = request.cookies.get(COOKIE_NAMES.access)?.value;
  const setupCookie = request.cookies.get(COOKIE_NAMES.mfaSetup)?.value;

  if (accessCookie && setupCookie) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  if (accessCookie) {
    const session = await requireSessionCore({
      accessToken: accessCookie,
      currentUaHash: uaHash,
    });
    assertStepUpFresh(session);
    return {
      uid: session.uid,
      email: session.email,
      displayName: session.displayName,
      sid: session.sid,
      isMfaSetupFlow: false,
    };
  }

  if (setupCookie) {
    const setup = await requireMfaSetupSessionCore({
      mfaSetupToken: setupCookie,
      currentUaHash: uaHash,
    });
    return {
      uid: setup.uid,
      email: setup.email,
      displayName: setup.displayName,
      sid: setup.sid,
      isMfaSetupFlow: true,
    };
  }

  throw new AuthError("UNAUTHORIZED", 401);
}

export function getRouteRequestMeta(request: NextRequest): RequestMeta {
  const env = getServerEnv();
  let socketIp: string | undefined;
  if (env.TRUST_PROXY_MODE === "none") {
    if (env.LOCAL_PENTEST_MODE === "true" || env.NODE_ENV !== "production") {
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
  return extractRequestMeta(request.headers, { socketIp });
}

export function scheduleOutboxDispatch(outboxId: string | null | undefined): void {
  if (!outboxId) {
    return;
  }
  after(async () => {
    await dispatchOutboxEntry(outboxId);
  });
}

export function handleAuthRouteError(err: unknown, route: string): NextResponse {
  if (err instanceof AuthError) {
    return NextResponse.json({ ok: false, code: err.code }, { status: err.status });
  }
  getSecurityLogger().error({ err, route }, "unexpected auth route error");
  return NextResponse.json({ ok: false, code: "INTERNAL_ERROR" }, { status: 500 });
}
