import "server-only";
import { type NextRequest, NextResponse } from "next/server";
import { getAuthCookieValue } from "@/server/auth/cookies";
import { getRouteRequestMeta, verifyRouteCsrf } from "@/server/auth/route-guard";
import { AuthError, assertStepUpFresh, requireSessionCore } from "@/server/auth/session";
import { canonicalizeRoutePath } from "@/server/security/headers";
import { getSecurityLogger } from "@/server/security/logger";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";
import { type DomainActionContext, type DomainActor, DomainError, type PatScope } from "./types";

export const SMALL_JSON_BODY_MAX_BYTES = 10 * 1024; // 10 KB (ASVS V2.1)
export const LARGE_JSON_BODY_MAX_BYTES = 128 * 1024; // 128 KB for Thai 32K-char PoC + 16KB restricted evidence + JSON escaping (Breaker #13)

const STRICT_CONTENT_LENGTH_RE = /^\d+$/;

const FORBIDDEN_QUERY_TOKEN_KEYS = new Set([
  "token",
  "api_key",
  "api-key",
  "apikey",
  "access_token",
  "access-token",
  "pat",
  "bearer",
  "authorization",
]);

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * ASVS V4.1: PATs are permitted strictly on `/api/v1/*` and hard-blocked on
 * `/api/auth/*`, `/api/settings/*`, `/api/admin/*`, `/api/internal/*`, and traversal paths.
 */
export function isPatBlockedPath(pathname: string): boolean {
  const canonical = canonicalizeRoutePath(pathname);
  if (canonical === null) {
    return true;
  }
  if (
    canonical === "/api/auth" ||
    canonical.startsWith("/api/auth/") ||
    canonical === "/api/settings" ||
    canonical.startsWith("/api/settings/") ||
    canonical === "/api/admin" ||
    canonical.startsWith("/api/admin/") ||
    canonical === "/api/internal" ||
    canonical.startsWith("/api/internal/")
  ) {
    return true;
  }
  return !canonical.startsWith("/api/v1/");
}

export function hasForbiddenQueryToken(url: URL): boolean {
  for (const [key, value] of url.searchParams.entries()) {
    const normalizedKey = key.trim().toLowerCase();
    if (FORBIDDEN_QUERY_TOKEN_KEYS.has(normalizedKey)) {
      return true;
    }
    if (value.trim().startsWith("sd_live_")) {
      return true;
    }
  }
  return false;
}

function isStrictJsonContentType(rawHeader: string | null): boolean {
  if (!rawHeader || rawHeader.includes(",")) {
    return false;
  }
  const mediaType = rawHeader.split(";")[0]?.trim().toLowerCase() ?? "";
  return mediaType === "application/json";
}

/**
 * BOLA/IDOR oracle prevention (ASVS V8.2): missing resources and foreign-workspace resources
 * produce the exact same `404 NOT_FOUND` error.
 */
export function assertWorkspaceOwnership<T extends { workspaceId: string }>(
  resource: T | null | undefined,
  workspaceId: string,
): T {
  if (!resource || resource.workspaceId !== workspaceId) {
    throw new DomainError("NOT_FOUND", 404);
  }
  return resource;
}

export function assertPatScope(actor: DomainActor, requiredScope: PatScope): void {
  if (actor.kind === "session") {
    return;
  }
  if (!actor.scopes.has(requiredScope)) {
    throw new DomainError("INSUFFICIENT_SCOPE", 403);
  }
}

export function requireSessionOnlyActor(
  actor: DomainActor,
): Extract<DomainActor, { kind: "session" }> {
  if (actor.kind !== "session") {
    throw new DomainError("SESSION_REQUIRED", 403);
  }
  return actor;
}

/**
 * Streaming request body byte-cap guard (ASVS V2.1 / V4.2, DG3-B-M3).
 * Enforces `maxBytes` against both strict integer `Content-Length` AND actual streamed bytes,
 * and maps invalid UTF-8 / truncated stream errors cleanly to `400 INVALID_JSON`.
 */
export async function readBoundedJsonBody(
  request: NextRequest,
  maxBytes = SMALL_JSON_BODY_MAX_BYTES,
): Promise<unknown> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const trimmedLen = contentLengthHeader.trim();
    if (!STRICT_CONTENT_LENGTH_RE.test(trimmedLen)) {
      throw new DomainError("INVALID_CONTENT_LENGTH", 400);
    }
    const parsedLength = Number(trimmedLen);
    if (!Number.isSafeInteger(parsedLength) || parsedLength > maxBytes) {
      throw new DomainError("PAYLOAD_TOO_LARGE", 413);
    }
  }

  const body = request.body;
  if (!body) {
    throw new DomainError("INVALID_JSON", 400);
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new DomainError("PAYLOAD_TOO_LARGE", 413);
        }
        chunks.push(value);
      }
    }
  } catch (err) {
    if (err instanceof DomainError) {
      throw err;
    }
    throw new DomainError("INVALID_JSON", 400);
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    throw new DomainError("INVALID_JSON", 400);
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const rawText = new TextDecoder("utf-8", { fatal: true }).decode(combined);
    return JSON.parse(rawText) as unknown;
  } catch {
    throw new DomainError("INVALID_JSON", 400);
  }
}

/** One budget per user, whichever credential carries the request: switching from PAT to cookie buys nothing. */
async function consumeUserBudget(uid: string, isMutating: boolean): Promise<void> {
  const bucket = isMutating ? "domainWriteUser" : "domainReadUser";
  const rl = await getRateLimiter().consume(bucket, uid, ROUTE_RATE_LIMITS[bucket]);
  // Caller is authenticated and this is a cost control, so a limiter outage must not become an app outage
  if (!rl.allowed && !rl.unavailable) {
    throw new DomainError("RATE_LIMITED", 429, { retryAfterSeconds: rl.retryAfterSeconds });
  }
}

export type PatVerifierFn = (
  rawBearerToken: string,
  reqMeta: DomainActionContext["reqMeta"],
) => Promise<Extract<DomainActor, { kind: "pat" }>>;

export interface RequireDomainActorOptions {
  allowPat?: boolean;
  requiredScope?: PatScope;
  requireJsonContentType?: boolean;
  /** Minting a credential that outlives the session needs the same fresh proof as adding an authenticator. */
  requireStepUp?: boolean;
  verifyPat?: PatVerifierFn;
}

/**
 * Unified Dual-Auth Guard for `/api/v1/*` and internal `/app` API routes (DG3-B-M4):
 * - Rejects query-string tokens unconditionally (`400 TOKEN_IN_QUERY_FORBIDDEN`).
 * - Fails closed (`400 AMBIGUOUS_CREDENTIALS`) if `Authorization` and `sd_access` cookie coexist.
 * - When `Authorization: Bearer ...` is sent: only permitted when `allowPat: true` and path is `/api/v1/*`,
 *   with strict `application/json` media type on mutating requests.
 * - Otherwise authenticates via verified browser session cookie (`sd_access`) + Double-Submit CSRF on mutating methods.
 */
export async function requireDomainActor(
  request: NextRequest,
  options: RequireDomainActorOptions = {},
): Promise<DomainActionContext> {
  if (hasForbiddenQueryToken(request.nextUrl)) {
    throw new DomainError("TOKEN_IN_QUERY_FORBIDDEN", 400);
  }

  const authHeader = request.headers.get("authorization");
  const hasAnyAccessCookie = Boolean(
    request.cookies.get("__Host-sd_access")?.value || request.cookies.get("sd_access")?.value,
  );
  const isMutating = MUTATING_METHODS.has(request.method.toUpperCase());
  const requireJson = options.requireJsonContentType ?? isMutating;

  if (authHeader !== null) {
    if (!options.allowPat || isPatBlockedPath(request.nextUrl.pathname)) {
      throw new DomainError("PAT_NOT_ALLOWED", 403);
    }
    if (hasAnyAccessCookie) {
      throw new DomainError("AMBIGUOUS_CREDENTIALS", 400);
    }
    const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
    if (!match?.[1]) {
      throw new DomainError("INVALID_AUTHORIZATION_HEADER", 401);
    }
    if (
      isMutating &&
      requireJson &&
      !isStrictJsonContentType(request.headers.get("content-type"))
    ) {
      throw new DomainError("UNSUPPORTED_MEDIA_TYPE", 415);
    }
    if (!options.verifyPat) {
      throw new DomainError("PAT_VERIFIER_UNAVAILABLE", 500);
    }
    const reqMeta = getRouteRequestMeta(request);
    const patActor = await options.verifyPat(match[1], reqMeta);
    if (options.requiredScope) {
      assertPatScope(patActor, options.requiredScope);
    }
    await consumeUserBudget(patActor.uid, isMutating);
    return { actor: patActor, reqMeta };
  }

  const accessCookie = getAuthCookieValue(request.cookies, "access");
  if (!accessCookie) {
    throw new AuthError("UNAUTHORIZED", 401);
  }

  const reqMeta = getRouteRequestMeta(request);
  let preChecked = false;
  const checkCsrfAndBudget = async (uid: string, sid: string) => {
    if (isMutating) {
      const csrfError = verifyRouteCsrf(request, sid, requireJson);
      if (csrfError) {
        const errBody = (await csrfError.json().catch(() => ({}))) as { code?: string };
        throw new DomainError(errBody.code ?? "CSRF_INVALID", 403);
      }
    }
    await consumeUserBudget(uid, isMutating);
    preChecked = true;
  };

  // SEC-04: Stateless JWT + CSRF + per-user budget via beforeDbRead strictly before Firestore reads
  const session = await requireSessionCore({
    accessToken: accessCookie,
    currentUaHash: reqMeta.uaHash,
    beforeDbRead: async ({ uid, sid }) => checkCsrfAndBudget(uid, sid),
  });

  if (!preChecked) {
    await checkCsrfAndBudget(session.uid, session.sid);
  }

  if (options.requireStepUp) {
    assertStepUpFresh(session);
  }

  const actor: DomainActor = {
    kind: "session",
    uid: session.uid,
    sid: session.sid,
    workspaceId: session.defaultWorkspaceId,
    role: session.role,
    email: session.email,
    displayName: session.displayName,
    sessionVersion: session.sessionVersion,
  };

  return { actor, reqMeta };
}

export function handleDomainRouteError(err: unknown, route: string): NextResponse {
  if (err instanceof DomainError) {
    const headers: HeadersInit = err.retryAfterSeconds
      ? { "Retry-After": String(err.retryAfterSeconds) }
      : {};
    return NextResponse.json({ ok: false, code: err.code }, { status: err.status, headers });
  }
  if (err instanceof AuthError) {
    return NextResponse.json({ ok: false, code: err.code }, { status: err.status });
  }
  getSecurityLogger().error({ err, route }, "unexpected domain route error");
  return NextResponse.json({ ok: false, code: "INTERNAL_ERROR" }, { status: 500 });
}
