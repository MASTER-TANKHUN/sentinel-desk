import "server-only";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { cache } from "react";
import { AuthError, requireSession, type VerifiedSession } from "@/server/auth/session";
import { canonicalizeRoutePath } from "@/server/security/headers";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";
import { domainIdSchema } from "./schemas";
import { type DomainActionContext, DomainError, type PaginatedResult } from "./types";

const getCachedVerifiedSession = cache(async (): Promise<VerifiedSession> => {
  return requireSession();
});

/**
 * DG3-F-H1: Validates dynamic `[id]` strictly against `domainIdSchema` before interpolating
 * into a redirect `nextPath`, eliminating path traversal and query/fragment injection.
 */
export function buildSafeDetailNextPath(
  locale: "en" | "th",
  section: "assets" | "findings",
  rawId: string,
): string {
  const parsed = domainIdSchema.safeParse(rawId);
  if (!parsed.success) {
    return `/${locale}/app/${section}`;
  }
  return `/${locale}/app/${section}/${encodeURIComponent(parsed.data)}`;
}

/**
 * DG3-F-M2: Preserves the canonical `/[locale]/app/...` deep link from proxy's `x-sd-pathname`
 * header so WorkspaceLayout silent-refresh redirects return operators to their exact page.
 */
export async function resolveWorkspaceNextPath(
  locale: "en" | "th",
  fallbackPath: string,
): Promise<string> {
  try {
    const reqHeaders = await headers();
    const rawPathname = reqHeaders.get("x-sd-pathname");
    if (!rawPathname) {
      return fallbackPath;
    }
    const canonical = canonicalizeRoutePath(rawPathname);
    const prefix = `/${locale}/app`;
    if (canonical && (canonical === prefix || canonical.startsWith(`${prefix}/`))) {
      return canonical;
    }
  } catch {
    // Outside request headers context
  }
  return fallbackPath;
}

export async function requireWorkspacePageSession(
  rawLocale: string,
  fallbackNextPath: string,
): Promise<{ locale: "en" | "th"; session: VerifiedSession }> {
  const locale = rawLocale === "th" ? "th" : "en";
  try {
    const session = await getCachedVerifiedSession();
    return { locale, session };
  } catch (err) {
    if (err instanceof AuthError && err.status === 401) {
      const safeNext = await resolveWorkspaceNextPath(locale, fallbackNextPath);
      redirect(`/${locale}/auth/resume?next=${encodeURIComponent(safeNext)}`);
    }
    throw err;
  }
}

export type WorkspacePageResult =
  | { ok: true; locale: "en" | "th"; session: VerifiedSession }
  | { ok: false; locale: "en" | "th"; retryAfterSeconds: number };

/**
 * Page guard: the session check plus a per-user budget, because one render costs far more reads than one
 * API call. Layouts keep calling requireWorkspacePageSession(): <Link> prefetch renders them for pages the
 * user never opens.
 *
 * BUG-03: Returns a discriminated result instead of throwing an uncaught Error inside RSC rendering,
 * preventing opaque HTTP 500 error-boundary crash loops when the per-user render budget is reached.
 */
export async function requireWorkspacePage(
  rawLocale: string,
  fallbackNextPath: string,
): Promise<WorkspacePageResult> {
  const page = await requireWorkspacePageSession(rawLocale, fallbackNextPath);
  const rl = await getRateLimiter().consume(
    "pageRenderUser",
    page.session.uid,
    ROUTE_RATE_LIMITS.pageRenderUser,
  );
  // Same rule as the API budget: a cost control, so a limiter outage must not become an app outage
  if (!rl.allowed && !rl.unavailable) {
    return {
      ok: false,
      locale: page.locale,
      retryAfterSeconds: Math.max(1, rl.retryAfterSeconds),
    };
  }
  return { ok: true, locale: page.locale, session: page.session };
}

/** Loads one list page; a stale or hand-edited `?cursor=` falls back to the first page. */
export async function loadListPage<T>(
  rawCursor: string | string[] | undefined,
  load: (cursor: string | undefined) => Promise<PaginatedResult<T>>,
): Promise<PaginatedResult<T>> {
  const cursor = typeof rawCursor === "string" && rawCursor.length > 0 ? rawCursor : undefined;
  try {
    return await load(cursor);
  } catch (err) {
    if (cursor && err instanceof DomainError && err.status === 400) {
      return load(undefined);
    }
    throw err;
  }
}

export function buildRscReadContext(session: VerifiedSession): DomainActionContext {
  return {
    actor: {
      kind: "session",
      uid: session.uid,
      sid: session.sid,
      workspaceId: session.defaultWorkspaceId,
      role: session.role,
      email: session.email,
      displayName: session.displayName,
      sessionVersion: session.sessionVersion,
    },
    reqMeta: {
      clientIp: "rsc",
      ip64: "rsc",
      ipHash: "0".repeat(64),
      userAgentSummary: "rsc",
      uaHash: session.uaHash,
      requestId: "rsc-read",
    },
  };
}
