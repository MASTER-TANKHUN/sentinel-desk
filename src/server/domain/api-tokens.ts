import "server-only";
import crypto from "node:crypto";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { hashTokenSha256, type RequestMeta } from "@/server/auth/helpers";
import type { UserDocument } from "@/server/auth/session";
import { getAdminDb } from "@/server/firebase/admin";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getRateLimiter } from "@/server/security/runtime";
import { assertWorkspaceOwnership, requireSessionOnlyActor } from "./authz";
import { createPatSchema, domainIdSchema } from "./schemas";
import {
  type ApiTokenDoc,
  type DomainActionContext,
  type DomainActor,
  type DomainDeps,
  DomainError,
  type PublicApiTokenView,
  toPublicApiTokenView,
} from "./types";

export const PAT_PREFIX = "sd_live_";
export const MAX_ACTIVE_PATS_PER_WORKSPACE = 25;
const PAT_LAST_USED_THROTTLE_MS = 5 * 60_000;
const RAW_PAT_RE = /^sd_live_[A-Za-z0-9_-]{32,64}$/;
const DAY_MS = 24 * 60 * 60_000;

interface WorkspacePatQuotaDoc {
  workspaceId: string;
  activeIds: Record<string, string>; // tokenId -> expiresAt ISO
  ownerSessionVersion: number;
  updatedAt: string;
}

function parseOrThrow<T>(
  parsed:
    | { success: true; data: T }
    | { success: false; error: { issues: Array<{ message: string }> } },
): T {
  if (!parsed.success) {
    throw new DomainError("VALIDATION_ERROR", 400, {
      message: parsed.error.issues[0]?.message ?? "VALIDATION_ERROR",
    });
  }
  return parsed.data;
}

/** Live token ids: unexpired and minted under the owner's current `sessionVersion`. */
function liveActiveIds(
  quota: WorkspacePatQuotaDoc | null,
  currentSessionVersion: number,
  nowMs: number,
): Record<string, string> {
  const next: Record<string, string> = {};
  if (quota?.ownerSessionVersion !== currentSessionVersion) {
    return next;
  }
  for (const [id, expIso] of Object.entries(quota.activeIds ?? {})) {
    const expMs = Date.parse(expIso);
    if (Number.isFinite(expMs) && expMs > nowMs) {
      next[id] = expIso;
    }
  }
  return next;
}

export async function createApiToken(
  ctx: DomainActionContext,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<{ token: PublicApiTokenView; rawToken: string }> {
  const sessionActor = requireSessionOnlyActor(ctx.actor);
  const input = parseOrThrow(createPatSchema.safeParse(rawInput));

  // DG3-B-H2: Rate-limit PAT creation per user to stop create/revoke spam
  const rateLimiter = deps.rateLimiter ?? getRateLimiter();
  const rl = await rateLimiter.consume(
    "patCreateUser",
    sessionActor.uid,
    ROUTE_RATE_LIMITS.patCreateUser,
  );
  if (!rl.allowed) {
    throw new DomainError("RATE_LIMITED", 429, { retryAfterSeconds: rl.retryAfterSeconds });
  }

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();

  const id = `pat_${crypto.randomUUID()}`;
  const rawToken = `${PAT_PREFIX}${crypto.randomBytes(32).toString("base64url")}`;
  const prefix = rawToken.slice(0, 16);
  const tokenHash = hashTokenSha256(rawToken);
  const expiresAt = new Date(nowMs + input.expiresInDays * DAY_MS).toISOString();

  const doc: ApiTokenDoc = {
    id,
    workspaceId: sessionActor.workspaceId,
    ownerId: sessionActor.uid,
    name: input.name,
    prefix,
    tokenHash,
    scopes: input.scopes,
    lastUsedAt: null,
    expiresAt,
    revokedAt: null,
    createdAt: nowIso,
    ownerSessionVersion: sessionActor.sessionVersion,
  };

  const quotaRef = db.collection("workspace_pat_quotas").doc(sessionActor.workspaceId);
  const userRef = db.collection("users").doc(sessionActor.uid);
  let auditOutboxId: string | null = null;

  await db.runTransaction(async (tx) => {
    // DG3-B-H2 + DG2-M4: Re-verify user status & sessionVersion inside tx so a stalled pre-reset request
    // can never mint a PAT or regress workspace_pat_quotas.ownerSessionVersion.
    const [userSnap, quotaSnap] = await Promise.all([tx.get(userRef), tx.get(quotaRef)]);
    const freshUser = userSnap.exists ? (userSnap.data() as UserDocument) : null;
    const quotaData = quotaSnap.exists ? (quotaSnap.data() as WorkspacePatQuotaDoc) : null;
    if (
      freshUser?.status !== "active" ||
      freshUser.sessionVersion !== sessionActor.sessionVersion ||
      (quotaData !== null && quotaData.ownerSessionVersion > sessionActor.sessionVersion)
    ) {
      throw new DomainError("UNAUTHORIZED", 401);
    }
    const prunedActive = liveActiveIds(quotaData, sessionActor.sessionVersion, nowMs);

    if (Object.keys(prunedActive).length >= MAX_ACTIVE_PATS_PER_WORKSPACE) {
      throw new DomainError("MAX_TOKENS_EXCEEDED", 409);
    }

    prunedActive[id] = expiresAt;
    tx.set(quotaRef, {
      workspaceId: sessionActor.workspaceId,
      activeIds: prunedActive,
      ownerSessionVersion: sessionActor.sessionVersion,
      updatedAt: nowIso,
    } satisfies WorkspacePatQuotaDoc);

    tx.create(db.collection("api_tokens").doc(id), doc);
    // Critical ECDSA-signed event (`api_token.*` prefix in audit-signer.ts)
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "api_token.created",
        actorUid: sessionActor.uid,
        targetType: "api_token",
        targetId: id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: sessionActor.workspaceId,
          prefix,
          scopes: input.scopes,
          expiresAt,
        },
      },
      nowMs,
    );
  });

  if (auditOutboxId) {
    deps.scheduleAuditDrain?.(auditOutboxId);
  }

  return {
    token: toPublicApiTokenView(doc, sessionActor.sessionVersion),
    rawToken,
  };
}

/**
 * Lists all active, non-expired PATs from the workspace quota registry first (so neither revoked
 * nor expired token churn can ever hide a live PAT — DG3-B-H2 + Breaker #2), followed by recent
 * non-revoked and historical tokens for visibility.
 */
export async function listApiTokens(
  ctx: DomainActionContext,
  deps: DomainDeps = {},
): Promise<PublicApiTokenView[]> {
  const sessionActor = requireSessionOnlyActor(ctx.actor);
  const db = deps.db ?? getAdminDb();
  const nowMs = (deps.now ?? (() => new Date()))().getTime();

  const quotaRef = db.collection("workspace_pat_quotas").doc(sessionActor.workspaceId);

  // Active index: api_tokens(workspaceId ASC, revokedAt ASC, createdAt DESC)
  // Recent history index: api_tokens(workspaceId ASC, createdAt DESC)
  const [quotaSnap, activeSnap, recentSnap] = await Promise.all([
    quotaRef.get(),
    db
      .collection("api_tokens")
      .where("workspaceId", "==", sessionActor.workspaceId)
      .where("revokedAt", "==", null)
      .orderBy("createdAt", "desc")
      .limit(50)
      .get(),
    db
      .collection("api_tokens")
      .where("workspaceId", "==", sessionActor.workspaceId)
      .orderBy("createdAt", "desc")
      .limit(25)
      .get(),
  ]);

  const merged = new Map<string, PublicApiTokenView>();

  // Fetch every currently live, non-expired PAT tracked in the transactional quota registry (<= 25 point reads)
  if (quotaSnap.exists) {
    const quotaData = quotaSnap.data() as WorkspacePatQuotaDoc;
    const liveIds = Object.keys(liveActiveIds(quotaData, sessionActor.sessionVersion, nowMs));
    if (liveIds.length > 0) {
      const liveSnaps = await Promise.all(
        liveIds.map((id) => db.collection("api_tokens").doc(id).get()),
      );
      const liveViews: PublicApiTokenView[] = [];
      for (const snap of liveSnaps) {
        if (!snap.exists) continue;
        const doc = snap.data() as ApiTokenDoc;
        if (doc.workspaceId === sessionActor.workspaceId && doc.revokedAt === null) {
          liveViews.push(toPublicApiTokenView(doc, sessionActor.sessionVersion));
        }
      }
      liveViews.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
      for (const view of liveViews) {
        merged.set(view.id, view);
      }
    }
  }

  for (const d of activeSnap.docs) {
    const view = toPublicApiTokenView(d.data() as ApiTokenDoc, sessionActor.sessionVersion);
    if (!merged.has(view.id)) {
      merged.set(view.id, view);
    }
  }
  for (const d of recentSnap.docs) {
    const view = toPublicApiTokenView(d.data() as ApiTokenDoc, sessionActor.sessionVersion);
    if (!merged.has(view.id)) {
      merged.set(view.id, view);
    }
  }

  return Array.from(merged.values());
}

export async function revokeApiToken(
  ctx: DomainActionContext,
  rawTokenId: string,
  deps: DomainDeps = {},
): Promise<PublicApiTokenView> {
  const sessionActor = requireSessionOnlyActor(ctx.actor);
  const idParsed = domainIdSchema.safeParse(rawTokenId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }

  const db = deps.db ?? getAdminDb();
  const ref = db.collection("api_tokens").doc(idParsed.data);
  const quotaRef = db.collection("workspace_pat_quotas").doc(sessionActor.workspaceId);
  const userRef = db.collection("users").doc(sessionActor.uid);
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  let auditOutboxId: string | null = null;

  const revoked = await db.runTransaction(async (tx) => {
    const [userSnap, snap, quotaSnap] = await Promise.all([
      tx.get(userRef),
      tx.get(ref),
      tx.get(quotaRef),
    ]);
    const freshUser = userSnap.exists ? (userSnap.data() as UserDocument) : null;
    const quotaData = quotaSnap.exists ? (quotaSnap.data() as WorkspacePatQuotaDoc) : null;
    if (
      freshUser?.status !== "active" ||
      freshUser.sessionVersion !== sessionActor.sessionVersion ||
      (quotaData !== null && quotaData.ownerSessionVersion > sessionActor.sessionVersion)
    ) {
      throw new DomainError("UNAUTHORIZED", 401);
    }
    const existing = assertWorkspaceOwnership(
      snap.exists ? (snap.data() as ApiTokenDoc) : null,
      sessionActor.workspaceId,
    );

    const next: ApiTokenDoc = {
      ...existing,
      revokedAt: existing.revokedAt ?? nowIso,
    };

    tx.set(ref, next);
    if (quotaData) {
      const prunedActive = liveActiveIds(quotaData, sessionActor.sessionVersion, nowMs);
      delete prunedActive[existing.id];
      tx.set(quotaRef, {
        workspaceId: sessionActor.workspaceId,
        activeIds: prunedActive,
        ownerSessionVersion: sessionActor.sessionVersion,
        updatedAt: nowIso,
      } satisfies WorkspacePatQuotaDoc);
    }

    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "api_token.revoked",
        actorUid: sessionActor.uid,
        targetType: "api_token",
        targetId: existing.id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: sessionActor.workspaceId,
          prefix: existing.prefix,
        },
      },
      nowMs,
    );
    return next;
  });

  if (auditOutboxId) {
    deps.scheduleAuditDrain?.(auditOutboxId);
  }
  return toPublicApiTokenView(revoked, sessionActor.sessionVersion);
}

/**
 * Verifies a `Bearer sd_live_...` PAT for `/api/v1/*` requests (DG3-B-H1 & DG3-B-M4):
 * - Enforces IP-scoped `patApiIp` rate limit BEFORE hashing/querying Firestore (prevents bucket pollution & read amplification)
 * - Strict syntactic check before hashing
 * - Checks `!revokedAt`, finite `expiresAt > now`, AND active + verified + MFA-enrolled owner (`users/{ownerId}`)
 *   whose `sessionVersion` still matches the one the token was minted under (password reset kills tokens)
 * - Enforces per-valid-token `patApi` rate limit (120 req/min) ONLY after lookup succeeds
 * - Throttled best-effort `lastUsedAt` update
 */
export async function verifyBearerPat(
  rawBearerToken: string,
  reqMeta: RequestMeta,
  deps: DomainDeps = {},
): Promise<Extract<DomainActor, { kind: "pat" }>> {
  const rateLimiter = deps.rateLimiter ?? getRateLimiter();
  const ipLimit = await rateLimiter.consume("patApiIp", reqMeta.ip64, ROUTE_RATE_LIMITS.patApiIp);
  if (!ipLimit.allowed) {
    throw new DomainError("RATE_LIMITED", 429, { retryAfterSeconds: ipLimit.retryAfterSeconds });
  }

  if (!RAW_PAT_RE.test(rawBearerToken)) {
    throw new DomainError("INVALID_API_TOKEN", 401);
  }

  const tokenHash = hashTokenSha256(rawBearerToken);
  const db = deps.db ?? getAdminDb();
  const nowMs = (deps.now ?? (() => new Date()))().getTime();
  const snap = await db.collection("api_tokens").where("tokenHash", "==", tokenHash).limit(1).get();
  const tokenDoc = snap.docs[0]?.data() as ApiTokenDoc | undefined;

  const expiresMs = tokenDoc ? Date.parse(tokenDoc.expiresAt) : Number.NaN;
  if (
    !tokenDoc ||
    tokenDoc.revokedAt !== null ||
    !Number.isFinite(expiresMs) ||
    expiresMs <= nowMs
  ) {
    throw new DomainError("INVALID_API_TOKEN", 401);
  }

  const tokenLimit = await rateLimiter.consume("patApi", tokenHash, ROUTE_RATE_LIMITS.patApi);
  if (!tokenLimit.allowed) {
    throw new DomainError("RATE_LIMITED", 429, {
      retryAfterSeconds: tokenLimit.retryAfterSeconds,
    });
  }

  const userSnap = await db.collection("users").doc(tokenDoc.ownerId).get();
  const user = userSnap.exists ? (userSnap.data() as UserDocument) : null;
  if (
    user?.status !== "active" ||
    !user.emailVerified ||
    !user.mfaEnabled ||
    user.defaultWorkspaceId !== tokenDoc.workspaceId ||
    user.sessionVersion !== tokenDoc.ownerSessionVersion
  ) {
    throw new DomainError("INVALID_API_TOKEN", 401);
  }

  const lastUsedMs = tokenDoc.lastUsedAt ? Date.parse(tokenDoc.lastUsedAt) : 0;
  if (nowMs - lastUsedMs >= PAT_LAST_USED_THROTTLE_MS) {
    await db
      .collection("api_tokens")
      .doc(tokenDoc.id)
      .update({ lastUsedAt: new Date(nowMs).toISOString() })
      .catch(() => {});
  }

  return {
    kind: "pat",
    uid: user.uid,
    workspaceId: tokenDoc.workspaceId,
    role: user.role,
    tokenId: tokenDoc.id,
    scopes: new Set(tokenDoc.scopes),
  };
}
