import "server-only";
import crypto from "node:crypto";
import type { Firestore, Query } from "firebase-admin/firestore";
import { getServerEnv } from "@/env";
import {
  type AuditAnchorSink,
  type AuditVerifyPass,
  appendAuditLog,
  createSignedAuditCheckpoint,
  enqueueAuditOutboxInTransaction,
  sweepPendingAuditOutbox,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { hmacEmail, normalizeEmail, type RequestMeta } from "@/server/auth/helpers";
import {
  AuthError,
  assertStepUpFresh,
  invalidateActiveAuthTokensInTx,
  readActiveAuthTokensInTx,
  revokeAllUserSessions,
  type UserDocument,
  type VerifiedSession,
} from "@/server/auth/session";
import {
  type AuthServiceDeps,
  drainOrScheduleAuditOutbox,
  resolveAuthDeps,
} from "@/server/auth/types";
import { sanitizeCsvCell } from "@/server/domain/export";
import { sweepPendingOutbox } from "@/server/mail/outbox";
import {
  AUDIT_SHARD_COUNT,
  buildAuditVerifyKeyRing,
  canonicalJson,
  signAuditHash,
  verifyAuditHashSignature,
} from "@/server/security/audit-signer";
import { timingSafeEqualHex } from "@/server/security/hkdf";
import { getSecurityLogger } from "@/server/security/logger";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getAuditKeyRing } from "@/server/security/runtime";
import { AdminRateLimitError } from "./guard";

const SAFE_ID_RE = /^[A-Za-z0-9_-]{3,128}$/;
const EXPORT_PAGE_SIZE = 200;
// Leaves 15 s of the route's maxDuration for the page in flight and the audit record of the run
const VERIFY_RUN_BUDGET_MS = 45_000;
const VERIFY_PASS_MAX_AGE_MS = 60 * 60_000;
export const MAX_ADMIN_EXPORT_BYTES = 4 * 1024 * 1024;

export interface AdminConsoleDeps extends AuthServiceDeps {
  verifyKeyRing?: ReadonlyMap<string, crypto.KeyObject>;
  anchorSink?: AuditAnchorSink | null;
  verifyBudgetMs?: number;
}

export interface AdminUserSummary {
  uid: string;
  email: string;
  displayName: string;
  role: "user" | "admin";
  status: "active" | "suspended" | "deleting";
  emailVerified: boolean;
  mfaEnabled: boolean;
  hasTotp: boolean;
  mfaFailedCount: number;
  mfaLockedUntil: string | null;
  sessionVersion: number;
  createdAt: string;
  updatedAt: string;
}

function toAdminUserSummary(u: UserDocument): AdminUserSummary {
  return {
    uid: u.uid,
    email: u.email,
    displayName: u.displayName,
    role: u.role,
    status: u.status,
    emailVerified: u.emailVerified,
    mfaEnabled: u.mfaEnabled,
    hasTotp: Boolean(u.totpSecretEnc),
    mfaFailedCount: u.mfaFailedCount ?? 0,
    mfaLockedUntil: u.mfaLockedUntil ?? null,
    sessionVersion: u.sessionVersion ?? 1,
    createdAt: u.createdAt,
    updatedAt: u.updatedAt,
  };
}

function assertAdminRole(session: VerifiedSession): void {
  if (session.role !== "admin") {
    throw new AuthError("FORBIDDEN", 403);
  }
}

async function recordAdminAuditEvent(
  db: Firestore,
  admin: VerifiedSession,
  reqMeta: RequestMeta,
  input: {
    eventType: string;
    targetType: string;
    targetId: string;
    outcome?: "success" | "failure" | "denied";
    metadata?: Record<string, unknown>;
  },
  deps: ReturnType<typeof resolveAuthDeps>,
): Promise<void> {
  const nowMs = deps.now();
  const auditOutboxId = await db.runTransaction(async (tx) =>
    enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: input.eventType,
        actorUid: admin.uid,
        targetType: input.targetType,
        targetId: input.targetId,
        outcome: input.outcome ?? "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
        metadata: input.metadata ?? {},
      },
      nowMs,
    ),
  );
  await drainOrScheduleAuditOutbox(auditOutboxId, deps);
}

export async function listAdminUsers(
  admin: VerifiedSession,
  options: {
    status?: "active" | "suspended" | "deleting";
    role?: "user" | "admin";
    limit?: number;
    cursorUid?: string;
  } = {},
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
): Promise<{ items: AdminUserSummary[]; nextCursor: string | null }> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const limit = Math.min(50, Math.max(1, Math.trunc(options.limit ?? 25)));

  let query: Query = deps.db.collection("users");
  if (options.status) {
    query = query.where("status", "==", options.status).orderBy("createdAt", "desc");
  } else if (options.role) {
    query = query.where("role", "==", options.role).orderBy("createdAt", "desc");
  } else {
    query = query.orderBy("createdAt", "desc");
  }
  query = query.limit(limit + 1);

  if (options.cursorUid && SAFE_ID_RE.test(options.cursorUid)) {
    const cursorSnap = await deps.db.collection("users").doc(options.cursorUid).get();
    if (cursorSnap.exists) {
      query = query.startAfter(cursorSnap);
    }
  }

  const snap = await query.get();
  const hasMore = snap.docs.length > limit;
  const pageDocs = hasMore ? snap.docs.slice(0, limit) : snap.docs;
  const items = pageDocs.map((d) => toAdminUserSummary(d.data() as UserDocument));
  const nextCursor = hasMore ? (pageDocs[pageDocs.length - 1]?.id ?? null) : null;

  // M11 Audit-the-Auditor: log admin directory views
  await recordAdminAuditEvent(
    deps.db,
    admin,
    reqMeta,
    {
      eventType: "admin.users.viewed",
      targetType: "users",
      targetId: "directory",
      metadata: {
        returnedCount: items.length,
        filterStatus: options.status ?? null,
        filterRole: options.role ?? null,
      },
    },
    deps,
  );

  return { items, nextCursor };
}

export type AdminUserStatusAction = "suspend" | "unsuspend" | "force_revoke";

/**
 * M11: Admin user status mutation (`suspend` / `unsuspend` / `force_revoke`).
 * Enforces fresh Step-Up (<=5m), No Self-Suspend, Transactional Last-Admin Guard,
 * atomic `email_index.sessionVersion` mirroring, and signed `admin.user.*` audit event.
 */
export async function updateAdminUserStatus(
  admin: VerifiedSession,
  targetUid: string,
  action: AdminUserStatusAction,
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
): Promise<{ ok: true; user: AdminUserSummary }> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(admin, nowMs);

  if (!SAFE_ID_RE.test(targetUid)) {
    throw new AuthError("NOT_FOUND", 404);
  }
  if (action === "suspend" && targetUid === admin.uid) {
    throw new AuthError("CANNOT_SELF_SUSPEND", 409);
  }

  const nowIso = new Date(nowMs).toISOString();
  const adminRef = deps.db.collection("users").doc(admin.uid);
  const targetRef = deps.db.collection("users").doc(targetUid);

  // DG4-12: Derive email_index strictly inside runTransaction from fresh target.email (zero TOCTOU drift)
  const txOut = await deps.db.runTransaction(async (tx) => {
    const [aSnap, tSnap] = await Promise.all([tx.get(adminRef), tx.get(targetRef)]);
    if (!aSnap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const freshAdmin = aSnap.data() as UserDocument;
    if (
      freshAdmin.role !== "admin" ||
      freshAdmin.status !== "active" ||
      freshAdmin.sessionVersion !== admin.sessionVersion
    ) {
      throw new AuthError("FORBIDDEN", 403);
    }
    if (!tSnap.exists) {
      throw new AuthError("NOT_FOUND", 404);
    }
    const target = tSnap.data() as UserDocument;
    if (target.status === "deleting") {
      throw new AuthError("USER_DELETING", 409);
    }

    const shouldBump = action === "suspend" || action === "force_revoke";
    const targetIndexRef = shouldBump
      ? deps.db
          .collection("email_index")
          .doc(hmacEmail(normalizeEmail(target.email), deps.emailHmacSecretHex))
      : null;
    const idxSnap = targetIndexRef ? await tx.get(targetIndexRef) : null;

    if (action === "suspend" && target.role === "admin" && target.status === "active") {
      const activeAdmins = await tx.get(
        deps.db
          .collection("users")
          .where("role", "==", "admin")
          .where("status", "==", "active")
          .limit(2),
      );
      if (activeAdmins.size <= 1) {
        throw new AuthError("LAST_ADMIN_PROTECTED", 409);
      }
    }

    const staleTokens = shouldBump ? await readActiveAuthTokensInTx(tx, deps.db, target) : null;

    const nextSv = shouldBump ? (target.sessionVersion ?? 1) + 1 : (target.sessionVersion ?? 1);
    const nextStatus =
      action === "suspend" ? "suspended" : action === "unsuspend" ? "active" : target.status;

    const patch: Partial<UserDocument> = {
      status: nextStatus,
      sessionVersion: nextSv,
      updatedAt: nowIso,
    };
    if (shouldBump) {
      patch.activeResetTokenHash = null;
      patch.activeChangeEmailTokenHash = null;
      patch.activeMfaDisableTokenHash = null;
    }
    if (action === "unsuspend") {
      patch.mfaFailedCount = 0;
      patch.mfaLockedUntil = null;
    }

    if (staleTokens) {
      invalidateActiveAuthTokensInTx(tx, staleTokens, nowIso);
    }
    tx.update(targetRef, patch);
    if (
      shouldBump &&
      targetIndexRef &&
      idxSnap?.exists &&
      (idxSnap.data() as { uid?: string }).uid === target.uid
    ) {
      tx.update(targetIndexRef, { sessionVersion: nextSv, updatedAt: nowIso });
    }

    const eventType =
      action === "suspend"
        ? "admin.user.suspended"
        : action === "unsuspend"
          ? "admin.user.unsuspended"
          : "admin.user.sessions_revoked";
    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType,
        actorUid: admin.uid,
        targetType: "user",
        targetId: target.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
        metadata: { action, previousStatus: target.status, nextStatus },
      },
      nowMs,
    );

    return {
      updated: { ...target, ...patch } as UserDocument,
      shouldSweep: shouldBump,
      auditOutboxId,
    };
  });

  if (txOut.shouldSweep) {
    try {
      await revokeAllUserSessions(targetUid, {
        db: deps.db,
        now: deps.now,
        bumpSessionVersion: false,
        reason: "admin",
      });
    } catch (err) {
      getSecurityLogger().warn({ err, targetUid }, "admin_target_session_sweep_failed");
    }
  }

  await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  return { ok: true, user: toAdminUserSummary(txOut.updated) };
}

/**
 * M11: Admin role mutation (`user` <-> `admin`).
 * Enforces fresh Step-Up (<=5m), No Self-Demote, Transactional Last-Admin Guard,
 * atomic `sessionVersion` bump + `email_index` mirror, and signed `admin.user.role_changed`.
 */
export async function updateAdminUserRole(
  admin: VerifiedSession,
  targetUid: string,
  nextRole: "user" | "admin",
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
): Promise<{ ok: true; user: AdminUserSummary }> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(admin, nowMs);

  if (!SAFE_ID_RE.test(targetUid)) {
    throw new AuthError("NOT_FOUND", 404);
  }
  if (targetUid === admin.uid && nextRole !== "admin") {
    throw new AuthError("CANNOT_SELF_DEMOTE", 409);
  }

  const nowIso = new Date(nowMs).toISOString();
  const adminRef = deps.db.collection("users").doc(admin.uid);
  const targetRef = deps.db.collection("users").doc(targetUid);

  // DG4-12: Derive email_index strictly inside runTransaction from fresh target.email
  const txOut = await deps.db.runTransaction(async (tx) => {
    const [aSnap, tSnap] = await Promise.all([tx.get(adminRef), tx.get(targetRef)]);
    if (!aSnap.exists) {
      throw new AuthError("UNAUTHORIZED", 401);
    }
    const freshAdmin = aSnap.data() as UserDocument;
    if (
      freshAdmin.role !== "admin" ||
      freshAdmin.status !== "active" ||
      freshAdmin.sessionVersion !== admin.sessionVersion
    ) {
      throw new AuthError("FORBIDDEN", 403);
    }
    if (!tSnap.exists) {
      throw new AuthError("NOT_FOUND", 404);
    }
    const target = tSnap.data() as UserDocument;
    if (target.status === "deleting") {
      throw new AuthError("USER_DELETING", 409);
    }
    if (target.role === nextRole) {
      return { updated: target, changed: false, auditOutboxId: null };
    }

    const targetIndexRef = deps.db
      .collection("email_index")
      .doc(hmacEmail(normalizeEmail(target.email), deps.emailHmacSecretHex));
    const idxSnap = await tx.get(targetIndexRef);

    if (target.role === "admin" && nextRole !== "admin" && target.status === "active") {
      const activeAdmins = await tx.get(
        deps.db
          .collection("users")
          .where("role", "==", "admin")
          .where("status", "==", "active")
          .limit(2),
      );
      if (activeAdmins.size <= 1) {
        throw new AuthError("LAST_ADMIN_PROTECTED", 409);
      }
    }

    const staleTokens = await readActiveAuthTokensInTx(tx, deps.db, target);

    const nextSv = (target.sessionVersion ?? 1) + 1;
    invalidateActiveAuthTokensInTx(tx, staleTokens, nowIso);
    tx.update(targetRef, {
      role: nextRole,
      sessionVersion: nextSv,
      activeResetTokenHash: null,
      activeChangeEmailTokenHash: null,
      activeMfaDisableTokenHash: null,
      updatedAt: nowIso,
    });
    if (idxSnap.exists && (idxSnap.data() as { uid?: string }).uid === target.uid) {
      tx.update(targetIndexRef, { sessionVersion: nextSv, updatedAt: nowIso });
    }

    const auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      deps.db,
      {
        eventType: "admin.user.role_changed",
        actorUid: admin.uid,
        targetType: "user",
        targetId: target.uid,
        outcome: "success",
        ipHash: reqMeta.ipHash,
        userAgentSummary: reqMeta.userAgentSummary,
        requestId: reqMeta.requestId,
        metadata: { previousRole: target.role, nextRole },
      },
      nowMs,
    );

    return {
      updated: { ...target, role: nextRole, sessionVersion: nextSv, updatedAt: nowIso },
      changed: true,
      auditOutboxId,
    };
  });

  if (txOut.changed) {
    try {
      await revokeAllUserSessions(targetUid, {
        db: deps.db,
        now: deps.now,
        bumpSessionVersion: false,
        reason: "admin",
      });
    } catch (err) {
      getSecurityLogger().warn({ err, targetUid }, "admin_role_change_sweep_failed");
    }
    await drainOrScheduleAuditOutbox(txOut.auditOutboxId, deps);
  }

  return { ok: true, user: toAdminUserSummary(txOut.updated) };
}

export interface AdminAuditEntryView {
  id: string;
  shard: number;
  seq: number;
  eventType: string;
  actorUid: string | null;
  targetType: string;
  targetId: string;
  outcome: string;
  ipHash: string;
  userAgentSummary: string;
  requestId: string;
  createdAt: string;
  entryHash: string;
  prevHash: string;
  signed: boolean;
  keyVersion: string | null;
}

function toAuditView(id: string, data: Record<string, unknown>): AdminAuditEntryView {
  return {
    id,
    shard: Number(data.shard ?? 0),
    seq: Number(data.seq ?? 0),
    eventType: String(data.eventType ?? ""),
    actorUid: typeof data.actorUid === "string" ? data.actorUid : null,
    targetType: String(data.targetType ?? ""),
    targetId: String(data.targetId ?? ""),
    outcome: String(data.outcome ?? ""),
    ipHash: String(data.ipHash ?? ""),
    userAgentSummary: String(data.userAgentSummary ?? ""),
    requestId: String(data.requestId ?? ""),
    createdAt: String(data.createdAt ?? ""),
    entryHash: String(data.entryHash ?? ""),
    prevHash: String(data.prevHash ?? ""),
    signed: Boolean(data.signature),
    keyVersion: typeof data.keyVersion === "string" ? data.keyVersion : null,
  };
}

export interface AdminAuditFilter {
  shard?: number;
  eventType?: string;
  actorUid?: string;
  limit?: number;
  cursorId?: string;
}

function buildAdminAuditQuery(db: Firestore, filter: AdminAuditFilter): Query {
  const col = db.collection("audit_logs");
  if (
    typeof filter.shard === "number" &&
    Number.isInteger(filter.shard) &&
    filter.shard >= 0 &&
    filter.shard < AUDIT_SHARD_COUNT
  ) {
    return col.where("shard", "==", filter.shard).orderBy("seq", "desc");
  }
  if (filter.eventType && filter.eventType.trim().length > 0) {
    return col.where("eventType", "==", filter.eventType.trim()).orderBy("createdAt", "desc");
  }
  if (filter.actorUid && SAFE_ID_RE.test(filter.actorUid.trim())) {
    return col.where("actorUid", "==", filter.actorUid.trim()).orderBy("createdAt", "desc");
  }
  return col.orderBy("createdAt", "desc");
}

/**
 * M11: Read-only 16-shard audit log viewer with Audit-the-Auditor signed `admin.audit.viewed`.
 */
export async function listAdminAuditLogs(
  admin: VerifiedSession,
  filter: AdminAuditFilter = {},
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
): Promise<{ items: AdminAuditEntryView[]; nextCursor: string | null }> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const limit = Math.min(50, Math.max(1, Math.trunc(filter.limit ?? 30)));

  let query = buildAdminAuditQuery(deps.db, filter).limit(limit + 1);
  if (filter.cursorId && SAFE_ID_RE.test(filter.cursorId)) {
    const cursorSnap = await deps.db.collection("audit_logs").doc(filter.cursorId).get();
    if (cursorSnap.exists) {
      query = query.startAfter(cursorSnap);
    }
  }

  const snap = await query.get();
  const hasMore = snap.docs.length > limit;
  const pageDocs = hasMore ? snap.docs.slice(0, limit) : snap.docs;
  const items = pageDocs.map((d) => toAuditView(d.id, d.data() as Record<string, unknown>));
  const nextCursor = hasMore ? (pageDocs[pageDocs.length - 1]?.id ?? null) : null;

  await recordAdminAuditEvent(
    deps.db,
    admin,
    reqMeta,
    {
      eventType: "admin.audit.viewed",
      targetType: "audit_logs",
      targetId: typeof filter.shard === "number" ? `shard_${filter.shard}` : "all_shards",
      metadata: {
        returnedCount: items.length,
        filterShard: filter.shard ?? null,
        filterEventType: filter.eventType ?? null,
        filterActorUid: filter.actorUid ?? null,
      },
    },
    deps,
  );

  return { items, nextCursor };
}

export interface SignedAdminAuditExportPayload {
  schemaVersion: "v1";
  exportedByUid: string;
  exportedAt: string;
  count: number;
  totalCount: number;
  complete: boolean;
  entries: AdminAuditEntryView[];
}

export interface SignedAdminAuditExport {
  payload: SignedAdminAuditExportPayload;
  digestSha256: string;
  signature: string;
  keyVersion: string;
  algorithm: "ECDSA-P256-SHA256";
}

function computeAdminExportDigest(payload: SignedAdminAuditExportPayload): string {
  return crypto
    .createHash("sha256")
    .update(`sentineldesk:admin-audit-export:v1\n${canonicalJson(payload)}`, "utf8")
    .digest("hex");
}

export function verifySignedAdminAuditExport(
  report: SignedAdminAuditExport,
  publicKeyPem: string,
  verifyPublicKeysJson?: string,
): boolean {
  try {
    if (
      report.algorithm !== "ECDSA-P256-SHA256" ||
      report.payload?.schemaVersion !== "v1" ||
      !Array.isArray(report.payload.entries) ||
      report.payload.count !== report.payload.entries.length
    ) {
      return false;
    }
    const recomputed = computeAdminExportDigest(report.payload);
    if (!timingSafeEqualHex(recomputed, report.digestSha256)) {
      return false;
    }
    const keyRing = buildAuditVerifyKeyRing(publicKeyPem, verifyPublicKeysJson);
    return verifyAuditHashSignature(
      recomputed,
      report.signature,
      report.keyVersion,
      keyRing,
      "admin-audit-export",
    );
  } catch {
    return false;
  }
}

function formatAdminAuditCsv(entries: readonly AdminAuditEntryView[]): string {
  const header = [
    "id",
    "shard",
    "seq",
    "createdAt",
    "eventType",
    "actorUid",
    "targetType",
    "targetId",
    "outcome",
    "ipHash",
    "userAgentSummary",
    "requestId",
    "signed",
    "entryHash",
  ].join(",");

  const esc = (raw: string | number | boolean | null) => {
    const safe = sanitizeCsvCell(raw === null ? "" : String(raw));
    if (
      safe.includes(",") ||
      safe.includes('"') ||
      safe.includes("\n") ||
      safe.includes("\r") ||
      safe.includes("'")
    ) {
      return `"${safe.replace(/"/g, '""')}"`;
    }
    return safe;
  };

  const rows = entries.map((e) =>
    [
      esc(e.id),
      esc(e.shard),
      esc(e.seq),
      esc(e.createdAt),
      esc(e.eventType),
      esc(e.actorUid ?? ""),
      esc(e.targetType),
      esc(e.targetId),
      esc(e.outcome),
      esc(e.ipHash),
      esc(e.userAgentSummary),
      esc(e.requestId),
      esc(e.signed ? "true" : "false"),
      esc(e.entryHash),
    ].join(","),
  );
  return `${header}\n${rows.join("\n")}\n`;
}

export type AdminAuditExportResult = { count: number; totalCount: number; complete: boolean } & (
  | { format: "csv"; csv: string }
  | { format: "json"; report: SignedAdminAuditExport }
);

/**
 * M11: Exports audit logs with fresh Step-Up (<=5m), fail-closed rate limit, 4 MiB cap,
 * synchronous Audit-the-Auditor `admin.audit.exported` record BEFORE returning data,
 * anti-CSV formula sanitization, and ECDSA P-256 signature under `"admin-audit-export"`.
 */
export async function exportAdminAuditLogs(
  admin: VerifiedSession,
  format: "json" | "csv",
  filter: Omit<AdminAuditFilter, "limit" | "cursorId"> = {},
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
): Promise<AdminAuditExportResult> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(admin, nowMs);

  const rl = await deps.rateLimiter.consume(
    "adminAuditExport",
    admin.uid,
    ROUTE_RATE_LIMITS.adminAuditExport,
  );
  if (!rl.allowed) {
    throw new AdminRateLimitError(rl.retryAfterSeconds);
  }

  const baseQuery = buildAdminAuditQuery(deps.db, filter);
  const preCount = (await baseQuery.count().get()).data().count;
  const pagedQuery = baseQuery.limit(EXPORT_PAGE_SIZE);

  // DG4-11: Reserve 64 KiB headroom for outer signed envelope & array separators so compact JSON stays <= 4 MiB
  const entriesByteCap = MAX_ADMIN_EXPORT_BYTES - 65_536;
  const entries: AdminAuditEntryView[] = [];
  let bytes = 0;
  let complete = true;
  let totalCount = preCount;
  let page = await pagedQuery.get();
  while (true) {
    let capped = false;
    for (const doc of page.docs) {
      const view = toAuditView(doc.id, doc.data() as Record<string, unknown>);
      bytes += Buffer.byteLength(JSON.stringify(view), "utf8") + 1;
      if (bytes > entriesByteCap) {
        complete = false;
        totalCount = Math.max(preCount, entries.length + 1);
        capped = true;
        break;
      }
      entries.push(view);
    }
    if (capped) break;
    const last = page.docs.at(-1);
    if (!last || page.docs.length < EXPORT_PAGE_SIZE) {
      totalCount = entries.length;
      complete = true;
      break;
    }
    page = await pagedQuery.startAfter(last).get();
  }

  const nowDate = new Date(deps.now());
  const nowIso = nowDate.toISOString();

  // Synchronous signed Audit-the-Auditor event written BEFORE returning audit data
  await appendAuditLog(
    {
      eventType: "admin.audit.exported",
      actorUid: admin.uid,
      targetType: "audit_logs",
      targetId: typeof filter.shard === "number" ? `shard_${filter.shard}` : "all_shards",
      outcome: "success",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
      metadata: {
        format,
        count: entries.length,
        totalCount,
        complete,
      },
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => nowDate,
    },
  );

  if (format === "csv") {
    return {
      format: "csv",
      csv: formatAdminAuditCsv(entries),
      count: entries.length,
      totalCount,
      complete,
    };
  }

  const payload: SignedAdminAuditExportPayload = {
    schemaVersion: "v1",
    exportedByUid: admin.uid,
    exportedAt: nowIso,
    count: entries.length,
    totalCount,
    complete,
    entries,
  };
  const digestSha256 = computeAdminExportDigest(payload);
  const { signature, keyVersion } = signAuditHash(
    digestSha256,
    deps.signingPrivateKeyPem,
    "admin-audit-export",
  );

  return {
    format: "json",
    report: {
      payload,
      digestSha256,
      signature,
      keyVersion,
      algorithm: "ECDSA-P256-SHA256",
    },
    count: entries.length,
    totalCount,
    complete,
  };
}

const hashVerifyPass = (body: string) =>
  crypto.createHash("sha256").update(body, "utf8").digest("hex");

/**
 * The browser carries an unfinished pass, not Firestore: whoever can rewrite the log could also put an old
 * cursor back there and have the edited rows skipped.
 */
function sealVerifyPass(pass: AuditVerifyPass, adminUid: string, signingKeyPem: string): string {
  const body = Buffer.from(JSON.stringify({ adminUid, pass }), "utf8").toString("base64url");
  const { signature, keyVersion } = signAuditHash(
    hashVerifyPass(body),
    signingKeyPem,
    "verify-pass",
  );
  return `${body}.${keyVersion}.${signature}`;
}

function openVerifyPass(
  token: string,
  adminUid: string,
  keyRing: ReadonlyMap<string, crypto.KeyObject>,
  nowMs: number,
): AuditVerifyPass {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AuthError("VERIFY_PASS_INVALID", 400);
  }
  const [body = "", keyVersion = "", signature = ""] = parts;
  if (
    verifyAuditHashSignature(hashVerifyPass(body), signature, keyVersion, keyRing, "verify-pass")
  ) {
    const sealed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as {
      adminUid: string;
      pass: AuditVerifyPass;
    };
    if (
      sealed.adminUid === adminUid &&
      nowMs - Date.parse(sealed.pass.startedAt) <= VERIFY_PASS_MAX_AGE_MS
    ) {
      return sealed.pass;
    }
  }
  throw new AuthError("VERIFY_PASS_INVALID", 400);
}

export interface AdminAuditVerification {
  /** True only when `complete` is true and no shard failed. */
  valid: boolean;
  complete: boolean;
  totalChecked: number;
  failedShards: Array<{ shard: number; failedIndex: number; reason: string }>;
  verifiedAt: string;
  /** Present until the pass is complete; send it back to continue. */
  resumeToken?: string;
}

export async function runAdminAuditVerification(
  admin: VerifiedSession,
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
  resumeToken?: string,
): Promise<AdminAuditVerification> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(admin, nowMs);

  const keyRing = rawDeps.verifyKeyRing ?? getAuditKeyRing();
  const nowDate = new Date(nowMs);
  const previous =
    resumeToken === undefined ? undefined : openVerifyPass(resumeToken, admin.uid, keyRing, nowMs);
  const { resume, ...result } = await verifyAllAuditShards({
    db: deps.db,
    keyRing,
    now: () => nowDate,
    maxDurationMs: rawDeps.verifyBudgetMs ?? VERIFY_RUN_BUDGET_MS,
    resume: previous,
  });
  const complete = resume === undefined;

  await appendAuditLog(
    {
      eventType: complete ? "admin.audit.verified" : "admin.audit.verify_incomplete",
      actorUid: admin.uid,
      targetType: "audit_logs",
      targetId: "all_shards",
      outcome: result.failedShards.length === 0 ? "success" : "failure",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
      metadata: {
        valid: result.valid,
        complete,
        startedAt: previous?.startedAt ?? nowDate.toISOString(),
        totalChecked: result.totalChecked,
        failedShardCount: result.failedShards.length,
      },
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    },
  );

  return {
    ...result,
    complete,
    verifiedAt: nowDate.toISOString(),
    ...(resume
      ? { resumeToken: sealVerifyPass(resume, admin.uid, deps.signingPrivateKeyPem) }
      : {}),
  };
}

export interface AdminOpsHealthSnapshot {
  auditOutbox: { pending: number; deadLetter: number };
  emailOutbox: { pending: number; sending: number; failed: number; deadLetter: number };
  latestCheckpoint: {
    checkpointId: string;
    createdAt: string;
    anchoredExternally: boolean;
  } | null;
  shards: Array<{ shard: number; lastSeq: number; lastCreatedAt: string | null }>;
  mfaLockedUsers: Array<{
    uid: string;
    email: string;
    mfaFailedCount: number;
    mfaLockedUntil: string;
  }>;
  activeThrottles: Array<{
    keyPrefix: string;
    failedCount: number;
    lockedUntil: string;
  }>;
}

async function countOf(query: Query): Promise<number> {
  return (await query.count().get()).data().count;
}

export async function getAdminOpsHealth(
  admin: VerifiedSession,
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
): Promise<AdminOpsHealthSnapshot> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const nowIso = new Date(deps.now()).toISOString();

  const [
    auditPending,
    auditDead,
    mailPending,
    mailSending,
    mailFailed,
    mailDead,
    cpLatestSnap,
    shardHeadSnaps,
    lockedUsersSnap,
    lockedThrottlesSnap,
  ] = await Promise.all([
    countOf(deps.db.collection("audit_outbox").where("status", "==", "pending")),
    countOf(deps.db.collection("audit_outbox").where("status", "==", "dead_letter")),
    countOf(deps.db.collection("email_outbox").where("status", "==", "pending")),
    countOf(deps.db.collection("email_outbox").where("status", "==", "sending")),
    countOf(deps.db.collection("email_outbox").where("status", "==", "failed")),
    countOf(deps.db.collection("email_outbox").where("status", "==", "dead_letter")),
    deps.db.collection("audit_checkpoint_heads").doc("latest").get(),
    Promise.all(
      Array.from({ length: AUDIT_SHARD_COUNT }, (_, shard) =>
        deps.db.collection("audit_heads").doc(`shard_${shard}`).get(),
      ),
    ),
    deps.db
      .collection("users")
      .where("mfaLockedUntil", ">", nowIso)
      .orderBy("mfaLockedUntil", "asc")
      .limit(20)
      .get(),
    deps.db
      .collection("login_throttle")
      .where("lockedUntil", ">", nowIso)
      .orderBy("lockedUntil", "asc")
      .limit(20)
      .get(),
  ]);

  let latestCheckpoint: AdminOpsHealthSnapshot["latestCheckpoint"] = null;
  if (cpLatestSnap.exists) {
    const d = cpLatestSnap.data() as {
      checkpointId?: string;
      createdAt?: string;
      anchoredExternally?: boolean;
    };
    if (d.checkpointId && d.createdAt) {
      latestCheckpoint = {
        checkpointId: d.checkpointId,
        createdAt: d.createdAt,
        anchoredExternally: Boolean(d.anchoredExternally),
      };
    }
  }

  const shards = shardHeadSnaps.map((snap, shard) => {
    const d = snap.exists
      ? (snap.data() as { lastSeq?: number; lastCreatedAt?: string })
      : undefined;
    return {
      shard,
      lastSeq: d?.lastSeq ?? 0,
      lastCreatedAt: d?.lastCreatedAt ?? null,
    };
  });

  const mfaLockedUsers = lockedUsersSnap.docs.map((d) => {
    const u = d.data() as UserDocument;
    return {
      uid: u.uid,
      email: u.email,
      mfaFailedCount: u.mfaFailedCount ?? 0,
      mfaLockedUntil: String(u.mfaLockedUntil ?? ""),
    };
  });

  const activeThrottles = lockedThrottlesSnap.docs.map((d) => {
    const t = d.data() as { failedCount?: number; lockedUntil?: string };
    return {
      keyPrefix: `${d.id.slice(0, 12)}…`,
      failedCount: t.failedCount ?? 0,
      lockedUntil: String(t.lockedUntil ?? ""),
    };
  });

  await recordAdminAuditEvent(
    deps.db,
    admin,
    reqMeta,
    {
      eventType: "admin.ops.viewed",
      targetType: "ops",
      targetId: "health",
      metadata: {
        auditPending,
        auditDead,
        mailPending,
        mailFailed,
        mailDead,
        lockedUsers: mfaLockedUsers.length,
        lockedThrottles: activeThrottles.length,
      },
    },
    deps,
  );

  return {
    auditOutbox: { pending: auditPending, deadLetter: auditDead },
    emailOutbox: {
      pending: mailPending,
      sending: mailSending,
      failed: mailFailed,
      deadLetter: mailDead,
    },
    latestCheckpoint,
    shards,
    mfaLockedUsers,
    activeThrottles,
  };
}

export type AdminSafeOp = "drain_audit_outbox" | "sweep_email_outbox" | "create_audit_checkpoint";

export async function triggerAdminSafeOp(
  admin: VerifiedSession,
  op: AdminSafeOp,
  reqMeta: RequestMeta,
  rawDeps: AdminConsoleDeps = {},
): Promise<{ ok: true; op: AdminSafeOp; summary: Record<string, unknown> }> {
  assertAdminRole(admin);
  const deps = resolveAuthDeps(rawDeps);
  const nowMs = deps.now();
  assertStepUpFresh(admin, nowMs);

  let summary: Record<string, unknown> = {};
  if (op === "drain_audit_outbox") {
    const res = await sweepPendingAuditOutbox({
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    });
    summary = { committed: res.committed, failed: res.failed };
  } else if (op === "sweep_email_outbox") {
    const env = rawDeps.db ? null : getServerEnv();
    const res = await sweepPendingOutbox({
      db: deps.db,
      kms: deps.kms,
      fromEmail: env?.EMAIL_FROM ?? "security@sentineldesk.local",
      now: deps.now,
    });
    summary = { dispatched: res.dispatched, failed: res.failed };
  } else {
    const cp = await createSignedAuditCheckpoint({
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      anchorSink: rawDeps.anchorSink,
      now: () => new Date(deps.now()),
    });
    summary = {
      checkpointId: cp.checkpointId,
      anchoredExternally: cp.anchoredExternally,
      createdAt: cp.createdAt,
    };
  }

  await appendAuditLog(
    {
      eventType: "admin.ops.triggered",
      actorUid: admin.uid,
      targetType: "ops",
      targetId: op,
      outcome: "success",
      ipHash: reqMeta.ipHash,
      userAgentSummary: reqMeta.userAgentSummary,
      requestId: reqMeta.requestId,
      metadata: summary,
    },
    {
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(deps.now()),
    },
  );

  return { ok: true, op, summary };
}
