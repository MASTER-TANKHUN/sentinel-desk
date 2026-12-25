import "server-only";
import crypto from "node:crypto";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { getAdminDb } from "@/server/firebase/admin";
import { assertPatScope, assertWorkspaceOwnership } from "./authz";
import { executeWorkspaceCursorQuery } from "./cursor";
import {
  assertRemediationTransition,
  createRemediationSchema,
  DEFAULT_PAGINATION_LIMIT,
  domainIdSchema,
  paginationQuerySchema,
  remediationStatusSchema,
  updateRemediationSchema,
} from "./schemas";
import {
  type DomainActionContext,
  type DomainDeps,
  DomainError,
  type FindingDoc,
  type PaginatedResult,
  type RemediationDoc,
  type RemediationStatus,
} from "./types";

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

export async function createRemediation(
  ctx: DomainActionContext,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<RemediationDoc> {
  assertPatScope(ctx.actor, "remediations:write");
  const input = parseOrThrow(createRemediationSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const id = `rem_${crypto.randomUUID()}`;
  const findingRef = db.collection("findings").doc(input.findingId);

  const doc: RemediationDoc = {
    id,
    workspaceId: ctx.actor.workspaceId,
    ownerId: ctx.actor.uid,
    findingId: input.findingId,
    title: input.title,
    notes: input.notes,
    status: "open",
    priority: input.priority,
    dueDate: input.dueDate ?? null,
    verifiedAt: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  let auditOutboxId: string | null = null;
  await db.runTransaction(async (tx) => {
    // ADR-04: Cross-workspace findingId referential guard inside transaction
    const findingSnap = await tx.get(findingRef);
    assertWorkspaceOwnership(
      findingSnap.exists ? (findingSnap.data() as FindingDoc) : null,
      ctx.actor.workspaceId,
    );

    tx.create(db.collection("remediations").doc(id), doc);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "remediation.created",
        actorUid: ctx.actor.uid,
        targetType: "remediation",
        targetId: id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          findingId: doc.findingId,
          priority: doc.priority,
          actorKind: ctx.actor.kind,
        },
      },
      nowMs,
    );
  });

  if (auditOutboxId) {
    deps.scheduleAuditDrain?.(auditOutboxId);
  }
  return doc;
}

export async function getRemediation(
  ctx: DomainActionContext,
  rawRemediationId: string,
  deps: DomainDeps = {},
): Promise<RemediationDoc> {
  assertPatScope(ctx.actor, "remediations:read");
  const idParsed = domainIdSchema.safeParse(rawRemediationId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }

  const db = deps.db ?? getAdminDb();
  const snap = await db.collection("remediations").doc(idParsed.data).get();
  return assertWorkspaceOwnership(
    snap.exists ? (snap.data() as RemediationDoc) : null,
    ctx.actor.workspaceId,
  );
}

export interface ListRemediationsFilter {
  findingId?: string;
  status?: RemediationStatus;
  limit?: number;
  cursor?: string;
}

export async function listRemediations(
  ctx: DomainActionContext,
  filter: ListRemediationsFilter = {},
  deps: DomainDeps = {},
): Promise<PaginatedResult<RemediationDoc>> {
  assertPatScope(ctx.actor, "remediations:read");
  const page = parseOrThrow(
    paginationQuerySchema.safeParse({
      limit: filter.limit ?? DEFAULT_PAGINATION_LIMIT,
      cursor: filter.cursor,
    }),
  );

  if (filter.findingId && filter.status) {
    throw new DomainError("MULTIPLE_FILTERS_UNSUPPORTED", 400);
  }

  const db = deps.db ?? getAdminDb();
  let query = db.collection("remediations").where("workspaceId", "==", ctx.actor.workspaceId);

  if (filter.findingId) {
    const findingId = parseOrThrow(domainIdSchema.safeParse(filter.findingId));
    query = query.where("findingId", "==", findingId).orderBy("createdAt", "desc");
  } else if (filter.status) {
    const status = parseOrThrow(remediationStatusSchema.safeParse(filter.status));
    query = query.where("status", "==", status).orderBy("dueDate", "asc");
  } else {
    query = query.orderBy("createdAt", "desc");
  }

  return executeWorkspaceCursorQuery<RemediationDoc>({
    db,
    collectionName: "remediations",
    baseQuery: query,
    workspaceId: ctx.actor.workspaceId,
    limit: page.limit,
    cursor: page.cursor,
  });
}

export async function updateRemediation(
  ctx: DomainActionContext,
  rawRemediationId: string,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<RemediationDoc> {
  assertPatScope(ctx.actor, "remediations:write");
  const idParsed = domainIdSchema.safeParse(rawRemediationId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }
  const input = parseOrThrow(updateRemediationSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const ref = db.collection("remediations").doc(idParsed.data);
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  let auditOutboxId: string | null = null;

  const updated = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const existing = assertWorkspaceOwnership(
      snap.exists ? (snap.data() as RemediationDoc) : null,
      ctx.actor.workspaceId,
    );

    // DG3-B-M1: Terminal verified remediations are immutable
    if (existing.status === "verified") {
      throw new DomainError("REMEDIATION_ALREADY_VERIFIED", 409);
    }

    const nextStatus = input.status ?? existing.status;
    assertRemediationTransition(existing.status, nextStatus);

    const next: RemediationDoc = {
      ...existing,
      ...input,
      status: nextStatus,
      verifiedAt: nextStatus === "verified" ? (existing.verifiedAt ?? nowIso) : existing.verifiedAt,
      updatedAt: nowIso,
    };

    tx.set(ref, next);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "remediation.updated",
        actorUid: ctx.actor.uid,
        targetType: "remediation",
        targetId: existing.id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          fromStatus: existing.status,
          toStatus: next.status,
          actorKind: ctx.actor.kind,
        },
      },
      nowMs,
    );
    return next;
  });

  if (auditOutboxId) {
    deps.scheduleAuditDrain?.(auditOutboxId);
  }
  return updated;
}
