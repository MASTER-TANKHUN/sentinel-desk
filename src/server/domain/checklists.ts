import "server-only";
import crypto from "node:crypto";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { getAdminDb } from "@/server/firebase/admin";
import { assertPatScope, assertWorkspaceOwnership } from "./authz";
import { executeWorkspaceCursorQuery } from "./cursor";
import {
  createChecklistSchema,
  DEFAULT_PAGINATION_LIMIT,
  domainIdSchema,
  paginationQuerySchema,
  updateChecklistItemSchema,
} from "./schemas";
import {
  type AssetDoc,
  type ChecklistDoc,
  type DomainActionContext,
  type DomainDeps,
  DomainError,
  type PaginatedResult,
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

export async function createChecklist(
  ctx: DomainActionContext,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<ChecklistDoc> {
  assertPatScope(ctx.actor, "checklists:write");
  const input = parseOrThrow(createChecklistSchema.safeParse(rawInput));

  const seenIds = new Set<string>();
  for (const item of input.items) {
    if (seenIds.has(item.id)) {
      throw new DomainError("DUPLICATE_ITEM_ID", 400);
    }
    seenIds.add(item.id);
  }

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const id = `chk_${crypto.randomUUID()}`;

  const doc: ChecklistDoc = {
    id,
    workspaceId: ctx.actor.workspaceId,
    ownerId: ctx.actor.uid,
    assetId: input.assetId ?? null,
    title: input.title,
    standard: input.standard,
    items: input.items,
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  let auditOutboxId: string | null = null;
  await db.runTransaction(async (tx) => {
    if (doc.assetId) {
      // ADR-04: Cross-workspace optional assetId referential guard inside transaction
      const assetSnap = await tx.get(db.collection("assets").doc(doc.assetId));
      assertWorkspaceOwnership(
        assetSnap.exists ? (assetSnap.data() as AssetDoc) : null,
        ctx.actor.workspaceId,
      );
    }

    tx.create(db.collection("checklists").doc(id), doc);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "checklist.created",
        actorUid: ctx.actor.uid,
        targetType: "checklist",
        targetId: id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          standard: doc.standard,
          itemCount: doc.items.length,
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

export async function getChecklist(
  ctx: DomainActionContext,
  rawChecklistId: string,
  deps: DomainDeps = {},
): Promise<ChecklistDoc> {
  assertPatScope(ctx.actor, "checklists:read");
  const idParsed = domainIdSchema.safeParse(rawChecklistId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }

  const db = deps.db ?? getAdminDb();
  const snap = await db.collection("checklists").doc(idParsed.data).get();
  return assertWorkspaceOwnership(
    snap.exists ? (snap.data() as ChecklistDoc) : null,
    ctx.actor.workspaceId,
  );
}

export async function listChecklists(
  ctx: DomainActionContext,
  filter: { limit?: number; cursor?: string } = {},
  deps: DomainDeps = {},
): Promise<PaginatedResult<ChecklistDoc>> {
  assertPatScope(ctx.actor, "checklists:read");
  const page = parseOrThrow(
    paginationQuerySchema.safeParse({
      limit: filter.limit ?? DEFAULT_PAGINATION_LIMIT,
      cursor: filter.cursor,
    }),
  );

  const db = deps.db ?? getAdminDb();
  // Matches firestore.indexes.json: checklists(workspaceId ASC, createdAt DESC)
  const baseQuery = db
    .collection("checklists")
    .where("workspaceId", "==", ctx.actor.workspaceId)
    .orderBy("createdAt", "desc");

  return executeWorkspaceCursorQuery<ChecklistDoc>({
    db,
    collectionName: "checklists",
    baseQuery,
    workspaceId: ctx.actor.workspaceId,
    limit: page.limit,
    cursor: page.cursor,
  });
}

export async function updateChecklistItem(
  ctx: DomainActionContext,
  rawChecklistId: string,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<ChecklistDoc> {
  assertPatScope(ctx.actor, "checklists:write");
  const idParsed = domainIdSchema.safeParse(rawChecklistId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }
  const input = parseOrThrow(updateChecklistItemSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const ref = db.collection("checklists").doc(idParsed.data);
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  let auditOutboxId: string | null = null;

  const updated = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const existing = assertWorkspaceOwnership(
      snap.exists ? (snap.data() as ChecklistDoc) : null,
      ctx.actor.workspaceId,
    );

    const idx = existing.items.findIndex((item) => item.id === input.itemId);
    if (idx === -1) {
      throw new DomainError("ITEM_NOT_FOUND", 404);
    }

    const nextItems = existing.items.map((item) =>
      item.id === input.itemId
        ? {
            ...item,
            status: input.status,
            ...(input.notes !== undefined ? { notes: input.notes } : {}),
          }
        : item,
    );

    const next: ChecklistDoc = {
      ...existing,
      items: nextItems,
      updatedAt: nowIso,
    };

    tx.set(ref, next);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "checklist.item_updated",
        actorUid: ctx.actor.uid,
        targetType: "checklist",
        targetId: existing.id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          itemId: input.itemId,
          status: input.status,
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
