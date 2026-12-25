import "server-only";
import crypto from "node:crypto";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { getAdminDb } from "@/server/firebase/admin";
import { assertPatScope, assertWorkspaceOwnership } from "./authz";
import { executeWorkspaceCursorQuery } from "./cursor";
import {
  createAssetSchema,
  DEFAULT_PAGINATION_LIMIT,
  domainIdSchema,
  paginationQuerySchema,
  updateAssetSchema,
} from "./schemas";
import {
  type AssetDoc,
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

export async function createAsset(
  ctx: DomainActionContext,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<AssetDoc> {
  assertPatScope(ctx.actor, "assets:write");
  const input = parseOrThrow(createAssetSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const id = `asset_${crypto.randomUUID()}`;

  const doc: AssetDoc = {
    id,
    workspaceId: ctx.actor.workspaceId,
    ownerId: ctx.actor.uid,
    name: input.name,
    targetHost: input.targetHost,
    assetType: input.assetType,
    environment: input.environment,
    criticality: input.criticality,
    exposure: input.exposure,
    description: input.description,
    archived: false,
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  let auditOutboxId: string | null = null;
  await db.runTransaction(async (tx) => {
    tx.create(db.collection("assets").doc(id), doc);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "asset.created",
        actorUid: ctx.actor.uid,
        targetType: "asset",
        targetId: id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          assetType: doc.assetType,
          criticality: doc.criticality,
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

export async function getAsset(
  ctx: DomainActionContext,
  rawAssetId: string,
  deps: DomainDeps = {},
): Promise<AssetDoc> {
  assertPatScope(ctx.actor, "assets:read");
  const idParsed = domainIdSchema.safeParse(rawAssetId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }

  const db = deps.db ?? getAdminDb();
  const snap = await db.collection("assets").doc(idParsed.data).get();
  const doc = snap.exists ? (snap.data() as AssetDoc) : null;
  return assertWorkspaceOwnership(doc, ctx.actor.workspaceId);
}

export interface ListAssetsFilter {
  archived?: boolean;
  limit?: number;
  cursor?: string;
}

export async function listAssets(
  ctx: DomainActionContext,
  filter: ListAssetsFilter = {},
  deps: DomainDeps = {},
): Promise<PaginatedResult<AssetDoc>> {
  assertPatScope(ctx.actor, "assets:read");
  const page = parseOrThrow(
    paginationQuerySchema.safeParse({
      limit: filter.limit ?? DEFAULT_PAGINATION_LIMIT,
      cursor: filter.cursor,
    }),
  );

  const db = deps.db ?? getAdminDb();
  const archived = filter.archived ?? false;
  // Matches firestore.indexes.json composite index: assets(workspaceId ASC, archived ASC, createdAt DESC)
  const baseQuery = db
    .collection("assets")
    .where("workspaceId", "==", ctx.actor.workspaceId)
    .where("archived", "==", archived)
    .orderBy("createdAt", "desc");

  return executeWorkspaceCursorQuery<AssetDoc>({
    db,
    collectionName: "assets",
    baseQuery,
    workspaceId: ctx.actor.workspaceId,
    limit: page.limit,
    cursor: page.cursor,
  });
}

export async function updateAsset(
  ctx: DomainActionContext,
  rawAssetId: string,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<AssetDoc> {
  assertPatScope(ctx.actor, "assets:write");
  const idParsed = domainIdSchema.safeParse(rawAssetId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }
  const input = parseOrThrow(updateAssetSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const ref = db.collection("assets").doc(idParsed.data);

  let auditOutboxId: string | null = null;
  const updated = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const existing = assertWorkspaceOwnership(
      snap.exists ? (snap.data() as AssetDoc) : null,
      ctx.actor.workspaceId,
    );

    const next: AssetDoc = {
      ...existing,
      ...input,
      updatedAt: nowIso,
    };
    tx.set(ref, next);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "asset.updated",
        actorUid: ctx.actor.uid,
        targetType: "asset",
        targetId: existing.id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          updatedFields: Object.keys(input).sort(),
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

export async function archiveAsset(
  ctx: DomainActionContext,
  rawAssetId: string,
  deps: DomainDeps = {},
): Promise<AssetDoc> {
  assertPatScope(ctx.actor, "assets:write");
  const idParsed = domainIdSchema.safeParse(rawAssetId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const ref = db.collection("assets").doc(idParsed.data);

  let auditOutboxId: string | null = null;
  const archived = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const existing = assertWorkspaceOwnership(
      snap.exists ? (snap.data() as AssetDoc) : null,
      ctx.actor.workspaceId,
    );

    const next: AssetDoc = {
      ...existing,
      archived: true,
      updatedAt: nowIso,
    };
    tx.set(ref, next);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "asset.archived",
        actorUid: ctx.actor.uid,
        targetType: "asset",
        targetId: existing.id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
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
  return archived;
}
