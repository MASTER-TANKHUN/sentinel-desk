import "server-only";
import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { getServerEnv } from "@/env";
import { appendAuditLog, enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import { getAdminDb } from "@/server/firebase/admin";
import {
  buildFindingEvidenceAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
  encryptEnvelope,
} from "@/server/security/envelope";
import { ROUTE_RATE_LIMITS } from "@/server/security/rate-limit";
import { getKmsProvider, getRateLimiter } from "@/server/security/runtime";
import { assertPatScope, assertWorkspaceOwnership, requireSessionOnlyActor } from "./authz";
import { executeWorkspaceCursorQuery } from "./cursor";
import { buildSignedFindingReport, formatFindingsCsv, type SignedFindingReport } from "./export";
import {
  assertFindingTransition,
  createFindingSchema,
  DEFAULT_PAGINATION_LIMIT,
  domainIdSchema,
  findingSeveritySchema,
  findingStatusSchema,
  paginationQuerySchema,
  transitionFindingSchema,
  updateFindingSchema,
} from "./schemas";
import {
  type AssetDoc,
  type DomainActionContext,
  type DomainDeps,
  DomainError,
  type FindingDoc,
  type FindingSeverity,
  type FindingStatus,
  type PaginatedResult,
  type PublicFindingView,
  toPublicFindingView,
} from "./types";

const EXPORT_PAGE_SIZE = 200;
// Bounds memory and stays under the 4.5 MB response cap of Vercel Functions; reaching it is reported in the
// result, never hidden
export const MAX_EXPORT_BYTES = 4 * 1024 * 1024;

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

export async function createFinding(
  ctx: DomainActionContext,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<PublicFindingView> {
  assertPatScope(ctx.actor, "findings:write");
  const input = parseOrThrow(createFindingSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  const id = `find_${crypto.randomUUID()}`;
  const code = `SD-${id.slice(5, 13).toUpperCase()}`;

  // Pre-check asset ownership before invoking Cloud KMS (prevents wasted KMS calls on invalid/foreign assetId)
  const assetRef = db.collection("assets").doc(input.assetId);
  const preAssetSnap = await assetRef.get();
  assertWorkspaceOwnership(
    preAssetSnap.exists ? (preAssetSnap.data() as AssetDoc) : null,
    ctx.actor.workspaceId,
  );

  // ADR-04 + M9: Pre-encrypt restrictedEvidence strictly OUTSIDE the Firestore transaction
  let restrictedEvidenceEnc: EnvelopeCiphertext | null = null;
  if (input.restrictedEvidence && input.restrictedEvidence.length > 0) {
    const kms = deps.kms ?? getKmsProvider();
    const aad = buildFindingEvidenceAad({
      workspaceId: ctx.actor.workspaceId,
      assetId: input.assetId,
      findingId: id,
    });
    restrictedEvidenceEnc = await encryptEnvelope(input.restrictedEvidence, aad, kms);
  }

  const doc: FindingDoc = {
    id,
    workspaceId: ctx.actor.workspaceId,
    ownerId: ctx.actor.uid,
    assetId: input.assetId,
    code,
    title: input.title,
    strideCategory: input.strideCategory,
    severity: input.severity,
    cvssScore: input.cvssScore,
    status: "open",
    version: 1,
    pocMarkdown: input.pocMarkdown,
    restrictedEvidenceEnc,
    remediationSummary: input.remediationSummary,
    dueDate: input.dueDate ?? null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  let auditOutboxId: string | null = null;
  await db.runTransaction(async (tx) => {
    // Re-verify cross-workspace referential integrity atomically inside transaction (TOCTOU safe)
    const txAssetSnap = await tx.get(assetRef);
    assertWorkspaceOwnership(
      txAssetSnap.exists ? (txAssetSnap.data() as AssetDoc) : null,
      ctx.actor.workspaceId,
    );

    tx.create(db.collection("findings").doc(id), doc);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "finding.created",
        actorUid: ctx.actor.uid,
        targetType: "finding",
        targetId: id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          assetId: doc.assetId,
          severity: doc.severity,
          hasRestrictedEvidence: Boolean(restrictedEvidenceEnc),
          actorKind: ctx.actor.kind,
        },
      },
      nowMs,
    );
  });

  if (auditOutboxId) {
    deps.scheduleAuditDrain?.(auditOutboxId);
  }
  return toPublicFindingView(doc);
}

export async function getFinding(
  ctx: DomainActionContext,
  rawFindingId: string,
  deps: DomainDeps = {},
): Promise<PublicFindingView> {
  assertPatScope(ctx.actor, "findings:read");
  const idParsed = domainIdSchema.safeParse(rawFindingId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }

  const db = deps.db ?? getAdminDb();
  const snap = await db.collection("findings").doc(idParsed.data).get();
  const doc = assertWorkspaceOwnership(
    snap.exists ? (snap.data() as FindingDoc) : null,
    ctx.actor.workspaceId,
  );
  return toPublicFindingView(doc);
}

export interface ListFindingsFilter {
  status?: FindingStatus;
  severity?: FindingSeverity;
  assetId?: string;
  limit?: number;
  cursor?: string;
}

export async function listFindings(
  ctx: DomainActionContext,
  filter: ListFindingsFilter = {},
  deps: DomainDeps = {},
): Promise<PaginatedResult<PublicFindingView>> {
  assertPatScope(ctx.actor, "findings:read");
  const page = parseOrThrow(
    paginationQuerySchema.safeParse({
      limit: filter.limit ?? DEFAULT_PAGINATION_LIMIT,
      cursor: filter.cursor,
    }),
  );

  // Enforce single indexed dimension per query so every query hits a deployed composite index
  const activeFilterCount =
    (filter.status ? 1 : 0) + (filter.severity ? 1 : 0) + (filter.assetId ? 1 : 0);
  if (activeFilterCount > 1) {
    throw new DomainError("MULTIPLE_FILTERS_UNSUPPORTED", 400);
  }

  const db = deps.db ?? getAdminDb();
  let query = db.collection("findings").where("workspaceId", "==", ctx.actor.workspaceId);

  if (filter.status) {
    const status = parseOrThrow(findingStatusSchema.safeParse(filter.status));
    query = query.where("status", "==", status);
  } else if (filter.severity) {
    const severity = parseOrThrow(findingSeveritySchema.safeParse(filter.severity));
    query = query.where("severity", "==", severity);
  } else if (filter.assetId) {
    const assetId = parseOrThrow(domainIdSchema.safeParse(filter.assetId));
    query = query.where("assetId", "==", assetId);
  }

  query = query.orderBy("createdAt", "desc");

  const result = await executeWorkspaceCursorQuery<FindingDoc>({
    db,
    collectionName: "findings",
    baseQuery: query,
    workspaceId: ctx.actor.workspaceId,
    limit: page.limit,
    cursor: page.cursor,
  });

  return {
    items: result.items.map(toPublicFindingView),
    nextCursor: result.nextCursor,
  };
}

export async function updateFinding(
  ctx: DomainActionContext,
  rawFindingId: string,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<PublicFindingView> {
  assertPatScope(ctx.actor, "findings:write");
  const idParsed = domainIdSchema.safeParse(rawFindingId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }
  const input = parseOrThrow(updateFindingSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const ref = db.collection("findings").doc(idParsed.data);

  // Pre-encrypt outside transaction if restrictedEvidence is being set
  let preReadAssetId: string | null = null;
  let newEvidenceEnc: EnvelopeCiphertext | null | undefined;
  if (input.restrictedEvidence !== undefined) {
    if (input.restrictedEvidence === null || input.restrictedEvidence.length === 0) {
      newEvidenceEnc = null;
    } else {
      const preSnap = await ref.get();
      const preDoc = assertWorkspaceOwnership(
        preSnap.exists ? (preSnap.data() as FindingDoc) : null,
        ctx.actor.workspaceId,
      );
      preReadAssetId = preDoc.assetId;
      const kms = deps.kms ?? getKmsProvider();
      const aad = buildFindingEvidenceAad({
        workspaceId: ctx.actor.workspaceId,
        assetId: preDoc.assetId,
        findingId: preDoc.id,
      });
      newEvidenceEnc = await encryptEnvelope(input.restrictedEvidence, aad, kms);
    }
  }

  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  let auditOutboxId: string | null = null;

  const updated = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const existing = assertWorkspaceOwnership(
      snap.exists ? (snap.data() as FindingDoc) : null,
      ctx.actor.workspaceId,
    );
    // DG3-B-H3: Terminal verified findings are immutable; check optimistic concurrency & mitigated summary invariant
    if (existing.status === "verified") {
      throw new DomainError("FINDING_ALREADY_VERIFIED", 409);
    }
    if (input.expectedVersion !== undefined && existing.version !== input.expectedVersion) {
      throw new DomainError("VERSION_CONFLICT", 409);
    }
    if (preReadAssetId !== null && existing.assetId !== preReadAssetId) {
      throw new DomainError("VERSION_CONFLICT", 409);
    }

    const { restrictedEvidence: _rawEv, expectedVersion: _expVer, ...safeFields } = input;
    const nextSummary =
      safeFields.remediationSummary !== undefined
        ? safeFields.remediationSummary
        : existing.remediationSummary;
    if (existing.status === "mitigated" && nextSummary.trim().length === 0) {
      throw new DomainError("REMEDIATION_SUMMARY_REQUIRED", 400);
    }

    const next: FindingDoc = {
      ...existing,
      ...safeFields,
      remediationSummary: nextSummary,
      restrictedEvidenceEnc:
        newEvidenceEnc !== undefined ? newEvidenceEnc : existing.restrictedEvidenceEnc,
      version: existing.version + 1,
      updatedAt: nowIso,
    };

    tx.set(ref, next);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "finding.updated",
        actorUid: ctx.actor.uid,
        targetType: "finding",
        targetId: existing.id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          updatedFields: Object.keys(input).sort(),
          version: next.version,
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
  return toPublicFindingView(updated);
}

export async function transitionFindingStatus(
  ctx: DomainActionContext,
  rawFindingId: string,
  rawInput: unknown,
  deps: DomainDeps = {},
): Promise<PublicFindingView> {
  assertPatScope(ctx.actor, "findings:write");
  const idParsed = domainIdSchema.safeParse(rawFindingId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }
  const input = parseOrThrow(transitionFindingSchema.safeParse(rawInput));

  const db = deps.db ?? getAdminDb();
  const ref = db.collection("findings").doc(idParsed.data);
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  let auditOutboxId: string | null = null;

  const updated = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const existing = assertWorkspaceOwnership(
      snap.exists ? (snap.data() as FindingDoc) : null,
      ctx.actor.workspaceId,
    );

    if (existing.version !== input.expectedVersion) {
      throw new DomainError("VERSION_CONFLICT", 409);
    }

    const effectiveSummary =
      input.remediationSummary !== undefined
        ? input.remediationSummary
        : existing.remediationSummary;
    assertFindingTransition(existing.status, input.toStatus, effectiveSummary);

    const next: FindingDoc = {
      ...existing,
      status: input.toStatus,
      remediationSummary: effectiveSummary,
      version: existing.version + 1,
      updatedAt: nowIso,
    };

    tx.set(ref, next);
    auditOutboxId = enqueueAuditOutboxInTransaction(
      tx,
      db,
      {
        eventType: "finding.status_changed",
        actorUid: ctx.actor.uid,
        targetType: "finding",
        targetId: existing.id,
        outcome: "success",
        ipHash: ctx.reqMeta.ipHash,
        userAgentSummary: ctx.reqMeta.userAgentSummary,
        requestId: ctx.reqMeta.requestId,
        metadata: {
          workspaceId: ctx.actor.workspaceId,
          fromStatus: existing.status,
          toStatus: next.status,
          version: next.version,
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
  return toPublicFindingView(updated);
}

/**
 * ASVS V14.3 / V16.2: Restricted evidence is masked by default.
 * Reveal is strictly session-only (PATs forbidden), rate-limited (`evidenceReveal`),
 * decrypted outside any Firestore tx, and synchronously audited with an ECDSA-signed
 * `finding.evidence.reveal` log entry BEFORE returning plaintext.
 */
export async function revealFindingEvidence(
  ctx: DomainActionContext,
  rawFindingId: string,
  deps: DomainDeps = {},
): Promise<{ findingId: string; plaintext: string; auditEntryHash: string }> {
  const sessionActor = requireSessionOnlyActor(ctx.actor);
  const idParsed = domainIdSchema.safeParse(rawFindingId);
  if (!idParsed.success) {
    throw new DomainError("NOT_FOUND", 404);
  }

  const rateLimiter = deps.rateLimiter ?? getRateLimiter();
  const limitRes = await rateLimiter.consume(
    "evidenceReveal",
    sessionActor.uid,
    ROUTE_RATE_LIMITS.evidenceReveal,
  );
  if (!limitRes.allowed) {
    throw new DomainError("RATE_LIMITED", 429, {
      retryAfterSeconds: limitRes.retryAfterSeconds,
    });
  }

  const db = deps.db ?? getAdminDb();
  const snap = await db.collection("findings").doc(idParsed.data).get();
  const finding = assertWorkspaceOwnership(
    snap.exists ? (snap.data() as FindingDoc) : null,
    sessionActor.workspaceId,
  );

  if (!finding.restrictedEvidenceEnc) {
    throw new DomainError("NO_RESTRICTED_EVIDENCE", 404);
  }

  const kms = deps.kms ?? getKmsProvider();
  const aad = buildFindingEvidenceAad({
    workspaceId: finding.workspaceId,
    assetId: finding.assetId,
    findingId: finding.id,
  });
  const plaintext = await decryptEnvelope(finding.restrictedEvidenceEnc, aad, kms);

  // Synchronous ECDSA-signed audit write BEFORE returning plaintext (fail-closed)
  const entry = await appendAuditLog(
    {
      eventType: "finding.evidence.reveal",
      actorUid: sessionActor.uid,
      targetType: "finding",
      targetId: finding.id,
      outcome: "success",
      ipHash: ctx.reqMeta.ipHash,
      userAgentSummary: ctx.reqMeta.userAgentSummary,
      requestId: ctx.reqMeta.requestId,
      metadata: {
        workspaceId: finding.workspaceId,
        assetId: finding.assetId,
        sid: sessionActor.sid,
      },
    },
    {
      db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: deps.now,
    },
  );

  return {
    findingId: finding.id,
    plaintext,
    auditEntryHash: entry.entryHash,
  };
}

export type ExportFindingsResult = { count: number; totalCount: number; complete: boolean } & (
  | { format: "csv"; csv: string }
  | { format: "json"; report: SignedFindingReport }
);

async function collectFindingsForExport(
  db: Firestore,
  workspaceId: string,
): Promise<{ findings: PublicFindingView[]; totalCount: number; complete: boolean }> {
  const base = db.collection("findings").where("workspaceId", "==", workspaceId);
  const totalCount = (await base.count().get()).data().count;
  const ordered = base.orderBy("createdAt", "desc").limit(EXPORT_PAGE_SIZE);
  const findings: PublicFindingView[] = [];
  let bytes = 0;
  let page = await ordered.get();
  while (true) {
    for (const doc of page.docs) {
      const view = toPublicFindingView(doc.data() as FindingDoc);
      bytes += Buffer.byteLength(JSON.stringify(view), "utf8");
      if (bytes > MAX_EXPORT_BYTES) {
        // DG2-L6: At least one more finding (`view`) did not fit, so totalCount is at least findings.length + 1
        return { findings, totalCount: Math.max(totalCount, findings.length + 1), complete: false };
      }
      findings.push(view);
    }
    const last = page.docs.at(-1);
    if (!last || page.docs.length < EXPORT_PAGE_SIZE) {
      // M14 #16: When we scanned through the final page, findings.length is the exact complete count
      return { findings, totalCount: findings.length, complete: true };
    }
    page = await ordered.startAfter(last).get();
  }
}

export async function exportWorkspaceFindings(
  ctx: DomainActionContext,
  format: "csv" | "json",
  deps: DomainDeps = {},
): Promise<ExportFindingsResult> {
  assertPatScope(ctx.actor, "findings:read");

  // DG3-B-L1: Rate-limit bulk exports (one read per finding + synchronous audit tx + signing)
  const rateLimiter = deps.rateLimiter ?? getRateLimiter();
  const limitRes = await rateLimiter.consume(
    "findingsExport",
    ctx.actor.uid,
    ROUTE_RATE_LIMITS.findingsExport,
  );
  if (!limitRes.allowed) {
    throw new DomainError("RATE_LIMITED", 429, {
      retryAfterSeconds: limitRes.retryAfterSeconds,
    });
  }

  const db = deps.db ?? getAdminDb();
  const nowDate = (deps.now ?? (() => new Date()))();
  const nowIso = nowDate.toISOString();

  const { findings, totalCount, complete } = await collectFindingsForExport(
    db,
    ctx.actor.workspaceId,
  );
  const summary = { count: findings.length, totalCount, complete };

  await appendAuditLog(
    {
      eventType: "finding.exported",
      actorUid: ctx.actor.uid,
      targetType: "workspace",
      targetId: ctx.actor.workspaceId,
      outcome: "success",
      ipHash: ctx.reqMeta.ipHash,
      userAgentSummary: ctx.reqMeta.userAgentSummary,
      requestId: ctx.reqMeta.requestId,
      metadata: {
        format,
        ...summary,
        actorKind: ctx.actor.kind,
      },
    },
    {
      db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: deps.now,
    },
  );

  if (format === "csv") {
    return {
      format: "csv",
      csv: formatFindingsCsv(findings),
      ...summary,
    };
  }

  const signingKeyPem = deps.signingPrivateKeyPem ?? getServerEnv().AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const report = buildSignedFindingReport({
    workspaceId: ctx.actor.workspaceId,
    exportedByUid: ctx.actor.uid,
    exportedAt: nowIso,
    findings,
    totalCount,
    complete,
    signingPrivateKeyPem: signingKeyPem,
  });

  return {
    format: "json",
    report,
    ...summary,
  };
}
