import "server-only";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { Firestore } from "firebase-admin/firestore";
import { getServerEnv } from "@/env";
import { getAdminDb } from "@/server/firebase/admin";
import {
  AUDIT_GENESIS_HASH,
  AUDIT_SHARD_COUNT,
  canonicalJson,
  computeAuditEntryHash,
  isCriticalAuditEvent,
  type SignedAuditEntry,
  selectAuditShard,
  signAuditHash,
  verifyAuditHashSignature,
  verifyAuditShardChain,
} from "@/server/security/audit-signer";
import { getAuditKeyRing } from "@/server/security/runtime";

const AUDIT_RETENTION_DAYS = 180;
const DAY_MS = 24 * 60 * 60 * 1000;
const AUDIT_VERIFY_PAGE_SIZE = 500;

export interface AppendAuditLogInput {
  eventType: string;
  actorUid: string | null;
  targetType: string;
  targetId: string;
  outcome: "success" | "failure" | "denied";
  ipHash: string;
  userAgentSummary: string;
  requestId: string;
  metadata?: Record<string, unknown>;
}

export interface AuditLogDeps {
  db?: Firestore;
  signingPrivateKeyPem?: string;
  now?: () => Date;
}

export interface AuditCheckpointRecord {
  checkpointId: string;
  shardHeads: Record<string, { lastSeq: number; lastHash: string }>;
  rootHash: string;
  signature: string;
  keyVersion: string;
  anchoredExternally: boolean;
  createdAt: string;
}

export interface AuditAnchorSink {
  anchor(checkpoint: AuditCheckpointRecord): Promise<boolean>;
}

export class LocalFileAuditAnchorSink implements AuditAnchorSink {
  private readonly filePath: string;

  constructor(filePath = path.resolve(process.cwd(), ".local-audit", "checkpoints.jsonl")) {
    this.filePath = filePath;
  }

  async anchor(checkpoint: AuditCheckpointRecord): Promise<boolean> {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- server-configured local anchor file path
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- server-configured local anchor file path
    await fs.appendFile(this.filePath, `${JSON.stringify(checkpoint)}\n`, "utf8");
    return true;
  }
}

export async function appendAuditLog(
  input: AppendAuditLogInput,
  deps: AuditLogDeps = {},
): Promise<SignedAuditEntry> {
  const db = deps.db ?? getAdminDb();
  const signingKeyPem = deps.signingPrivateKeyPem ?? getServerEnv().AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const nowDate = (deps.now ?? (() => new Date()))();
  const createdAt = nowDate.toISOString();
  const expiresAt = new Date(nowDate.getTime() + AUDIT_RETENTION_DAYS * DAY_MS).toISOString();

  const shard = selectAuditShard({
    actorUid: input.actorUid,
    ipHash: input.ipHash,
    requestId: input.requestId,
  });

  const headRef = db.collection("audit_heads").doc(`shard_${shard}`);

  return db.runTransaction(async (tx) => {
    const headSnap = await tx.get(headRef);
    const headData = headSnap.exists
      ? (headSnap.data() as { lastSeq?: number; lastHash?: string })
      : undefined;

    const seq = (headData?.lastSeq ?? 0) + 1;
    const prevHash = headData?.lastHash ?? AUDIT_GENESIS_HASH;
    const metadata = input.metadata ?? {};

    const payload = {
      shard,
      seq,
      prevHash,
      eventType: input.eventType,
      actorUid: input.actorUid,
      targetType: input.targetType,
      targetId: input.targetId,
      outcome: input.outcome,
      ipHash: input.ipHash,
      userAgentSummary: input.userAgentSummary,
      requestId: input.requestId,
      createdAt,
      metadata,
    };

    const entryHash = computeAuditEntryHash(payload);
    const entry: SignedAuditEntry = {
      ...payload,
      entryHash,
    };

    if (isCriticalAuditEvent(input.eventType)) {
      const signed = signAuditHash(entryHash, signingKeyPem, "entry");
      entry.signature = signed.signature;
      entry.keyVersion = signed.keyVersion;
    }

    const logRef = db.collection("audit_logs").doc(`s${shard}_${seq}`);
    tx.create(logRef, {
      ...entry,
      expiresAt,
    });
    tx.set(headRef, {
      shard,
      lastSeq: seq,
      lastHash: entryHash,
      updatedAt: createdAt,
    });

    return entry;
  });
}

export async function createSignedAuditCheckpoint(
  deps: {
    db?: Firestore;
    signingPrivateKeyPem?: string;
    anchorSink?: AuditAnchorSink | null;
    now?: () => Date;
  } = {},
): Promise<AuditCheckpointRecord> {
  const db = deps.db ?? getAdminDb();
  const signingKeyPem = deps.signingPrivateKeyPem ?? getServerEnv().AUDIT_SIGNING_PRIVATE_KEY_PEM;
  const nowDate = (deps.now ?? (() => new Date()))();
  const createdAt = nowDate.toISOString();

  const shardHeads: Record<string, { lastSeq: number; lastHash: string }> = {};
  const snaps = await Promise.all(
    Array.from({ length: AUDIT_SHARD_COUNT }, (_, shard) =>
      db.collection("audit_heads").doc(`shard_${shard}`).get(),
    ),
  );

  for (let shard = 0; shard < AUDIT_SHARD_COUNT; shard++) {
    const snap = snaps.at(shard);
    const data = snap?.exists
      ? (snap.data() as { lastSeq?: number; lastHash?: string })
      : undefined;
    shardHeads[`shard_${shard}`] = {
      lastSeq: data?.lastSeq ?? 0,
      lastHash: data?.lastHash ?? AUDIT_GENESIS_HASH,
    };
  }

  const rootHash = crypto
    .createHash("sha256")
    .update(canonicalJson(shardHeads), "utf8")
    .digest("hex");
  const { signature, keyVersion } = signAuditHash(rootHash, signingKeyPem, "checkpoint");
  const checkpointId = `cp_${nowDate.getTime()}_${crypto.randomBytes(6).toString("hex")}`;

  const record: AuditCheckpointRecord = {
    checkpointId,
    shardHeads,
    rootHash,
    signature,
    keyVersion,
    anchoredExternally: false,
    createdAt,
  };

  // P2-17: Default local file anchor sink in non-Vercel local environments unless explicitly disabled (`null`)
  const effectiveSink =
    deps.anchorSink !== undefined
      ? deps.anchorSink
      : process.env.VERCEL !== "1" && !process.env.VERCEL_ENV
        ? new LocalFileAuditAnchorSink()
        : null;

  if (effectiveSink) {
    record.anchoredExternally = await effectiveSink.anchor(record);
  }

  await db.collection("audit_checkpoints").doc(checkpointId).set(record);
  return record;
}

export interface VerifyAllShardsResult {
  valid: boolean;
  totalChecked: number;
  failedShards: Array<{ shard: number; failedIndex: number; reason: string }>;
}

async function loadVerifiedCheckpoints(
  db: Firestore,
  keyRing: ReadonlyMap<string, crypto.KeyObject>,
): Promise<AuditCheckpointRecord[]> {
  const snap = await db
    .collection("audit_checkpoints")
    .orderBy("createdAt", "desc")
    .limit(20)
    .get();

  const verified: AuditCheckpointRecord[] = [];
  for (const doc of snap.docs) {
    const cp = doc.data() as AuditCheckpointRecord;
    const expectedRoot = crypto
      .createHash("sha256")
      .update(canonicalJson(cp.shardHeads), "utf8")
      .digest("hex");
    if (
      expectedRoot === cp.rootHash &&
      verifyAuditHashSignature(cp.rootHash, cp.signature, cp.keyVersion, keyRing, "checkpoint")
    ) {
      verified.push(cp);
    }
  }
  return verified;
}

export async function verifyAllAuditShards(
  deps: { db?: Firestore; keyRing?: ReadonlyMap<string, crypto.KeyObject>; pageSize?: number } = {},
): Promise<VerifyAllShardsResult> {
  const db = deps.db ?? getAdminDb();
  const keyRing = deps.keyRing ?? getAuditKeyRing();
  const pageSize = deps.pageSize ?? AUDIT_VERIFY_PAGE_SIZE;

  const [verifiedCheckpoints, headSnaps] = await Promise.all([
    loadVerifiedCheckpoints(db, keyRing),
    Promise.all(
      Array.from({ length: AUDIT_SHARD_COUNT }, (_, shard) =>
        db.collection("audit_heads").doc(`shard_${shard}`).get(),
      ),
    ),
  ]);

  let totalChecked = 0;
  const failedShards: Array<{ shard: number; failedIndex: number; reason: string }> = [];

  for (let shard = 0; shard < AUDIT_SHARD_COUNT; shard++) {
    const headSnap = headSnaps.at(shard);
    const headData = headSnap?.exists
      ? (headSnap.data() as { lastSeq?: number; lastHash?: string })
      : undefined;
    const headSeq = headData?.lastSeq ?? 0;
    const headHash = headData?.lastHash ?? AUDIT_GENESIS_HASH;
    const shardKey = `shard_${shard}`;

    let lastSeenSeq: number | undefined;
    let lastSeenHash: string | undefined;
    let shardChecked = 0;
    let shardFailed = false;
    let pageExpectedSeq: number | undefined;
    let pageAnchorPrevHash: string | undefined;

    while (true) {
      let query = db.collection("audit_logs").where("shard", "==", shard).orderBy("seq", "asc");
      if (lastSeenSeq !== undefined) {
        query = query.startAfter(lastSeenSeq);
      }
      const snap = await query.limit(pageSize).get();
      if (snap.empty) {
        break;
      }

      const entries = snap.docs.map((doc) => doc.data() as SignedAuditEntry);
      const firstEntry = entries[0];
      if (!firstEntry) {
        break;
      }

      // First page: anchor from genesis (seq 1) or from a verified checkpoint when 180d TTL pruned older entries
      if (shardChecked === 0) {
        if (firstEntry.seq === 1) {
          pageExpectedSeq = 1;
          pageAnchorPrevHash = AUDIT_GENESIS_HASH;
        } else {
          const anchorCp = verifiedCheckpoints.find(
            (cp) => cp.shardHeads[shardKey]?.lastSeq === firstEntry.seq - 1,
          );
          if (anchorCp) {
            pageExpectedSeq = firstEntry.seq;
            pageAnchorPrevHash = anchorCp.shardHeads[shardKey]?.lastHash;
          } else {
            pageExpectedSeq = 1;
            pageAnchorPrevHash = AUDIT_GENESIS_HASH;
          }
        }
      }

      const result = verifyAuditShardChain(entries, keyRing, {
        expectedShard: shard,
        expectedStartSeq: pageExpectedSeq,
        anchorPrevHash: pageAnchorPrevHash,
      });

      if (!result.valid) {
        failedShards.push({
          shard,
          failedIndex: shardChecked + result.failedIndex,
          reason: result.reason,
        });
        shardFailed = true;
        break;
      }

      const lastEntry = entries[entries.length - 1];
      shardChecked += result.checked;
      if (lastEntry) {
        lastSeenSeq = lastEntry.seq;
        lastSeenHash = lastEntry.entryHash;
        pageExpectedSeq = lastEntry.seq + 1;
        pageAnchorPrevHash = lastEntry.entryHash;
      }

      if (snap.docs.length < pageSize) {
        break;
      }
    }

    if (shardFailed) {
      continue;
    }

    // P2-17: Assert tail matches audit_heads/shard_{N} to detect tail-truncation tampering
    if (shardChecked === 0) {
      if (headSeq > 0) {
        const fullyExpiredAtVerifiedCheckpoint = verifiedCheckpoints.some(
          (cp) =>
            cp.shardHeads[shardKey]?.lastSeq === headSeq &&
            cp.shardHeads[shardKey]?.lastHash === headHash,
        );
        if (!fullyExpiredAtVerifiedCheckpoint) {
          failedShards.push({
            shard,
            failedIndex: 0,
            reason: "TAIL_TRUNCATED_OR_MISSING_ENTRIES",
          });
        }
      }
      continue;
    }

    if (headSeq > 0 && (lastSeenSeq !== headSeq || lastSeenHash !== headHash)) {
      failedShards.push({
        shard,
        failedIndex: shardChecked - 1,
        reason: "HEAD_TAIL_MISMATCH",
      });
      continue;
    }

    totalChecked += shardChecked;
  }

  return {
    valid: failedShards.length === 0,
    totalChecked,
    failedShards,
  };
}
