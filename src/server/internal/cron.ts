import "server-only";
import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { getServerEnv } from "@/env";
import { sweepStrandedAccountDeletions } from "@/server/account/settings";
import {
  type AuditAnchorSink,
  createSignedAuditCheckpoint,
  sweepPendingAuditOutbox,
} from "@/server/audit/log";
import { type MailTransport, sweepPendingOutbox } from "@/server/mail/outbox";
import type { KmsProvider } from "@/server/security/kms";
import { getSecurityLogger } from "@/server/security/logger";

export interface CronJobDeps {
  cronSecret?: string;
  db?: Firestore;
  kms?: KmsProvider;
  transport?: MailTransport;
  fromEmail?: string;
  signingPrivateKeyPem?: string;
  anchorSink?: AuditAnchorSink | null;
  now?: () => number;
}

export type CronJobResult =
  | {
      ok: true;
      status: 200;
      job: "outbox-sweep";
      email: { dispatched: number; failed: number };
      audit: { committed: number; failed: number };
    }
  | {
      ok: true;
      status: 200;
      job: "audit-outbox";
      audit: { committed: number; failed: number };
    }
  | {
      ok: true;
      status: 200;
      job: "audit-checkpoint";
      checkpointId: string;
      rootHash: string;
      anchoredExternally: boolean;
    }
  | {
      ok: false;
      status: 401 | 404;
      code: "UNAUTHORIZED" | "NOT_FOUND";
    };

function verifyBearerSecret(
  authHeader: string | null,
  expectedSecret: string | undefined,
): boolean {
  if (!authHeader || !expectedSecret || expectedSecret.trim().length === 0) {
    return false;
  }
  const prefix = "Bearer ";
  if (!authHeader.startsWith(prefix)) {
    return false;
  }
  const provided = authHeader.slice(prefix.length).trim();
  if (provided.length === 0) {
    return false;
  }
  const providedDigest = crypto.createHash("sha256").update(provided, "utf8").digest();
  const expectedDigest = crypto.createHash("sha256").update(expectedSecret.trim(), "utf8").digest();
  return crypto.timingSafeEqual(providedDigest, expectedDigest);
}

export async function handleCronJob(
  job: string,
  authHeader: string | null,
  deps: CronJobDeps = {},
): Promise<CronJobResult> {
  const secret = deps.cronSecret !== undefined ? deps.cronSecret : getServerEnv().CRON_SECRET;
  if (!verifyBearerSecret(authHeader, secret)) {
    return { ok: false, status: 401, code: "UNAUTHORIZED" };
  }

  const nowMsFn = deps.now ?? (() => Date.now());

  if (job === "outbox-sweep") {
    const [email, audit] = await Promise.all([
      sweepPendingOutbox({
        db: deps.db,
        kms: deps.kms,
        transport: deps.transport,
        fromEmail: deps.fromEmail,
        now: nowMsFn,
      }),
      sweepPendingAuditOutbox({
        db: deps.db,
        signingPrivateKeyPem: deps.signingPrivateKeyPem,
        now: () => new Date(nowMsFn()),
      }),
    ]);
    // DG4-03: Best-effort reaper for any interrupted PDPA Stage 2 deletions (never fails the outbox sweep)
    try {
      await sweepStrandedAccountDeletions({
        db: deps.db,
        kms: deps.kms,
        signingPrivateKeyPem: deps.signingPrivateKeyPem,
        now: nowMsFn,
      });
    } catch (err) {
      getSecurityLogger().warn({ err }, "cron_account_deletion_reap_deferred");
    }
    return { ok: true, status: 200, job, email, audit };
  }

  if (job === "audit-outbox") {
    const audit = await sweepPendingAuditOutbox({
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      now: () => new Date(nowMsFn()),
    });
    return { ok: true, status: 200, job, audit };
  }

  if (job === "audit-checkpoint") {
    const cp = await createSignedAuditCheckpoint({
      db: deps.db,
      signingPrivateKeyPem: deps.signingPrivateKeyPem,
      anchorSink: deps.anchorSink,
      now: () => new Date(nowMsFn()),
    });
    return {
      ok: true,
      status: 200,
      job,
      checkpointId: cp.checkpointId,
      rootHash: cp.rootHash,
      anchoredExternally: cp.anchoredExternally,
    };
  }

  return { ok: false, status: 404, code: "NOT_FOUND" };
}
