import "server-only";
import crypto from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import { getServerEnv, isRealProductionRuntime } from "@/env";
import {
  type AppendAuditLogInput,
  drainAuditOutboxEntry,
  enqueueAuditOutboxInTransaction,
} from "@/server/audit/log";
import { getAdminDb } from "@/server/firebase/admin";
import { HKDF_PURPOSES, hmacHex } from "@/server/security/hkdf";
import type { KmsProvider } from "@/server/security/kms";
import { getSecurityLogger } from "@/server/security/logger";
import type { RateLimiter } from "@/server/security/rate-limit";
import { deriveServerPurposeKey, getKmsProvider, getRateLimiter } from "@/server/security/runtime";

export type IssuedAuthTokenPurpose =
  | "verify_email"
  | "reset_password"
  | "change_email"
  | "revert_email_change"
  | "mfa_disable";

export interface AuthServiceDeps {
  db?: Firestore;
  kms?: KmsProvider;
  rateLimiter?: RateLimiter;
  signingPrivateKeyPem?: string;
  jwtSecretHex?: string;
  csrfSecretHex?: string;
  emailHmacSecretHex?: string;
  ipHmacSecretHex?: string;
  uaKey?: Buffer;
  refreshMacKey?: Buffer;
  totpReplayKey?: Buffer;
  backupCodeKey?: Buffer;
  webauthnCookieKey?: Buffer;
  webauthnSealKey?: Buffer;
  appBaseUrl?: string;
  webauthnRpId?: string;
  webauthnRpName?: string;
  turnstileSecretKey?: string;
  allowLocalTurnstileBypass?: boolean;
  constantTimeFloorMs?: number;
  now?: () => number;
  /** Optional async drain scheduler (e.g. Next.js `after()`). If omitted, drains best-effort inline without throwing. */
  scheduleAuditDrain?: (outboxId: string) => void;
  /** OPUS-24: Test/harness callback receiving raw issued tokens instead of returning them in service results. */
  onTokenIssued?: (purpose: IssuedAuthTokenPurpose, token: string) => void;
}

export interface ResolvedAuthDeps {
  db: Firestore;
  kms: KmsProvider;
  rateLimiter: RateLimiter;
  signingPrivateKeyPem: string;
  jwtSecretHex: string;
  csrfSecretHex: string;
  emailHmacSecretHex: string;
  ipHmacSecretHex: string;
  uaKey: Buffer;
  refreshMacKey: Buffer;
  deviceKey: Buffer;
  getTotpReplayKey: () => Buffer;
  getBackupCodeKey: () => Buffer;
  getWebauthnCookieKey: () => Buffer;
  getWebauthnSealKey: () => Buffer;
  appBaseUrl: string;
  webauthnRpId: string;
  webauthnRpName: string;
  turnstileSecretKey: string | undefined;
  allowLocalTurnstileBypass: boolean;
  constantTimeFloorMs: number;
  now: () => number;
  scheduleAuditDrain?: (outboxId: string) => void;
  onTokenIssued?: (purpose: IssuedAuthTokenPurpose, token: string) => void;
}

export function resolveAuthDeps(deps: AuthServiceDeps = {}): ResolvedAuthDeps {
  const needsEnv =
    !deps.signingPrivateKeyPem ||
    !deps.jwtSecretHex ||
    !deps.csrfSecretHex ||
    !deps.emailHmacSecretHex ||
    !deps.ipHmacSecretHex ||
    !deps.uaKey ||
    !deps.refreshMacKey ||
    !deps.appBaseUrl;

  const env = needsEnv ? getServerEnv() : null;
  const refreshMacKey = deps.refreshMacKey ?? deriveServerPurposeKey(HKDF_PURPOSES.REFRESH_MAC);

  return {
    db: deps.db ?? getAdminDb(),
    kms: deps.kms ?? getKmsProvider(),
    rateLimiter: deps.rateLimiter ?? getRateLimiter(),
    signingPrivateKeyPem: deps.signingPrivateKeyPem ?? env?.AUDIT_SIGNING_PRIVATE_KEY_PEM ?? "",
    jwtSecretHex: deps.jwtSecretHex ?? env?.JWT_ACCESS_SECRET ?? "",
    csrfSecretHex: deps.csrfSecretHex ?? env?.CSRF_SECRET ?? "",
    emailHmacSecretHex: deps.emailHmacSecretHex ?? env?.EMAIL_HMAC_SECRET ?? "",
    ipHmacSecretHex: deps.ipHmacSecretHex ?? env?.IP_HMAC_SECRET ?? "",
    uaKey: deps.uaKey ?? deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC),
    refreshMacKey,
    deviceKey: Buffer.from(hmacHex(refreshMacKey, "sentineldesk:v1:device-key"), "hex"),
    getTotpReplayKey: () =>
      deps.totpReplayKey ?? deriveServerPurposeKey(HKDF_PURPOSES.TOTP_REPLAY_HMAC),
    getBackupCodeKey: () =>
      deps.backupCodeKey ?? deriveServerPurposeKey(HKDF_PURPOSES.BACKUP_CODE_HMAC),
    getWebauthnCookieKey: () =>
      deps.webauthnCookieKey ?? deriveServerPurposeKey(HKDF_PURPOSES.WEBAUTHN_CHALLENGE_COOKIE),
    getWebauthnSealKey: () =>
      deps.webauthnSealKey ??
      (deps.webauthnCookieKey
        ? crypto
            .createHmac("sha256", deps.webauthnCookieKey)
            .update(HKDF_PURPOSES.WEBAUTHN_CHALLENGE_SEAL, "utf8")
            .digest()
        : deriveServerPurposeKey(HKDF_PURPOSES.WEBAUTHN_CHALLENGE_SEAL)),
    appBaseUrl: (deps.appBaseUrl ?? env?.APP_BASE_URL ?? "http://localhost:3000").replace(
      /\/$/,
      "",
    ),
    webauthnRpId: deps.webauthnRpId ?? env?.WEBAUTHN_RP_ID ?? "localhost",
    webauthnRpName: deps.webauthnRpName ?? env?.WEBAUTHN_RP_NAME ?? "SentinelDesk",
    turnstileSecretKey: deps.turnstileSecretKey ?? env?.TURNSTILE_SECRET_KEY,
    allowLocalTurnstileBypass:
      deps.allowLocalTurnstileBypass ?? (env ? !isRealProductionRuntime(env) : true),
    constantTimeFloorMs:
      deps.constantTimeFloorMs ?? (env && isRealProductionRuntime(env) ? 350 : 120),
    now: deps.now ?? (() => Date.now()),
    scheduleAuditDrain: deps.scheduleAuditDrain,
    onTokenIssued: deps.onTokenIssued,
  };
}

/**
 * OPUS-15 / M9e (D6 = B') & CQ-3: Drains or schedules a transactional `audit_outbox` entry
 * without ever throwing a 500 back to the caller. If inline drain fails, the row remains
 * `"pending"` without `ttlAt` for Vercel Cron recovery.
 */
export async function drainOrScheduleAuditOutbox(
  outboxIds: string | readonly string[] | null | undefined,
  deps: ResolvedAuthDeps,
): Promise<void> {
  if (!outboxIds) {
    return;
  }
  const ids = typeof outboxIds === "string" ? [outboxIds] : outboxIds;
  for (const id of ids) {
    if (!id) continue;
    if (deps.scheduleAuditDrain) {
      deps.scheduleAuditDrain(id);
      continue;
    }
    try {
      await drainAuditOutboxEntry(id, {
        db: deps.db,
        signingPrivateKeyPem: deps.signingPrivateKeyPem,
        now: () => new Date(deps.now()),
      });
    } catch (err) {
      getSecurityLogger().warn({ err, outboxId: id }, "audit_outbox_inline_drain_deferred");
    }
  }
}

/**
 * Enqueues a standalone audit event into `audit_outbox` and triggers drain without risking 500s.
 */
export async function recordStandaloneAuditEvent(
  input: AppendAuditLogInput,
  deps: ResolvedAuthDeps,
): Promise<void> {
  const outboxId = await deps.db.runTransaction(async (tx) => {
    return enqueueAuditOutboxInTransaction(tx, deps.db, input, deps.now());
  });
  await drainOrScheduleAuditOutbox(outboxId, deps);
}
