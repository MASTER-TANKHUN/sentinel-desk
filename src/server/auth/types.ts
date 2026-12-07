import "server-only";
import type { Firestore } from "firebase-admin/firestore";
import { getServerEnv } from "@/env";
import { getAdminDb } from "@/server/firebase/admin";
import { HKDF_PURPOSES } from "@/server/security/hkdf";
import type { KmsProvider } from "@/server/security/kms";
import type { RateLimiter } from "@/server/security/rate-limit";
import { deriveServerPurposeKey, getKmsProvider, getRateLimiter } from "@/server/security/runtime";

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
  appBaseUrl?: string;
  webauthnRpId?: string;
  webauthnRpName?: string;
  turnstileSecretKey?: string;
  allowLocalTurnstileBypass?: boolean;
  constantTimeFloorMs?: number;
  now?: () => number;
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
  getTotpReplayKey: () => Buffer;
  getBackupCodeKey: () => Buffer;
  getWebauthnCookieKey: () => Buffer;
  appBaseUrl: string;
  webauthnRpId: string;
  webauthnRpName: string;
  turnstileSecretKey: string | undefined;
  allowLocalTurnstileBypass: boolean;
  constantTimeFloorMs: number;
  now: () => number;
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
    refreshMacKey: deps.refreshMacKey ?? deriveServerPurposeKey(HKDF_PURPOSES.REFRESH_MAC),
    getTotpReplayKey: () =>
      deps.totpReplayKey ?? deriveServerPurposeKey(HKDF_PURPOSES.TOTP_REPLAY_HMAC),
    getBackupCodeKey: () =>
      deps.backupCodeKey ?? deriveServerPurposeKey(HKDF_PURPOSES.BACKUP_CODE_HMAC),
    getWebauthnCookieKey: () =>
      deps.webauthnCookieKey ?? deriveServerPurposeKey(HKDF_PURPOSES.WEBAUTHN_CHALLENGE_COOKIE),
    appBaseUrl: (deps.appBaseUrl ?? env?.APP_BASE_URL ?? "http://localhost:3000").replace(
      /\/$/,
      "",
    ),
    webauthnRpId: deps.webauthnRpId ?? env?.WEBAUTHN_RP_ID ?? "localhost",
    webauthnRpName: deps.webauthnRpName ?? env?.WEBAUTHN_RP_NAME ?? "SentinelDesk",
    turnstileSecretKey: deps.turnstileSecretKey ?? env?.TURNSTILE_SECRET_KEY,
    allowLocalTurnstileBypass:
      deps.allowLocalTurnstileBypass ??
      (env?.LOCAL_PENTEST_MODE === "true" || env?.NODE_ENV !== "production"),
    constantTimeFloorMs:
      deps.constantTimeFloorMs ??
      (env?.NODE_ENV === "production" && env?.LOCAL_PENTEST_MODE !== "true" ? 350 : 120),
    now: deps.now ?? (() => Date.now()),
  };
}
