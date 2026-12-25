import "server-only";
import type crypto from "node:crypto";
import { getServerEnv, parseGcpServiceAccount } from "@/env";
import { buildAuditVerifyKeyRing } from "./audit-signer";
import { deriveKeyFromHex, type HKDF_PURPOSES } from "./hkdf";
import { GcpKmsProvider, type KmsProvider, LocalKmsProvider } from "./kms";
import { LocalSlidingWindowRateLimiter, type RateLimiter, UpstashRateLimiter } from "./rate-limit";

const globalForRuntime = globalThis as unknown as {
  __sentinelDeskRateLimiter?: RateLimiter;
};

let cachedKms: KmsProvider | null = null;
let cachedAuditKeyRing: ReadonlyMap<string, crypto.KeyObject> | null = null;

export function getKmsProvider(): KmsProvider {
  if (cachedKms) {
    return cachedKms;
  }
  const env = getServerEnv();
  if (env.KMS_PROVIDER === "gcp-kms") {
    if (!env.GCP_KMS_KEY_RESOURCE) {
      throw new Error("FATAL: GCP_KMS_KEY_RESOURCE is required when KMS_PROVIDER=gcp-kms.");
    }
    cachedKms = new GcpKmsProvider({
      keyResource: env.GCP_KMS_KEY_RESOURCE.trim(),
      credentials: parseGcpServiceAccount(env.GCP_SERVICE_ACCOUNT_JSON),
    });
    return cachedKms;
  }
  cachedKms = new LocalKmsProvider({
    masterKeyHex: env.APP_MASTER_KEY,
    hkdfSaltHex: env.HKDF_SALT,
  });
  return cachedKms;
}

export function getRateLimiter(): RateLimiter {
  if (globalForRuntime.__sentinelDeskRateLimiter) {
    return globalForRuntime.__sentinelDeskRateLimiter;
  }
  const env = getServerEnv();
  if (env.RATE_LIMIT_BACKEND === "upstash") {
    globalForRuntime.__sentinelDeskRateLimiter = new UpstashRateLimiter({
      url: env.UPSTASH_REDIS_REST_URL,
      token: env.UPSTASH_REDIS_REST_TOKEN,
    });
    return globalForRuntime.__sentinelDeskRateLimiter;
  }
  globalForRuntime.__sentinelDeskRateLimiter = new LocalSlidingWindowRateLimiter();
  return globalForRuntime.__sentinelDeskRateLimiter;
}

export function getAuditKeyRing(): ReadonlyMap<string, crypto.KeyObject> {
  if (cachedAuditKeyRing) {
    return cachedAuditKeyRing;
  }
  const env = getServerEnv();
  cachedAuditKeyRing = buildAuditVerifyKeyRing(
    env.AUDIT_SIGNING_PUBLIC_KEY_PEM,
    env.AUDIT_VERIFY_PUBLIC_KEYS_JSON,
  );
  return cachedAuditKeyRing;
}

export type HkdfPurposeValue = (typeof HKDF_PURPOSES)[keyof typeof HKDF_PURPOSES];

export function deriveServerPurposeKey(
  purpose: HkdfPurposeValue,
  masterKeyHex?: string,
  saltHex?: string,
): Buffer {
  const env = masterKeyHex && saltHex ? null : getServerEnv();
  return deriveKeyFromHex(
    masterKeyHex ?? env?.APP_MASTER_KEY ?? "",
    saltHex ?? env?.HKDF_SALT ?? "",
    purpose,
    32,
  );
}

export function resetSecurityRuntimeForTests(): void {
  cachedKms = null;
  globalForRuntime.__sentinelDeskRateLimiter = undefined;
  cachedAuditKeyRing = null;
}
