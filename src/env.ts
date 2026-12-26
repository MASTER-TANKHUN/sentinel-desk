import "server-only";
import crypto from "node:crypto";
import net from "node:net";
import { createEnv } from "@t3-oss/env-nextjs";
import { z } from "zod";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { validateAdminAllowedCidrs } from "@/server/security/ip";

const HEX_ONLY_RE = /^[0-9a-fA-F]+$/;

function isValidEvenHexSecret(value: string): boolean {
  return value.length >= 64 && value.length % 2 === 0 && HEX_ONLY_RE.test(value);
}

const hexSecret64 = z
  .string()
  .refine(
    isValidEvenHexSecret,
    "Must be an even-length hex string of at least 32 bytes (64 hex chars)",
  );

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.toLowerCase());
}

export function extractHostFromHostPort(hostPort: string): string {
  if (hostPort.startsWith("[")) {
    const end = hostPort.indexOf("]");
    return end > 0 ? hostPort.slice(0, end + 1) : hostPort;
  }
  const idx = hostPort.lastIndexOf(":");
  return idx > 0 ? hostPort.slice(0, idx) : hostPort;
}

export function normalizePem(raw: string): string {
  return raw.replace(/\\n/g, "\n").trim();
}

/**
 * CQ-4: Single canonical predicate distinguishing real production / Vercel hosted runtimes
 * from local dev/test or explicit loopback `LOCAL_PENTEST_MODE=true`.
 */
export function isRealProductionRuntime(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const isVercel = env.VERCEL === "1" || Boolean(env.VERCEL_ENV);
  if (isVercel) {
    return true;
  }
  return env.NODE_ENV === "production" && env.LOCAL_PENTEST_MODE !== "true";
}

export function validateServerCryptoMaterials(input: {
  APP_MASTER_KEY: string;
  HKDF_SALT: string;
  JWT_ACCESS_SECRET: string;
  CSRF_SECRET: string;
  IP_HMAC_SECRET: string;
  EMAIL_HMAC_SECRET: string;
  CRON_SECRET?: string;
  HEALTH_CHECK_SECRET?: string;
  AUDIT_SIGNING_PRIVATE_KEY_PEM: string;
  AUDIT_SIGNING_PUBLIC_KEY_PEM: string;
  AUDIT_VERIFY_PUBLIC_KEYS_JSON?: string;
}): void {
  const hexKeys = [
    input.APP_MASTER_KEY,
    input.HKDF_SALT,
    input.JWT_ACCESS_SECRET,
    input.CSRF_SECRET,
    input.IP_HMAC_SECRET,
    input.EMAIL_HMAC_SECRET,
    ...(input.CRON_SECRET !== undefined ? [input.CRON_SECRET] : []),
    ...(input.HEALTH_CHECK_SECRET !== undefined ? [input.HEALTH_CHECK_SECRET] : []),
  ];

  for (const key of hexKeys) {
    if (!isValidEvenHexSecret(key)) {
      throw new Error(
        `FATAL: All ${hexKeys.length} server secrets must be even-length hex strings (>= 64 chars).`,
      );
    }
  }

  const normalizedKeys = hexKeys.map((k) => Buffer.from(k, "hex").toString("hex"));
  if (new Set(normalizedKeys).size !== normalizedKeys.length) {
    throw new Error(
      `FATAL: All ${hexKeys.length} server hex secrets must be cryptographically distinct (no key reuse).`,
    );
  }

  let privateKey: crypto.KeyObject;
  let publicKey: crypto.KeyObject;
  try {
    privateKey = crypto.createPrivateKey(normalizePem(input.AUDIT_SIGNING_PRIVATE_KEY_PEM));
    publicKey = crypto.createPublicKey(normalizePem(input.AUDIT_SIGNING_PUBLIC_KEY_PEM));
  } catch {
    throw new Error(
      "FATAL: AUDIT_SIGNING_PRIVATE_KEY_PEM / PUBLIC_KEY_PEM must be valid ECDSA P-256 PEM keys.",
    );
  }

  if (
    privateKey.asymmetricKeyType !== "ec" ||
    publicKey.asymmetricKeyType !== "ec" ||
    privateKey.asymmetricKeyDetails?.namedCurve !== "prime256v1" ||
    publicKey.asymmetricKeyDetails?.namedCurve !== "prime256v1"
  ) {
    throw new Error("FATAL: Audit signing keys must use ECDSA P-256 (prime256v1).");
  }

  const derivedDer = crypto
    .createPublicKey(privateKey)
    .export({ type: "spki", format: "der" }) as Buffer;
  const providedDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;

  if (
    derivedDer.length !== providedDer.length ||
    !crypto.timingSafeEqual(derivedDer, providedDer)
  ) {
    throw new Error(
      "FATAL: AUDIT_SIGNING_PUBLIC_KEY_PEM mismatch — does not correspond to private key.",
    );
  }

  // RT3-08: Fail at boot if optional audit verification key rotation JSON is malformed or mismatched
  if (hasNonEmptyValue(input.AUDIT_VERIFY_PUBLIC_KEYS_JSON)) {
    try {
      buildAuditVerifyKeyRing(
        input.AUDIT_SIGNING_PUBLIC_KEY_PEM,
        input.AUDIT_VERIFY_PUBLIC_KEYS_JSON,
      );
    } catch (err) {
      throw new Error(
        `FATAL: Invalid AUDIT_VERIFY_PUBLIC_KEYS_JSON: ${err instanceof Error ? err.message : "malformed JSON or key"}`,
      );
    }
  }
}

const serverSchema = {
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  VERCEL: z.string().optional(),
  VERCEL_ENV: z.string().optional(),
  LOCAL_PENTEST_MODE: z.enum(["true", "false"]).default("false"),

  // App identity — NEVER derived from Host header
  APP_BASE_URL: z.string().url().default("http://localhost:3000"),
  WEBAUTHN_RP_ID: z.string().min(1).default("localhost"),
  WEBAUTHN_RP_NAME: z.string().min(1).default("SentinelDesk"),

  // Firebase Admin / Firestore (Server-Only — NEVER NEXT_PUBLIC_*)
  FIREBASE_PROJECT_ID: z.string().min(1).default("sentineldesk-local"),
  FIRESTORE_EMULATOR_HOST: z.string().optional(),
  GCP_SERVICE_ACCOUNT_JSON: z.string().optional(),

  // Cryptographic Keys (Fail-Closed: no insecure hardcoded defaults)
  APP_MASTER_KEY: hexSecret64,
  HKDF_SALT: hexSecret64,
  JWT_ACCESS_SECRET: hexSecret64,
  CSRF_SECRET: hexSecret64,
  IP_HMAC_SECRET: hexSecret64,
  EMAIL_HMAC_SECRET: hexSecret64,
  CRON_SECRET: hexSecret64.optional(),
  HEALTH_CHECK_SECRET: hexSecret64.optional(),

  // ECDSA P-256 Audit Log Signing Keys (+ optional JSON map for zero-downtime key rotation)
  AUDIT_SIGNING_PRIVATE_KEY_PEM: z.string().min(64),
  AUDIT_SIGNING_PUBLIC_KEY_PEM: z.string().min(64),
  AUDIT_VERIFY_PUBLIC_KEYS_JSON: z.string().optional(),
  // Optional external WORM checkpoint anchor (MUST use an isolated create-only service account)
  AUDIT_ANCHOR_GCS_BUCKET: z.string().optional(),
  AUDIT_ANCHOR_GCS_PREFIX: z.string().default("checkpoints"),
  AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON: z.string().optional(),

  // Pluggable Adapters (ADR-02, ADR-03, ADR-04)
  KMS_PROVIDER: z.enum(["local", "gcp-kms"]).default("local"),
  GCP_KMS_KEY_RESOURCE: z.string().optional(),
  // Explicit opt-in allowing LocalKmsProvider (AES-256-GCM + HKDF envelope encryption) on Spark/Hobby
  // deployments without GCP Billing/Cloud KMS. Fail-closed ("false") by default.
  ALLOW_LOCAL_KMS_OVERRIDE: z.enum(["true", "false"]).default("false"),

  RATE_LIMIT_BACKEND: z.enum(["local", "upstash"]).default("local"),
  UPSTASH_REDIS_REST_URL: z.string().url().optional(),
  UPSTASH_REDIS_REST_TOKEN: z.string().optional(),

  MAILER_PROVIDER: z.enum(["local-outbox", "resend"]).default("local-outbox"),
  RESEND_API_KEY: z.string().optional(),
  EMAIL_FROM: z.string().email().default("security@sentineldesk.local"),

  // Network & Bot Defense
  TRUST_PROXY_MODE: z.enum(["none", "vercel", "whitelist"]).default("none"),
  TRUST_PROXY_IPS: z.string().default(""),
  ADMIN_ALLOWED_CIDRS: z.string().optional(),
  TURNSTILE_SECRET_KEY: z.string().optional(),
  ALLOW_INSECURE_LOCAL_COOKIES: z.enum(["true", "false"]).default("false"),
};

export interface ProductionGuardInput {
  NODE_ENV: string;
  VERCEL?: string;
  VERCEL_ENV?: string;
  LOCAL_PENTEST_MODE: string;
  APP_BASE_URL: string;
  WEBAUTHN_RP_ID: string;
  FIREBASE_PROJECT_ID?: string;
  FIRESTORE_EMULATOR_HOST?: string;
  GCP_SERVICE_ACCOUNT_JSON?: string;
  AUDIT_ANCHOR_GCS_BUCKET?: string;
  AUDIT_ANCHOR_GCS_PREFIX?: string;
  AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON?: string;
  KMS_PROVIDER: string;
  GCP_KMS_KEY_RESOURCE?: string;
  ALLOW_LOCAL_KMS_OVERRIDE?: string;
  RATE_LIMIT_BACKEND: string;
  UPSTASH_REDIS_REST_URL?: string;
  UPSTASH_REDIS_REST_TOKEN?: string;
  MAILER_PROVIDER: string;
  RESEND_API_KEY?: string;
  EMAIL_FROM: string;
  TRUST_PROXY_MODE: string;
  TRUST_PROXY_IPS?: string;
  ADMIN_ALLOWED_CIDRS?: string;
  TURNSTILE_SECRET_KEY?: string;
  NEXT_PUBLIC_TURNSTILE_SITE_KEY?: string;
  CRON_SECRET?: string;
  HEALTH_CHECK_SECRET?: string;
  ALLOW_INSECURE_LOCAL_COOKIES: string;
}

const GCP_KMS_CRYPTO_KEY_RE =
  /^projects\/[^/\s]+\/locations\/[^/\s]+\/keyRings\/[^/\s]+\/cryptoKeys\/[^/\s]+$/;
const GCS_BUCKET_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/;
const GCS_OBJECT_PREFIX_RE = /^[A-Za-z0-9/_-]{1,128}$/;

function hasNonEmptyValue(value: string | undefined): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

export interface GcpServiceAccount {
  project_id?: string;
  client_email: string;
  private_key: string;
}

/**
 * Single parser for the runtime service account. The boot guard, Firebase Admin and Cloud KMS all read
 * the credential through here, so a deploy can never pass the guard with only one of them wired.
 */
export function parseGcpServiceAccount(
  raw: string | undefined,
  envVarName = "GCP_SERVICE_ACCOUNT_JSON",
): GcpServiceAccount | null {
  if (!hasNonEmptyValue(raw)) {
    return null;
  }
  let parsed: Partial<GcpServiceAccount> | null = null;
  try {
    parsed = JSON.parse(raw) as Partial<GcpServiceAccount> | null;
  } catch {
    // Reported below without echoing the secret
  }
  if (!hasNonEmptyValue(parsed?.client_email) || !hasNonEmptyValue(parsed?.private_key)) {
    throw new Error(
      `FATAL: ${envVarName} must be a service account key with client_email and private_key.`,
    );
  }
  return parsed as GcpServiceAccount;
}

/**
 * Parses and validates the isolated external WORM checkpoint anchor credential.
 * Enforces strict separation from the web runtime service account (`GCP_SERVICE_ACCOUNT_JSON`).
 */
export function parseAuditAnchorServiceAccount(
  rawAnchorJson: string | undefined,
  rawAppJson: string | undefined,
): GcpServiceAccount | null {
  const anchorSa = parseGcpServiceAccount(rawAnchorJson, "AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON");
  if (!anchorSa) {
    return null;
  }
  const appSa = parseGcpServiceAccount(rawAppJson, "GCP_SERVICE_ACCOUNT_JSON");
  if (appSa) {
    const sameEmail =
      anchorSa.client_email.trim().toLowerCase() === appSa.client_email.trim().toLowerCase();
    const sameKey = normalizePem(anchorSa.private_key) === normalizePem(appSa.private_key);
    if (sameEmail || sameKey) {
      throw new Error(
        "FATAL: AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON must be a distinct service account from GCP_SERVICE_ACCOUNT_JSON (use an isolated create-only WORM writer).",
      );
    }
  }
  return anchorSa;
}

export function assertFailClosedProductionConfig(
  values: ProductionGuardInput,
  rawEnv: Record<string, string | undefined> = process.env,
): void {
  // Global Constraint #1: reject any NEXT_PUBLIC_FIREBASE_* variable in runtime env
  for (const key of Object.keys(rawEnv)) {
    if (key.startsWith("NEXT_PUBLIC_FIREBASE_") && rawEnv[key]) {
      throw new Error(`FATAL: Forbidden client Firebase env variable detected: ${key}`);
    }
  }

  if (values.TRUST_PROXY_MODE === "whitelist") {
    const rawEntries = (values.TRUST_PROXY_IPS ?? "")
      .split(",")
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
    if (rawEntries.length === 0 || rawEntries.some((entry) => net.isIP(entry) === 0)) {
      throw new Error(
        "FATAL: TRUST_PROXY_MODE=whitelist requires TRUST_PROXY_IPS with valid IP addresses.",
      );
    }
  }

  // DG4-09: Boot-time validation of optional ADMIN_ALLOWED_CIDRS so typos or comma-only strings never deploy
  const adminCidrCheck = validateAdminAllowedCidrs(values.ADMIN_ALLOWED_CIDRS);
  if (!adminCidrCheck.valid) {
    throw new Error(
      `FATAL: Invalid ADMIN_ALLOWED_CIDRS entry: "${adminCidrCheck.invalidEntry}". Provide comma-separated IPv4/IPv6 CIDRs or leave unset.`,
    );
  }

  // Validate optional external WORM checkpoint anchor configuration in all runtimes
  const hasAnchorBucket = hasNonEmptyValue(values.AUDIT_ANCHOR_GCS_BUCKET);
  const hasAnchorSa = hasNonEmptyValue(values.AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON);
  if (hasAnchorBucket !== hasAnchorSa) {
    throw new Error(
      "FATAL: AUDIT_ANCHOR_GCS_BUCKET and AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON must both be set together or both omitted.",
    );
  }
  if (hasAnchorBucket && hasAnchorSa) {
    const bucket = values.AUDIT_ANCHOR_GCS_BUCKET?.trim() ?? "";
    if (!GCS_BUCKET_NAME_RE.test(bucket)) {
      throw new Error("FATAL: AUDIT_ANCHOR_GCS_BUCKET must be a valid GCS bucket name.");
    }
    const prefix = (values.AUDIT_ANCHOR_GCS_PREFIX ?? "checkpoints")
      .trim()
      .replace(/^\/+|\/+$/g, "");
    if (prefix.length > 0 && (!GCS_OBJECT_PREFIX_RE.test(prefix) || prefix.includes(".."))) {
      throw new Error("FATAL: AUDIT_ANCHOR_GCS_PREFIX contains invalid characters.");
    }
    parseAuditAnchorServiceAccount(
      values.AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON,
      values.GCP_SERVICE_ACCOUNT_JSON,
    );
  }

  const isVercel = values.VERCEL === "1" || Boolean(values.VERCEL_ENV);
  const isLocalPentest = values.LOCAL_PENTEST_MODE === "true";

  if (isVercel && isLocalPentest) {
    throw new Error("FATAL: LOCAL_PENTEST_MODE cannot be enabled on Vercel deployments.");
  }

  if (isLocalPentest) {
    if (!hasNonEmptyValue(values.FIRESTORE_EMULATOR_HOST)) {
      throw new Error("FATAL: LOCAL_PENTEST_MODE requires FIRESTORE_EMULATOR_HOST.");
    }
    const emuHost = extractHostFromHostPort(values.FIRESTORE_EMULATOR_HOST.trim());
    if (!isLoopbackHost(emuHost)) {
      throw new Error("FATAL: LOCAL_PENTEST_MODE requires a loopback FIRESTORE_EMULATOR_HOST.");
    }
    const baseHost = new URL(values.APP_BASE_URL).hostname;
    if (!isLoopbackHost(baseHost)) {
      throw new Error("FATAL: LOCAL_PENTEST_MODE requires a loopback APP_BASE_URL.");
    }
    if (hasNonEmptyValue(values.GCP_SERVICE_ACCOUNT_JSON)) {
      throw new Error("FATAL: GCP_SERVICE_ACCOUNT_JSON must not be set in LOCAL_PENTEST_MODE.");
    }
    if (hasAnchorSa) {
      throw new Error(
        "FATAL: AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON must not be set in LOCAL_PENTEST_MODE.",
      );
    }
    return;
  }

  const isHostedOrProd = isVercel || values.NODE_ENV === "production";
  if (!isHostedOrProd) {
    return;
  }

  if (!isVercel && values.TRUST_PROXY_MODE === "vercel") {
    throw new Error("FATAL: TRUST_PROXY_MODE=vercel is only allowed on Vercel deployments.");
  }

  if (hasNonEmptyValue(values.FIRESTORE_EMULATOR_HOST)) {
    throw new Error("FATAL: FIRESTORE_EMULATOR_HOST must not be set in production.");
  }
  if (values.ALLOW_INSECURE_LOCAL_COOKIES === "true") {
    throw new Error("FATAL: ALLOW_INSECURE_LOCAL_COOKIES must be false in production.");
  }
  if (!values.APP_BASE_URL.startsWith("https://")) {
    throw new Error("FATAL: APP_BASE_URL must use https:// in production.");
  }

  const appHostname = new URL(values.APP_BASE_URL).hostname.toLowerCase();
  const rpId = values.WEBAUTHN_RP_ID.toLowerCase();
  if (isLoopbackHost(rpId) || (appHostname !== rpId && !appHostname.endsWith(`.${rpId}`))) {
    throw new Error("FATAL: WEBAUTHN_RP_ID must be a non-localhost domain matching APP_BASE_URL.");
  }

  const allowLocalKmsOverride =
    values.KMS_PROVIDER === "local" && values.ALLOW_LOCAL_KMS_OVERRIDE === "true";
  if (
    !allowLocalKmsOverride &&
    (values.KMS_PROVIDER !== "gcp-kms" ||
      !hasNonEmptyValue(values.GCP_KMS_KEY_RESOURCE) ||
      !GCP_KMS_CRYPTO_KEY_RE.test(values.GCP_KMS_KEY_RESOURCE.trim()))
  ) {
    throw new Error("FATAL: Production requires KMS_PROVIDER=gcp-kms and GCP_KMS_KEY_RESOURCE.");
  }
  // Vercel has no metadata server, so nothing supplies ambient GCP credentials there
  const serviceAccount = parseGcpServiceAccount(values.GCP_SERVICE_ACCOUNT_JSON);
  if (!serviceAccount && isVercel && !hasNonEmptyValue(rawEnv.GOOGLE_APPLICATION_CREDENTIALS)) {
    throw new Error(
      "FATAL: Vercel requires GCP_SERVICE_ACCOUNT_JSON (Firestore and Cloud KMS credentials).",
    );
  }
  // RT3-03: Reject default or *-local Firebase project IDs in production, and verify service-account agreement
  if (values.FIREBASE_PROJECT_ID !== undefined) {
    const projectId = values.FIREBASE_PROJECT_ID.trim();
    const projectIdLower = projectId.toLowerCase();
    if (
      projectId.length === 0 ||
      projectIdLower === "sentineldesk-local" ||
      projectIdLower.endsWith("-local")
    ) {
      throw new Error(
        "FATAL: Production requires an explicit non-local FIREBASE_PROJECT_ID (not sentineldesk-local).",
      );
    }
    if (
      hasNonEmptyValue(serviceAccount?.project_id) &&
      serviceAccount.project_id.trim() !== projectId
    ) {
      throw new Error(
        "FATAL: FIREBASE_PROJECT_ID does not match GCP_SERVICE_ACCOUNT_JSON.project_id.",
      );
    }
  }
  if (
    values.RATE_LIMIT_BACKEND !== "upstash" ||
    !hasNonEmptyValue(values.UPSTASH_REDIS_REST_URL) ||
    !values.UPSTASH_REDIS_REST_URL.trim().startsWith("https://") ||
    !hasNonEmptyValue(values.UPSTASH_REDIS_REST_TOKEN)
  ) {
    throw new Error(
      "FATAL: Production requires RATE_LIMIT_BACKEND=upstash with https:// UPSTASH_REDIS_REST_URL and token.",
    );
  }
  if (values.MAILER_PROVIDER !== "resend" || !hasNonEmptyValue(values.RESEND_API_KEY)) {
    throw new Error("FATAL: Production requires MAILER_PROVIDER=resend and RESEND_API_KEY.");
  }
  if (values.EMAIL_FROM.toLowerCase().endsWith(".local")) {
    throw new Error("FATAL: EMAIL_FROM must use a real verified domain in production.");
  }
  if (!hasNonEmptyValue(values.TURNSTILE_SECRET_KEY)) {
    throw new Error("FATAL: Production requires TURNSTILE_SECRET_KEY.");
  }
  if (!hasNonEmptyValue(values.NEXT_PUBLIC_TURNSTILE_SITE_KEY)) {
    throw new Error("FATAL: Production requires NEXT_PUBLIC_TURNSTILE_SITE_KEY.");
  }
  if (!hasNonEmptyValue(values.CRON_SECRET) || !isValidEvenHexSecret(values.CRON_SECRET.trim())) {
    throw new Error("FATAL: Production requires CRON_SECRET (>= 64 even-length hex chars).");
  }
  if (
    hasNonEmptyValue(values.HEALTH_CHECK_SECRET) &&
    !isValidEvenHexSecret(values.HEALTH_CHECK_SECRET.trim())
  ) {
    throw new Error("FATAL: HEALTH_CHECK_SECRET must be >= 64 even-length hex chars.");
  }
  if (values.TRUST_PROXY_MODE === "none") {
    throw new Error(
      "FATAL: TRUST_PROXY_MODE cannot be 'none' in production (use 'vercel' on Vercel or 'whitelist' behind a trusted proxy).",
    );
  }
}

type ServerEnv = Readonly<
  ReturnType<
    typeof createEnv<
      typeof serverSchema,
      { NEXT_PUBLIC_TURNSTILE_SITE_KEY: z.ZodOptional<z.ZodString> }
    >
  >
>;

let cachedEnv: ServerEnv | null = null;

export function resetServerEnvCacheForTests(): void {
  cachedEnv = null;
}

export function getServerEnv(): ServerEnv {
  if (cachedEnv) {
    return cachedEnv;
  }

  const parsed = createEnv({
    server: serverSchema,
    client: {
      NEXT_PUBLIC_TURNSTILE_SITE_KEY: z.string().optional(),
    },
    runtimeEnv: {
      NODE_ENV: process.env.NODE_ENV,
      VERCEL: process.env.VERCEL,
      VERCEL_ENV: process.env.VERCEL_ENV,
      LOCAL_PENTEST_MODE: process.env.LOCAL_PENTEST_MODE,
      APP_BASE_URL: process.env.APP_BASE_URL,
      WEBAUTHN_RP_ID: process.env.WEBAUTHN_RP_ID,
      WEBAUTHN_RP_NAME: process.env.WEBAUTHN_RP_NAME,
      FIREBASE_PROJECT_ID: process.env.FIREBASE_PROJECT_ID,
      FIRESTORE_EMULATOR_HOST: process.env.FIRESTORE_EMULATOR_HOST,
      GCP_SERVICE_ACCOUNT_JSON: process.env.GCP_SERVICE_ACCOUNT_JSON,
      APP_MASTER_KEY: process.env.APP_MASTER_KEY,
      HKDF_SALT: process.env.HKDF_SALT,
      JWT_ACCESS_SECRET: process.env.JWT_ACCESS_SECRET,
      CSRF_SECRET: process.env.CSRF_SECRET,
      IP_HMAC_SECRET: process.env.IP_HMAC_SECRET,
      EMAIL_HMAC_SECRET: process.env.EMAIL_HMAC_SECRET,
      CRON_SECRET: process.env.CRON_SECRET,
      HEALTH_CHECK_SECRET: process.env.HEALTH_CHECK_SECRET,
      AUDIT_SIGNING_PRIVATE_KEY_PEM: process.env.AUDIT_SIGNING_PRIVATE_KEY_PEM,
      AUDIT_SIGNING_PUBLIC_KEY_PEM: process.env.AUDIT_SIGNING_PUBLIC_KEY_PEM,
      AUDIT_VERIFY_PUBLIC_KEYS_JSON: process.env.AUDIT_VERIFY_PUBLIC_KEYS_JSON,
      AUDIT_ANCHOR_GCS_BUCKET: process.env.AUDIT_ANCHOR_GCS_BUCKET,
      AUDIT_ANCHOR_GCS_PREFIX: process.env.AUDIT_ANCHOR_GCS_PREFIX,
      AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON: process.env.AUDIT_ANCHOR_SERVICE_ACCOUNT_JSON,
      KMS_PROVIDER: process.env.KMS_PROVIDER,
      GCP_KMS_KEY_RESOURCE: process.env.GCP_KMS_KEY_RESOURCE,
      ALLOW_LOCAL_KMS_OVERRIDE: process.env.ALLOW_LOCAL_KMS_OVERRIDE,
      RATE_LIMIT_BACKEND: process.env.RATE_LIMIT_BACKEND,
      UPSTASH_REDIS_REST_URL: process.env.UPSTASH_REDIS_REST_URL,
      UPSTASH_REDIS_REST_TOKEN: process.env.UPSTASH_REDIS_REST_TOKEN,
      MAILER_PROVIDER: process.env.MAILER_PROVIDER,
      RESEND_API_KEY: process.env.RESEND_API_KEY,
      EMAIL_FROM: process.env.EMAIL_FROM,
      TRUST_PROXY_MODE: process.env.TRUST_PROXY_MODE,
      TRUST_PROXY_IPS: process.env.TRUST_PROXY_IPS,
      ADMIN_ALLOWED_CIDRS: process.env.ADMIN_ALLOWED_CIDRS,
      TURNSTILE_SECRET_KEY: process.env.TURNSTILE_SECRET_KEY,
      ALLOW_INSECURE_LOCAL_COOKIES: process.env.ALLOW_INSECURE_LOCAL_COOKIES,
      NEXT_PUBLIC_TURNSTILE_SITE_KEY: process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY,
    },
    emptyStringAsUndefined: true,
  });

  assertFailClosedProductionConfig(parsed, process.env);
  validateServerCryptoMaterials(parsed);

  cachedEnv = Object.freeze(parsed);
  return cachedEnv;
}
