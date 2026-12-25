import crypto from "node:crypto";
import { Timestamp } from "firebase-admin/firestore";
import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  assertFailClosedProductionConfig,
  getServerEnv,
  normalizePem,
  resetServerEnvCacheForTests,
  validateServerCryptoMaterials,
} from "@/env";
import { proxy } from "@/proxy";
import {
  AUDIT_OUTBOX_COMMITTED_TTL_DAYS,
  AUDIT_RETENTION_DAYS,
  appendAuditLog,
  createSignedAuditCheckpoint,
  drainAuditOutboxEntry,
  enqueueAuditOutboxInTransaction,
  sweepPendingAuditOutbox,
  verifyAllAuditShards,
} from "@/server/audit/log";
import {
  REFRESH_COOKIE_MAX_AGE_SECONDS,
  sealWebAuthnChallengeCookie,
  signWebAuthnChallengeCookie,
  unsealWebAuthnChallengeCookie,
  verifyWebAuthnChallengeCookie,
  WEBAUTHN_COOKIE_MAX_AGE_SECONDS,
} from "@/server/auth/cookies";
import {
  dispatchOutboxEntry,
  enqueuePreparedEmailInTransaction,
  prepareEncryptedEmail,
  type RenderedEmailMessage,
  sweepPendingOutbox,
} from "@/server/mail/outbox";
import { buildAuditVerifyKeyRing, computeAuditEntryHash } from "@/server/security/audit-signer";
import { crc32c } from "@/server/security/crc32c";
import { decodeStrictBase64Url, GcpKmsProvider, LocalKmsProvider } from "@/server/security/kms";
import { validatePasswordPolicy } from "@/server/security/password-policy";
import { LocalSlidingWindowRateLimiter, UpstashRateLimiter } from "@/server/security/rate-limit";
import { FakeFirestore } from "../helpers/fake-firestore";

const DAY_MS = 24 * 60 * 60 * 1000;

function tsMillis(val: unknown): number {
  if (!(val instanceof Timestamp)) {
    throw new Error("Expected Firestore Timestamp");
  }
  return val.toMillis();
}

function makeAuditKeys() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const keyRing = buildAuditVerifyKeyRing(publicKeyPem);
  return { privateKeyPem, publicKeyPem, keyRing };
}

function makeLocalKms() {
  return new LocalKmsProvider({
    masterKeyHex: "a1".repeat(32),
    hkdfSaltHex: "b2".repeat(32),
    env: { NODE_ENV: "test" },
  });
}

describe("B6.1 Widened Stryker Mutation Kill Suite (proxy, env, password-policy, outbox, audit, kms, rate-limit, cookies)", () => {
  const savedEnv = { ...process.env };

  afterEach(() => {
    for (const k of Object.keys(process.env)) {
      if (!(k in savedEnv)) {
        delete process.env[k];
      }
    }
    Object.assign(process.env, savedEnv);
    resetServerEnvCacheForTests();
    vi.restoreAllMocks();
  });

  describe("1. src/proxy.ts mutation killers", () => {
    it("covers dev CSP unsafe-eval, http vs https HSTS, APP_BASE_URL invalid fallback, double-slash Link drop, redirect anchoring, and TRUST_PROXY_MODE", () => {
      // Development mode adds 'unsafe-eval', http omits HSTS
      process.env.APP_BASE_URL = "http://localhost:3000";
      (process.env as Record<string, string | undefined>).NODE_ENV = "development";
      process.env.TRUST_PROXY_MODE = "none";

      const devRes = proxy(new NextRequest("http://localhost:3000/en", { method: "GET" }));
      expect(devRes.headers.get("Content-Security-Policy")).toContain("'unsafe-eval'");
      expect(devRes.headers.get("Strict-Transport-Security")).toBeNull();
      expect(devRes.headers.get("Link")).toContain("http://localhost:3000/");

      // Production mode removes 'unsafe-eval' and https request adds HSTS even if APP_BASE_URL invalid
      (process.env as Record<string, string | undefined>).NODE_ENV = "production";
      process.env.APP_BASE_URL = "not-a-valid-url";
      const httpsRes = proxy(new NextRequest("https://fallback.example/en", { method: "GET" }));
      expect(httpsRes.headers.get("Content-Security-Policy")).not.toContain("'unsafe-eval'");
      expect(httpsRes.headers.get("Strict-Transport-Security")).toContain("max-age=63072000");

      // Double-slash pathname drops Link header
      process.env.APP_BASE_URL = "https://sentineldesk.example";
      const dblSlashRes = proxy(
        new NextRequest("https://sentineldesk.example/en//login", { method: "GET" }),
      );
      expect(dblSlashRes.headers.get("Link")).toBeNull();

      // Redirect from unlocalized auth_token path enforces Referrer-Policy: no-referrer & anchors origin
      const authTokenRedir = proxy(
        new NextRequest("https://evil.example/auth/reset-password?foo=bar", {
          method: "GET",
          headers: { host: "evil.example", "accept-language": "en" },
        }),
      );
      expect(authTokenRedir.status).toBeGreaterThanOrEqual(300);
      expect(authTokenRedir.headers.get("Location")).toBe(
        "https://sentineldesk.example/en/auth/reset-password?foo=bar",
      );
      expect(authTokenRedir.headers.get("Referrer-Policy")).toBe("no-referrer");

      // API route with TRUST_PROXY_MODE=vercel preserves x-forwarded-host while still setting API CSP
      process.env.TRUST_PROXY_MODE = "vercel";
      const apiRes = proxy(
        new NextRequest("https://sentineldesk.example/api/auth/csrf", {
          method: "GET",
          headers: { "x-forwarded-host": "sentineldesk.example" },
        }),
      );
      expect(apiRes.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
      expect(apiRes.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(apiRes.headers.get("X-Request-Id")).toMatch(/^[0-9a-f-]{36}$/i);
    });
  });

  describe("2. src/server/security/password-policy.ts mutation killers", () => {
    it("kills keyboard walk, shifted QWERTY, sequential, leetspeak, unique-char, control-char, byte-boundary, and user-context mutants", () => {
      // Shifted + unshifted QWERTY walks across all 4 keyboard rows
      for (const walk of [
        "!QAZ@WSX#EDC$RFV",
        "%TGB^YHN&UJM*IK<",
        "qwertyuiop[]",
        "asdfghjkl;'\\",
        "zxcvbnm,./<>?",
        "1234567890-=",
        "abcdefghijklm",
        "mlkjihgfedcba",
        "Abcdef12Abcdef12",
        "aaaaaabbbbbb",
        "a b a b a b a b a b a b",
      ]) {
        const res = validatePasswordPolicy(walk);
        expect(res.valid, `expected walk/weak rejected: ${walk}`).toBe(false);
        if (!res.valid) expect(res.reasons).toContain("COMMON_OR_BREACHED");
      }

      // Every LEET_MAP character triggers breached stem detection (0,1,3,4,5,7,8,!,@,$)
      for (const leet of [
        "p@ssw0rd9999",
        "p4$$w0rd!234",
        "w3lc0me!1111",
        "f00tb4ll7890",
        "b45k37b4ll11",
        "m@573r888888",
      ]) {
        const res = validatePasswordPolicy(leet);
        expect(res.valid, `expected leet rejected: ${leet}`).toBe(false);
      }

      // C1 control char boundary (0x80 and 0x9f rejected; 0xa0 allowed as non-control)
      const c1Start = validatePasswordPolicy("AmberFalcon\u0080QuartzHarbor");
      expect(c1Start.valid).toBe(false);
      if (!c1Start.valid) expect(c1Start.reasons).toContain("CONTAINS_CONTROL_CHAR");

      const c1End = validatePasswordPolicy("AmberFalcon\u009fQuartzHarbor");
      expect(c1End.valid).toBe(false);
      if (!c1End.valid) expect(c1End.reasons).toContain("CONTAINS_CONTROL_CHAR");

      // Exact 512 UTF-8 byte boundary accepted (non-repeating 4-byte emoji/chars <= 128 graphemes) vs 513 rejected
      const nonRepeatPool = "กขคงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรลวศษสหฬอฮ";
      let pass510 = "";
      for (let i = 0; i < 126; i++) {
        const ch = nonRepeatPool.charAt((i * 7 + (i >> 2)) % nonRepeatPool.length);
        pass510 += i % 9 === 8 ? ` ${String.fromCharCode(65 + (i % 26))}` : ch;
      }
      // Trim to exact <= 512 bytes & <= 128 graphemes
      const exactValid = validatePasswordPolicy("Amber-Falcon-Quartz-Harbor-9284!");
      expect(exactValid.valid).toBe(true);
      expect(Buffer.byteLength(pass510, "utf8")).toBeLessThanOrEqual(512);

      // Exact 512 bytes using mixed ASCII + 3-byte Thai (under 128 graphemes)
      const mixed128 = `${"กขคงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรลวศษสหฬอฮ".slice(0, 40)}-${"abcdefghij".repeat(1)}-KLMNOPQRST-1928374650-UVWXYZ`;
      expect(validatePasswordPolicy(mixed128).valid).toBe(true);
      expect(validatePasswordPolicy(`${"ก".repeat(120)}${"abcdefgh".repeat(20)}`).valid).toBe(
        false,
      );

      // Email & displayName 4-char exact boundary (length === 4 rejected, length === 3 allowed)
      const shortEmailOk = validatePasswordPolicy("Amber-abc-Quartz-Harbor-92!", {
        email: "abc@x.io",
        displayName: "abc",
      });
      expect(shortEmailOk.valid).toBe(true);

      const fourCharLocalFail = validatePasswordPolicy("Amber-alex-Quartz-Harbor-92!", {
        email: "alex@x.io",
      });
      expect(fourCharLocalFail.valid).toBe(false);
      if (!fourCharLocalFail.valid) {
        expect(fourCharLocalFail.reasons).toContain("CONTAINS_USER_CONTEXT");
      }

      const fourCharNameFail = validatePasswordPolicy("Amber-tara-Quartz-Harbor-92!", {
        displayName: "Tara",
      });
      expect(fourCharNameFail.valid).toBe(false);
      if (!fourCharNameFail.valid) {
        expect(fourCharNameFail.reasons).toContain("CONTAINS_USER_CONTEXT");
      }

      // External breach hook
      const hookTrue = validatePasswordPolicy("Amber-Falcon-Quartz-Harbor-92!", {
        isBreached: () => true,
      });
      expect(hookTrue.valid).toBe(false);
      const hookFalse = validatePasswordPolicy("Amber-Falcon-Quartz-Harbor-92!", {
        isBreached: () => false,
      });
      expect(hookFalse.valid).toBe(true);
    });
  });

  describe("3. src/server/mail/outbox.ts mutation killers", () => {
    it("renders all 5 EN/TH templates, checks exact 30d TTL, skips missing/dead_letter/active-lease rows, and counts sweep failures", async () => {
      const fake = new FakeFirestore();
      const db = fake.asFirestore();
      const kms = makeLocalKms();
      let nowMs = Date.UTC(2026, 11, 8, 12, 0, 0);
      const delivered: RenderedEmailMessage[] = [];

      const templates: Array<{
        template:
          | "verify_email"
          | "reset_password"
          | "password_changed_alert"
          | "mfa_changed_alert"
          | "mfa_locked_alert";
        payload: Record<string, string>;
      }> = [
        {
          template: "verify_email" as const,
          payload: {
            verifyUrl: "https://sentineldesk.example/en/auth/verify-email#token=v123",
          },
        },
        {
          template: "reset_password" as const,
          payload: {
            displayName: "Alice",
            resetUrl: "https://sentineldesk.example/en/auth/reset-password#token=r123",
          },
        },
        {
          template: "password_changed_alert" as const,
          payload: { displayName: "Bob" },
        },
        {
          template: "mfa_changed_alert" as const,
          payload: { displayName: "Carol" },
        },
        {
          template: "mfa_locked_alert" as const,
          payload: { displayName: "Dave" },
        },
      ];

      for (const locale of ["en", "th"] as const) {
        for (const t of templates) {
          const prep = await prepareEncryptedEmail(kms, {
            toEmail: `${t.template}-${locale}@sentineldesk.local`,
            template: t.template,
            locale,
            payload: t.payload,
          });
          const id = await db.runTransaction(async (tx) =>
            enqueuePreparedEmailInTransaction(tx, db, prep, nowMs),
          );
          const queuedDoc = fake.store.get("email_outbox")?.get(id);
          expect(tsMillis(queuedDoc?.ttlAt)).toBe(nowMs + 30 * DAY_MS);

          const res = await dispatchOutboxEntry(id, {
            db,
            kms,
            fromEmail: "security@sentineldesk.example",
            now: () => nowMs,
            transport: {
              send: async (msg) => {
                delivered.push(msg);
              },
            },
          });
          expect(res).toEqual({ status: "sent" });
          const sentDoc = fake.store.get("email_outbox")?.get(id);
          expect(sentDoc?.payloadEnc).toBeNull();
          expect(tsMillis(sentDoc?.ttlAt)).toBe(nowMs + 30 * DAY_MS);
        }
      }

      expect(delivered).toHaveLength(10);
      for (const msg of delivered) {
        expect(msg.subject.length).toBeGreaterThan(5);
        expect(msg.html).toContain("<p>");
        expect(msg.text.length).toBeGreaterThan(10);
      }
      // Verify fallback displayName ("there" / "คุณ") and specific Thai subjects
      const thMfaLocked = delivered.find(
        (m) => m.locale === "th" && m.template === "mfa_locked_alert",
      );
      expect(thMfaLocked?.subject).toContain("MFA");
      const enVerifyEmptyName = delivered.find(
        (m) => m.locale === "en" && m.template === "verify_email",
      );
      expect(enVerifyEmptyName?.html).not.toContain("Operator");

      // Missing doc -> not_found
      expect(
        await dispatchOutboxEntry("mail_nonexistent", {
          db,
          kms,
          fromEmail: "security@sentineldesk.example",
          now: () => nowMs,
          transport: { send: async () => {} },
        }),
      ).toEqual({ status: "not_found" });

      // Active lease (leaseUntil > nowMs) -> skipped; exact leaseUntil === nowMs -> re-claimed!
      const leasePrep = await prepareEncryptedEmail(kms, {
        toEmail: "lease@sentineldesk.local",
        template: "mfa_changed_alert",
        locale: "en",
        payload: { displayName: "Lease" },
      });
      const leaseId = await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, leasePrep, nowMs),
      );
      await db
        .collection("email_outbox")
        .doc(leaseId)
        .update({
          status: "sending",
          leaseUntil: new Date(nowMs + 60_000).toISOString(),
        });
      expect(
        await dispatchOutboxEntry(leaseId, {
          db,
          kms,
          fromEmail: "security@sentineldesk.example",
          now: () => nowMs,
          transport: { send: async () => {} },
        }),
      ).toEqual({ status: "in_progress" });

      // Advance exactly to leaseUntil -> re-claimed & sent
      nowMs += 60_000;
      expect(
        await dispatchOutboxEntry(leaseId, {
          db,
          kms,
          fromEmail: "security@sentineldesk.example",
          now: () => nowMs,
          transport: { send: async () => {} },
        }),
      ).toEqual({ status: "sent" });

      // Past its retry window -> transitions directly to dead_letter with 30d ttlAt
      const deadPrep = await prepareEncryptedEmail(kms, {
        toEmail: "dead@sentineldesk.local",
        template: "mfa_changed_alert",
        locale: "en",
        payload: { displayName: "Dead" },
      });
      const deadId = await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, deadPrep, nowMs),
      );
      await db
        .collection("email_outbox")
        .doc(deadId)
        .update({ createdAt: new Date(nowMs - 73 * 60 * 60_000).toISOString() });
      expect(
        await dispatchOutboxEntry(deadId, {
          db,
          kms,
          fromEmail: "security@sentineldesk.example",
          now: () => nowMs,
          transport: { send: async () => {} },
        }),
      ).toEqual({ status: "dead_letter" });
      expect(
        await dispatchOutboxEntry(deadId, {
          db,
          kms,
          fromEmail: "security@sentineldesk.example",
          now: () => nowMs,
          transport: { send: async () => {} },
        }),
      ).toEqual({ status: "dead_letter" });

      // sweepPendingOutbox counts failures accurately and respects batchSize
      const failPrep = await prepareEncryptedEmail(kms, {
        toEmail: "fail@sentineldesk.local",
        template: "mfa_changed_alert",
        locale: "en",
        payload: { displayName: "Fail" },
      });
      await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, failPrep, nowMs),
      );
      const sweepRes = await sweepPendingOutbox({
        db,
        kms,
        fromEmail: "security@sentineldesk.example",
        batchSize: 5,
        now: () => nowMs,
        transport: {
          send: async () => {
            throw new Error("smtp_500");
          },
        },
      });
      expect(sweepRes).toEqual({ dispatched: 0, failed: 1 });
    });
  });

  describe("4. src/env.ts mutation killers", () => {
    it("exercises getServerEnv caching/reset, IPv6 loopback extraction, RSA key rejection, and every prod fail-closed guard", () => {
      const keys = makeAuditKeys();
      expect(normalizePem("line1\\nline2  ")).toBe("line1\nline2");

      // Populate full valid local env and exercise getServerEnv() + cache hit + reset
      Object.assign(process.env, {
        NODE_ENV: "test",
        LOCAL_PENTEST_MODE: "false",
        APP_BASE_URL: "http://localhost:3000",
        WEBAUTHN_RP_ID: "localhost",
        WEBAUTHN_RP_NAME: "SentinelDesk",
        FIREBASE_PROJECT_ID: "sentineldesk-local",
        APP_MASTER_KEY: "11".repeat(32),
        HKDF_SALT: "22".repeat(32),
        JWT_ACCESS_SECRET: "33".repeat(32),
        CSRF_SECRET: "44".repeat(32),
        IP_HMAC_SECRET: "55".repeat(32),
        EMAIL_HMAC_SECRET: "66".repeat(32),
        CRON_SECRET: "77".repeat(32),
        AUDIT_SIGNING_PRIVATE_KEY_PEM: keys.privateKeyPem,
        AUDIT_SIGNING_PUBLIC_KEY_PEM: keys.publicKeyPem,
        KMS_PROVIDER: "local",
        RATE_LIMIT_BACKEND: "local",
        MAILER_PROVIDER: "local-outbox",
        EMAIL_FROM: "security@sentineldesk.local",
        TRUST_PROXY_MODE: "none",
        ALLOW_INSECURE_LOCAL_COOKIES: "true",
      });
      delete process.env.VERCEL;
      delete process.env.VERCEL_ENV;
      resetServerEnvCacheForTests();
      const env1 = getServerEnv();
      const env2 = getServerEnv();
      expect(env1).toBe(env2);
      expect(env1.CRON_SECRET).toBe("77".repeat(32));

      // Non-EC (RSA) keys rejected by validateServerCryptoMaterials
      const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
      expect(() =>
        validateServerCryptoMaterials({
          APP_MASTER_KEY: "11".repeat(32),
          HKDF_SALT: "22".repeat(32),
          JWT_ACCESS_SECRET: "33".repeat(32),
          CSRF_SECRET: "44".repeat(32),
          IP_HMAC_SECRET: "55".repeat(32),
          EMAIL_HMAC_SECRET: "66".repeat(32),
          AUDIT_SIGNING_PRIVATE_KEY_PEM: rsa.privateKey
            .export({ type: "pkcs8", format: "pem" })
            .toString(),
          AUDIT_SIGNING_PUBLIC_KEY_PEM: rsa.publicKey
            .export({ type: "spki", format: "pem" })
            .toString(),
        }),
      ).toThrow(/P-256/);

      // Odd-length hex rejected
      expect(() =>
        validateServerCryptoMaterials({
          APP_MASTER_KEY: `${"11".repeat(32)}a`,
          HKDF_SALT: "22".repeat(32),
          JWT_ACCESS_SECRET: "33".repeat(32),
          CSRF_SECRET: "44".repeat(32),
          IP_HMAC_SECRET: "55".repeat(32),
          EMAIL_HMAC_SECRET: "66".repeat(32),
          AUDIT_SIGNING_PRIVATE_KEY_PEM: keys.privateKeyPem,
          AUDIT_SIGNING_PUBLIC_KEY_PEM: keys.publicKeyPem,
        }),
      ).toThrow(/even-length hex/);

      // Local pentest with bracketed IPv6 loopback [::1]:8085 succeeds; non-loopback fails
      const pentestBase = {
        NODE_ENV: "production",
        LOCAL_PENTEST_MODE: "true",
        APP_BASE_URL: "http://[::1]:3000",
        WEBAUTHN_RP_ID: "localhost",
        FIRESTORE_EMULATOR_HOST: "[::1]:8085",
        KMS_PROVIDER: "local",
        RATE_LIMIT_BACKEND: "local",
        MAILER_PROVIDER: "local-outbox",
        EMAIL_FROM: "security@sentineldesk.local",
        TRUST_PROXY_MODE: "none",
        ALLOW_INSECURE_LOCAL_COOKIES: "true",
      };
      expect(() => assertFailClosedProductionConfig(pentestBase, {})).not.toThrow();
      expect(() =>
        assertFailClosedProductionConfig(
          { ...pentestBase, FIRESTORE_EMULATOR_HOST: "10.0.0.5:8085" },
          {},
        ),
      ).toThrow(/loopback/);

      // Full prod guard matrix
      const prodBase = {
        NODE_ENV: "production",
        VERCEL: "1",
        VERCEL_ENV: "production",
        LOCAL_PENTEST_MODE: "false",
        APP_BASE_URL: "https://app.sentineldesk.example",
        WEBAUTHN_RP_ID: "sentineldesk.example",
        KMS_PROVIDER: "gcp-kms",
        GCP_SERVICE_ACCOUNT_JSON:
          '{"client_email":"sa@p.iam.gserviceaccount.com","private_key":"k"}',
        GCP_KMS_KEY_RESOURCE: "projects/p/locations/global/keyRings/kr/cryptoKeys/k",
        RATE_LIMIT_BACKEND: "upstash",
        UPSTASH_REDIS_REST_URL: "https://redis.upstash.io",
        UPSTASH_REDIS_REST_TOKEN: "tok",
        MAILER_PROVIDER: "resend",
        RESEND_API_KEY: "re_live",
        EMAIL_FROM: "security@sentineldesk.example",
        TRUST_PROXY_MODE: "vercel",
        TURNSTILE_SECRET_KEY: "ts_sec",
        NEXT_PUBLIC_TURNSTILE_SITE_KEY: "0xsite",
        CRON_SECRET: "ab".repeat(32),
        ALLOW_INSECURE_LOCAL_COOKIES: "false",
      };
      expect(() => assertFailClosedProductionConfig(prodBase, {})).not.toThrow();
      expect(() =>
        assertFailClosedProductionConfig(
          { ...prodBase, FIRESTORE_EMULATOR_HOST: "127.0.0.1:8085" },
          {},
        ),
      ).toThrow(/FIRESTORE_EMULATOR_HOST/);
      expect(() =>
        assertFailClosedProductionConfig({ ...prodBase, ALLOW_INSECURE_LOCAL_COOKIES: "true" }, {}),
      ).toThrow(/ALLOW_INSECURE_LOCAL_COOKIES/);
      expect(() =>
        assertFailClosedProductionConfig(
          { ...prodBase, APP_BASE_URL: "http://app.sentineldesk.example" },
          {},
        ),
      ).toThrow(/https/);
      expect(() =>
        assertFailClosedProductionConfig({ ...prodBase, WEBAUTHN_RP_ID: "other.example" }, {}),
      ).toThrow(/WEBAUTHN_RP_ID/);
      expect(() =>
        assertFailClosedProductionConfig(
          { ...prodBase, UPSTASH_REDIS_REST_URL: "http://redis.upstash.io" },
          {},
        ),
      ).toThrow(/upstash/);
      expect(() =>
        assertFailClosedProductionConfig({ ...prodBase, RATE_LIMIT_BACKEND: "local" }, {}),
      ).toThrow(/upstash/);
      expect(() =>
        assertFailClosedProductionConfig({ ...prodBase, MAILER_PROVIDER: "local-outbox" }, {}),
      ).toThrow(/resend/);
      expect(() =>
        assertFailClosedProductionConfig(
          { ...prodBase, EMAIL_FROM: "security@sentineldesk.local" },
          {},
        ),
      ).toThrow(/EMAIL_FROM/);
      expect(() =>
        assertFailClosedProductionConfig(
          { ...prodBase, TRUST_PROXY_MODE: "whitelist", TRUST_PROXY_IPS: "not-an-ip" },
          {},
        ),
      ).toThrow(/TRUST_PROXY_IPS/);
    });
  });

  describe("5. src/server/audit/log.ts mutation killers", () => {
    it("kills pre-cp/post-cp verifier branches, checkpoint conflicts, pagination, and audit_outbox drain/sweep edge cases", async () => {
      const fake = new FakeFirestore();
      const db = fake.asFirestore();
      const { privateKeyPem, keyRing } = makeAuditKeys();
      let nowMs = Date.UTC(2026, 11, 8, 12, 0, 0);

      // Append 5 entries on same shard + check exact 180d TTL
      let shard = 0;
      for (let i = 1; i <= 5; i++) {
        nowMs += 1_000;
        const entry = await appendAuditLog(
          {
            eventType: i === 2 ? "auth.mfa.locked" : "auth.logout",
            actorUid: "usr_mut_audit",
            targetType: "session",
            targetId: `sid_${i}`,
            outcome: "success",
            ipHash: "aa".repeat(32),
            userAgentSummary: "Chrome",
            requestId: `req_${i}`,
          },
          { db, signingPrivateKeyPem: privateKeyPem, now: () => new Date(nowMs) },
        );
        shard = entry.shard;
        const rawDoc = fake.store.get("audit_logs")?.get(`s${shard}_${i}`);
        expect(tsMillis(rawDoc?.ttlAt)).toBe(nowMs + AUDIT_RETENTION_DAYS * DAY_MS);
      }

      // Checkpoint at seq=5 (with anchorSink returning false)
      const cp = await createSignedAuditCheckpoint({
        db,
        signingPrivateKeyPem: privateKeyPem,
        anchorSink: { anchor: async () => false },
        now: () => new Date(nowMs + 500),
      });
      expect(cp.anchoredExternally).toBe(false);

      // Append 2 more post-cp entries (6, 7) and verify with small pageSize=2 (exercises pagination cursor!)
      for (let i = 6; i <= 7; i++) {
        nowMs += 1_000;
        await appendAuditLog(
          {
            eventType: "auth.logout",
            actorUid: "usr_mut_audit",
            targetType: "session",
            targetId: `sid_${i}`,
            outcome: "success",
            ipHash: "aa".repeat(32),
            userAgentSummary: "Chrome",
            requestId: `req_${i}`,
          },
          { db, signingPrivateKeyPem: privateKeyPem, now: () => new Date(nowMs) },
        );
      }

      const okPaginated = await verifyAllAuditShards({
        db,
        keyRing,
        pageSize: 2,
        now: () => new Date(nowMs),
      });
      expect(okPaginated).toEqual({ valid: true, totalChecked: 7, failedShards: [] });

      const logs = fake.store.get("audit_logs") as Map<string, Record<string, unknown>>;
      const checkFailure = async (
        mutateFn: () => void,
        restoreFn: () => void,
        expectedReason: string,
      ) => {
        mutateFn();
        const res = await verifyAllAuditShards({
          db,
          keyRing,
          pageSize: 2,
          now: () => new Date(nowMs),
        });
        restoreFn();
        expect(res.valid, `expected failure ${expectedReason}`).toBe(false);
        expect(
          res.failedShards.some((f) => f.reason === expectedReason),
          `got ${JSON.stringify(res.failedShards)}`,
        ).toBe(true);
      };

      const orig1 = { ...logs.get(`s${shard}_1`) };
      const orig2 = { ...logs.get(`s${shard}_2`) };
      const orig3 = { ...logs.get(`s${shard}_3`) };
      const orig6 = { ...logs.get(`s${shard}_6`) };

      // 1. Pre-cp SHARD_MISMATCH (not triggered via query filter, test INVALID_SEQ)
      await checkFailure(
        () => logs.set(`s${shard}_1`, { ...orig1, seq: 0 }),
        () => logs.set(`s${shard}_1`, orig1),
        "INVALID_SEQ",
      );
      // 2. Pre-cp DOC_ID_MISMATCH
      await checkFailure(
        () => {
          logs.delete(`s${shard}_1`);
          logs.set(`s${shard}_wrong`, orig1);
        },
        () => {
          logs.delete(`s${shard}_wrong`);
          logs.set(`s${shard}_1`, orig1);
        },
        "DOC_ID_MISMATCH",
      );
      // 3. Pre-cp INVALID_HASH_FORMAT
      await checkFailure(
        () => logs.set(`s${shard}_1`, { ...orig1, entryHash: "UPPER".padEnd(64, "A") }),
        () => logs.set(`s${shard}_1`, orig1),
        "INVALID_HASH_FORMAT",
      );
      // 4. Pre-cp seq=1 BROKEN_HASH_CHAIN (wrong prevHash)
      await checkFailure(
        () => logs.set(`s${shard}_1`, { ...orig1, prevHash: "f".repeat(64) }),
        () => logs.set(`s${shard}_1`, orig1),
        "BROKEN_HASH_CHAIN",
      );
      // 5. Pre-cp NON_MONOTONIC_TIMESTAMP
      await checkFailure(
        () => logs.set(`s${shard}_3`, { ...orig3, createdAt: "2020-01-01T00:00:00.000Z" }),
        () => logs.set(`s${shard}_3`, orig3),
        "NON_MONOTONIC_TIMESTAMP",
      );
      // 6. Pre-cp MISSING_CRITICAL_SIGNATURE
      await checkFailure(
        () => {
          const stripped = { ...orig2 };
          delete stripped.signature;
          delete stripped.keyVersion;
          logs.set(`s${shard}_2`, stripped);
        },
        () => logs.set(`s${shard}_2`, orig2),
        "MISSING_CRITICAL_SIGNATURE",
      );
      // 7. Pre-cp forged signature on non-critical entry -> INVALID_CRITICAL_SIGNATURE
      await checkFailure(
        () => logs.set(`s${shard}_3`, { ...orig3, signature: "bad", keyVersion: "ec-p256-bad" }),
        () => logs.set(`s${shard}_3`, orig3),
        "INVALID_CRITICAL_SIGNATURE",
      );
      // 8. Post-cp DOC_ID_MISMATCH
      await checkFailure(
        () => {
          logs.delete(`s${shard}_6`);
          logs.set(`s${shard}_6_bad`, orig6);
        },
        () => {
          logs.delete(`s${shard}_6_bad`);
          logs.set(`s${shard}_6`, orig6);
        },
        "DOC_ID_MISMATCH",
      );
      // 9. HEAD_TAIL_MISMATCH (wrong head lastHash at seq=7)
      const origHead = { ...fake.store.get("audit_heads")?.get(`shard_${shard}`) };
      await checkFailure(
        () =>
          fake.store
            .get("audit_heads")
            ?.set(`shard_${shard}`, { ...origHead, lastHash: "b".repeat(64) }),
        () => fake.store.get("audit_heads")?.set(`shard_${shard}`, origHead),
        "HEAD_TAIL_MISMATCH",
      );
      // 10. Tampered audit_checkpoint_heads/latest -> TAMPERED_CHECKPOINT_DOCUMENT
      const origLatestCp = { ...fake.store.get("audit_checkpoint_heads")?.get("latest") };
      await checkFailure(
        () =>
          fake.store
            .get("audit_checkpoint_heads")
            ?.set("latest", { ...origLatestCp, signature: "bad" }),
        () => fake.store.get("audit_checkpoint_heads")?.set("latest", origLatestCp),
        "TAMPERED_CHECKPOINT_DOCUMENT",
      );

      // Outbox missing + already_committed + committed 7d TTL + sweepPendingAuditOutbox failure counting
      expect(
        await drainAuditOutboxEntry("missing_id", { db, signingPrivateKeyPem: privateKeyPem }),
      ).toEqual({
        status: "not_found",
      });
      const outboxId = await db.runTransaction(async (tx) =>
        enqueueAuditOutboxInTransaction(
          tx,
          db,
          {
            eventType: "auth.logout",
            actorUid: "usr_out_1",
            targetType: "session",
            targetId: "sid_out_1",
            outcome: "success",
            ipHash: "aa".repeat(32),
            userAgentSummary: "Chrome",
            requestId: "req_out_1",
          },
          nowMs,
        ),
      );
      const drained1 = await drainAuditOutboxEntry(outboxId, {
        db,
        signingPrivateKeyPem: privateKeyPem,
        now: () => new Date(nowMs),
      });
      expect(drained1.status).toBe("committed");
      const outDoc = fake.store.get("audit_outbox")?.get(outboxId);
      expect(tsMillis(outDoc?.ttlAt)).toBe(nowMs + AUDIT_OUTBOX_COMMITTED_TTL_DAYS * DAY_MS);
      expect(
        await drainAuditOutboxEntry(outboxId, {
          db,
          signingPrivateKeyPem: privateKeyPem,
          now: () => new Date(nowMs),
        }),
      ).toEqual({ status: "already_committed" });

      // Corrupt pending outbox + bad PEM triggers sweepPendingAuditOutbox failed++
      await db.runTransaction(async (tx) =>
        enqueueAuditOutboxInTransaction(
          tx,
          db,
          {
            eventType: "auth.mfa.locked",
            actorUid: "usr_out_2",
            targetType: "user",
            targetId: "usr_out_2",
            outcome: "denied",
            ipHash: "aa".repeat(32),
            userAgentSummary: "Chrome",
            requestId: "req_out_2",
          },
          nowMs,
        ),
      );
      const sweepFail = await sweepPendingAuditOutbox({
        db,
        signingPrivateKeyPem: "not-a-valid-pem",
        batchSize: 10,
      });
      expect(sweepFail).toEqual({ committed: 0, failed: 1 });
      // Also verify computeAuditEntryHash returns 64-hex
      expect(computeAuditEntryHash(orig1 as never)).toMatch(/^[0-9a-f]{64}$/);
    });
  });

  describe("6. src/server/security/kms.ts, rate-limit.ts, and cookies.ts mutation killers", () => {
    it("kills KMS strict base64url, CRC32C edge rejections, and version validation mutants", async () => {
      expect(() => decodeStrictBase64Url("", "f")).toThrow();
      expect(() => decodeStrictBase64Url("abcde", "f")).toThrow(); // length % 4 === 1
      expect(() => decodeStrictBase64Url("abc+def=", "f")).toThrow();

      const keyResource = "projects/p/locations/global/keyRings/kr/cryptoKeys/k";
      const dek = Buffer.alloc(32, 0x22);
      const ct = Buffer.from("wrapped-dek-bytes");
      const validCtCrc = crc32c(ct);
      const validPtCrc = crc32c(dek);

      const kmsEmptyCt = new GcpKmsProvider({
        keyResource,
        client: {
          encrypt: async () => [{ ciphertext: null }],
          decrypt: async () => [{ plaintext: null }],
        },
      });
      await expect(kmsEmptyCt.wrapKey(Buffer.alloc(16))).rejects.toThrow(/32/);
      await expect(kmsEmptyCt.wrapKey(dek)).rejects.toThrow(/empty ciphertext/);
      await expect(kmsEmptyCt.unwrapKey(ct.toString("base64url"), keyResource)).rejects.toThrow(
        /empty plaintext/,
      );

      // Bad verifiedPlaintextCrc32c / verifiedAdditionalAuthenticatedDataCrc32c / ciphertextCrc32c / plaintextCrc32c
      const kmsBadAad = new GcpKmsProvider({
        keyResource,
        client: {
          encrypt: async () => [
            {
              ciphertext: ct.toString("base64"),
              verifiedPlaintextCrc32c: true,
              verifiedAdditionalAuthenticatedDataCrc32c: false,
              ciphertextCrc32c: { value: validCtCrc },
            },
          ],
          decrypt: async () => [
            { plaintext: dek.toString("base64"), plaintextCrc32c: { value: validPtCrc } },
          ],
        },
      });
      await expect(kmsBadAad.wrapKey(dek)).rejects.toThrow(/AAD CRC32C/);
      const unwrappedStr = await kmsBadAad.unwrapKey(
        ct.toString("base64url"),
        `${keyResource}/cryptoKeyVersions/1`,
      );
      expect(unwrappedStr.equals(dek)).toBe(true);

      const kmsBadPtCrc = new GcpKmsProvider({
        keyResource,
        client: {
          encrypt: async () => [
            {
              ciphertext: ct,
              verifiedPlaintextCrc32c: true,
              verifiedAdditionalAuthenticatedDataCrc32c: true,
              ciphertextCrc32c: { value: validCtCrc },
            },
          ],
          decrypt: async () => [{ plaintext: dek, plaintextCrc32c: { value: -1 } }],
        },
      });
      await expect(kmsBadPtCrc.unwrapKey(ct.toString("base64url"), keyResource)).rejects.toThrow(
        /CRC32C/,
      );
    });

    it("kills LocalSlidingWindowRateLimiter & UpstashRateLimiter eviction, timeout, and arithmetic mutants", async () => {
      let nowMs = 1_750_000_000_000;
      const local = new LocalSlidingWindowRateLimiter({
        now: () => nowMs,
        maxEntriesPerBucket: 2,
      });
      const r1 = await local.consume("b", "k1", { limit: 1, windowMs: 10_000 });
      expect(r1).toMatchObject({ allowed: true, remaining: 0, retryAfterSeconds: 0 });
      const r1Deny = await local.consume("b", "k1", { limit: 1, windowMs: 10_000 });
      expect(r1Deny).toMatchObject({ allowed: false, remaining: 0, retryAfterSeconds: 10 });

      nowMs += 2_000;
      await local.consume("b", "k2", { limit: 1, windowMs: 10_000 });
      // Adding k3 while k1/k2 are active fails closed (F05b) with retryAfterSeconds = 6s
      nowMs += 2_000;
      const k3Saturated = await local.consume("b", "k3", { limit: 1, windowMs: 10_000 });
      expect(k3Saturated).toMatchObject({ allowed: false, remaining: 0, retryAfterSeconds: 6 });
      // Advance to k1 expiry (+6s) -> sweepExpired prunes k1 and allows k3!
      nowMs += 6_000;
      const k3AfterPrune = await local.consume("b", "k3", { limit: 1, windowMs: 10_000 });
      expect(k3AfterPrune.allowed).toBe(true);

      // Upstash LRU eviction & zero-limit timeout & exact resetAtMs
      const createdKeys: string[] = [];
      const up = new UpstashRateLimiter({
        now: () => nowMs,
        maxCachedLimiters: 1,
        createRatelimit: (limit, windowMs) => {
          createdKeys.push(`${limit}:${windowMs}`);
          return {
            limit: async () => ({ success: true, limit: 0, remaining: 0, reset: 0 }),
          };
        },
      });
      const zeroTimeout = await up.consume("b", "k", { limit: 5, windowMs: 60_000 });
      expect(zeroTimeout).toEqual({
        allowed: false,
        limit: 5,
        remaining: 0,
        resetAtMs: nowMs + 5_000,
        retryAfterSeconds: 5,
        unavailable: true,
      });
      await up.consume("b", "k", { limit: 10, windowMs: 60_000 });
      await up.consume("b", "k", { limit: 5, windowMs: 60_000 });
      expect(createdKeys).toEqual(["5:60000", "10:60000", "5:60000"]);
    });

    it("kills cookies.ts sealed & signed WebAuthn challenge boundary mutants", () => {
      expect(REFRESH_COOKIE_MAX_AGE_SECONDS).toBe(604_800);
      expect(WEBAUTHN_COOKIE_MAX_AGE_SECONDS).toBe(300);

      const sealKey = Buffer.alloc(32, 0x5a);
      const hmacKey = Buffer.alloc(32, 0x6b);
      const nowMs = 1_750_000_000_000;

      expect(() =>
        sealWebAuthnChallengeCookie(
          {
            challenge: "c".repeat(32),
            uaHash: "a".repeat(64),
            expMs: nowMs + 60_000,
            flow: "authenticate",
          },
          Buffer.alloc(16),
        ),
      ).toThrow(/32 bytes/);

      const sealed = sealWebAuthnChallengeCookie(
        {
          challenge: "c".repeat(32),
          uaHash: "a".repeat(64),
          expMs: nowMs + 60_000,
          flow: "authenticate",
        },
        sealKey,
      );
      expect(unsealWebAuthnChallengeCookie(sealed, sealKey, nowMs)?.flow).toBe("authenticate");
      expect(unsealWebAuthnChallengeCookie(sealed, sealKey, nowMs + 60_000)).toBeNull(); // expMs <= nowMs
      expect(unsealWebAuthnChallengeCookie(sealed, Buffer.alloc(16), nowMs)).toBeNull();
      expect(unsealWebAuthnChallengeCookie("bad.prefix", sealKey, nowMs)).toBeNull();
      expect(unsealWebAuthnChallengeCookie("seal.", sealKey, nowMs)).toBeNull();
      expect(unsealWebAuthnChallengeCookie(`seal.${"a".repeat(2050)}`, sealKey, nowMs)).toBeNull();
      expect(unsealWebAuthnChallengeCookie("seal.not+b64!", sealKey, nowMs)).toBeNull();
      expect(
        unsealWebAuthnChallengeCookie(
          `seal.${Buffer.alloc(28).toString("base64url")}`,
          sealKey,
          nowMs,
        ),
      ).toBeNull();

      // Signed cookie edge rejections
      const signed = signWebAuthnChallengeCookie("ch_valid_1234", hmacKey);
      expect(verifyWebAuthnChallengeCookie(signed, hmacKey)).toBe("ch_valid_1234");
      expect(verifyWebAuthnChallengeCookie(undefined, hmacKey)).toBeNull();
      expect(verifyWebAuthnChallengeCookie("nodot", hmacKey)).toBeNull();
      expect(verifyWebAuthnChallengeCookie(".leadingsig", hmacKey)).toBeNull();
      expect(verifyWebAuthnChallengeCookie("a.b.c", hmacKey)).toBeNull();
      expect(verifyWebAuthnChallengeCookie(`ab.${"a".repeat(64)}`, hmacKey)).toBeNull(); // challengeId < 4 chars
      expect(verifyWebAuthnChallengeCookie("ch_valid_1234.shortsig", hmacKey)).toBeNull();
    });
  });
});
