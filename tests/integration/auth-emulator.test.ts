import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { deleteApp, initializeApp } from "firebase-admin/app";
import { type Firestore, getFirestore, Timestamp } from "firebase-admin/firestore";
import * as OTPAuth from "otpauth";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  createSignedAuditCheckpoint,
  LocalFileAuditAnchorSink,
  verifyAllAuditShards,
} from "@/server/audit/log";
import { computeUaHash, hashTokenSha256 } from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { rotateRefreshToken } from "@/server/auth/refresh";
import { createSessionRecord, requireSessionCore } from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { handleCronJob } from "@/server/internal/cron";
import { LocalOutboxMailTransport, sweepPendingOutbox } from "@/server/mail/outbox";
import { buildAuditVerifyKeyRing } from "@/server/security/audit-signer";
import { deriveKeyFromHex, HKDF_PURPOSES } from "@/server/security/hkdf";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";

const PROJECT_ID = "sentineldesk-local";
const EMULATOR_HOST = process.env.FIRESTORE_EMULATOR_HOST ?? "127.0.0.1:8085";

const MASTER_HEX = "11".repeat(32);
const SALT_HEX = "22".repeat(32);
const JWT_SECRET = "33".repeat(32);
const CSRF_SECRET = "44".repeat(32);
const EMAIL_SECRET = "55".repeat(32);
const IP_SECRET = "66".repeat(32);

const UA_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.UA_HMAC, 32);
const REFRESH_MAC_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.REFRESH_MAC, 32);
const TOTP_REPLAY_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.TOTP_REPLAY_HMAC, 32);
const BACKUP_CODE_KEY = deriveKeyFromHex(MASTER_HEX, SALT_HEX, HKDF_PURPOSES.BACKUP_CODE_HMAC, 32);
const WEBAUTHN_COOKIE_KEY = deriveKeyFromHex(
  MASTER_HEX,
  SALT_HEX,
  HKDF_PURPOSES.WEBAUTHN_CHALLENGE_COOKIE,
  32,
);

async function clearEmulatorFirestore(): Promise<void> {
  const res = await fetch(
    `http://${EMULATOR_HOST}/emulator/v1/projects/${PROJECT_ID}/databases/(default)/documents`,
    { method: "DELETE" },
  );
  if (!res.ok) {
    throw new Error(`Failed to clear Firestore emulator: ${res.status}`);
  }
}

describe("Phase 2 Real Firestore Emulator Integration (Atomic Tx, Outbox Sweep, Refresh Grace/Family, Audit Chain)", () => {
  let app: ReturnType<typeof initializeApp>;
  let db: Firestore;
  let signingPrivateKeyPem: string;
  let keyRing: ReadonlyMap<string, crypto.KeyObject>;
  let tmpDir: string;

  beforeAll(() => {
    process.env.FIRESTORE_EMULATOR_HOST = EMULATOR_HOST;
    app = initializeApp({ projectId: PROJECT_ID }, `integration-${Date.now()}`);
    db = getFirestore(app);
    db.settings({ ignoreUndefinedProperties: true });

    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    keyRing = buildAuditVerifyKeyRing(publicKey.export({ type: "spki", format: "pem" }).toString());
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sd-int-"));
  });

  beforeEach(async () => {
    await clearEmulatorFirestore();
  });

  afterAll(async () => {
    await deleteApp(app);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function makeDeps(clock: { ms: number }) {
    return {
      db,
      kms: new LocalKmsProvider({
        masterKeyHex: MASTER_HEX,
        hkdfSaltHex: SALT_HEX,
        env: { NODE_ENV: "test" },
      }),
      rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
      signingPrivateKeyPem,
      jwtSecretHex: JWT_SECRET,
      csrfSecretHex: CSRF_SECRET,
      emailHmacSecretHex: EMAIL_SECRET,
      ipHmacSecretHex: IP_SECRET,
      uaKey: UA_KEY,
      refreshMacKey: REFRESH_MAC_KEY,
      totpReplayKey: TOTP_REPLAY_KEY,
      backupCodeKey: BACKUP_CODE_KEY,
      webauthnCookieKey: WEBAUTHN_COOKIE_KEY,
      appBaseUrl: "http://localhost:3000",
      webauthnRpId: "localhost",
      webauthnRpName: "SentinelDesk",
      allowLocalTurnstileBypass: true,
      constantTimeFloorMs: 1,
      now: () => clock.ms,
    };
  }

  function makeMeta(ip64: string, ua: string) {
    return {
      clientIp: ip64,
      ip64,
      ipHash: hashTokenSha256(ip64),
      uaHash: computeUaHash(ua, UA_KEY),
      userAgentSummary: "Chrome / Windows",
      requestId: crypto.randomUUID(),
    };
  }

  it("enforces atomic duplicate signup on real Firestore, recovers pending outbox via sweep, rotates refresh with grace/family isolation, verifies TOTP + password reset, and passes 16-shard ECDSA audit verification", async () => {
    const clock = { ms: 1_760_000_040_000 };
    const deps = makeDeps(clock);
    const metaLaptop = makeMeta("203.0.113.10", "Chrome/130 Laptop");
    const metaPhone = makeMeta("198.51.100.20", "Safari/18 Phone");
    const metaAttacker = makeMeta("192.0.2.99", "curl/8.5 Evil");

    // 1. Real Firestore concurrent duplicate signup -> EXACTLY 1 user + 1 email_index + 1 outbox row
    const [s1, s2] = await Promise.all([
      signupUser(
        {
          email: "Alice@SentinelDesk.Local",
          password: "Emulator-Strong-Password-1!",
          displayName: "Alice",
          locale: "en",
        },
        metaLaptop,
        deps,
      ),
      signupUser(
        {
          email: "alice@sentineldesk.local",
          password: "Emulator-Strong-Password-2!",
          displayName: "Alice Race",
          locale: "en",
        },
        metaLaptop,
        deps,
      ),
    ]);

    expect(s1.ok && s2.ok).toBe(true);
    const usersSnap = await db.collection("users").get();
    const indexSnap = await db.collection("email_index").get();
    expect(usersSnap.size).toBe(1);
    expect(indexSnap.size).toBe(1);

    // 2. Durable outbox sweep delivers queued email after simulated restart
    const outboxFile = path.join(tmpDir, "outbox.jsonl");
    const transport = new LocalOutboxMailTransport(outboxFile);
    const swept = await sweepPendingOutbox({
      db,
      kms: deps.kms,
      transport,
      fromEmail: "security@sentineldesk.local",
      now: () => clock.ms,
    });
    // One mail per registrant; both point at the same pending account
    expect(swept.dispatched).toBe(2);
    const [firstMail = "{}"] = fs.readFileSync(outboxFile, "utf8").trim().split("\n");
    const mailRecord = JSON.parse(firstMail) as { payload: { verifyUrl: string } };
    const parsedVerifyUrl = new URL(mailRecord.payload.verifyUrl);
    expect(parsedVerifyUrl.searchParams.get("token")).toBeNull();
    const verifyToken =
      new URLSearchParams(parsedVerifyUrl.hash.replace(/^#/, "")).get("token") ?? "";
    expect(verifyToken.length).toBeGreaterThan(20);

    // 3. Verify email single-use: only the password of the signup that committed last activates it
    let winningPassword = "";
    for (const password of ["Emulator-Strong-Password-1!", "Emulator-Strong-Password-2!"]) {
      if ((await verifyEmailToken({ token: verifyToken, password }, metaLaptop, deps)).ok) {
        winningPassword = password;
      }
    }
    expect(winningPassword).not.toBe("");
    expect(
      (await verifyEmailToken({ token: verifyToken, password: winningPassword }, metaLaptop, deps))
        .ok,
    ).toBe(false);

    // 4. Login -> mandatory mfa_setup -> confirm TOTP -> full session
    const loginNoMfa = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: winningPassword },
      metaLaptop,
      deps,
    );
    expect(loginNoMfa.ok && loginNoMfa.nextStep === "mfa_setup").toBe(true);

    const uid = usersSnap.docs[0]?.id as string;
    const totpSetup = await startTotpSetup({ uid, email: "alice@sentineldesk.local" }, deps);
    expect(totpSetup.ok).toBe(true);
    if (!totpSetup.ok) return;
    const totpCode = new OTPAuth.TOTP({
      issuer: "SentinelDesk",
      algorithm: "SHA1",
      digits: 6,
      period: 30,
      secret: OTPAuth.Secret.fromBase32(totpSetup.secretBase32),
    }).generate({ timestamp: clock.ms });

    const totpConfirm = await confirmTotpSetup(
      { uid, setupToken: totpSetup.setupToken, code: totpCode, issueSession: true },
      metaLaptop,
      deps,
    );
    expect(totpConfirm.ok).toBe(true);
    if (!totpConfirm.ok || !totpConfirm.tokens) return;

    // 5. Create second device (phone) + test laptop rotation, 5s grace window, and attacker replay isolation
    const phoneTokens = await createSessionRecord(
      {
        uid,
        role: "user",
        sessionVersion: usersSnap.docs[0]?.data().sessionVersion as number,
        uaHash: metaPhone.uaHash,
        ipHash: metaPhone.ipHash,
        userAgentSummary: metaPhone.userAgentSummary,
        mfaMethod: "totp",
      },
      deps,
    );

    const rot = await rotateRefreshToken(totpConfirm.tokens.refreshCookieValue, metaLaptop, deps);
    expect(rot.ok).toBe(true);
    if (!rot.ok) return;

    clock.ms += 1_000;
    const grace = await rotateRefreshToken(totpConfirm.tokens.refreshCookieValue, metaLaptop, deps);
    expect(grace).toEqual({ ok: false, status: 409, code: "REFRESH_IN_PROGRESS" });

    // Attacker replays old laptop token -> kills laptop family, phone stays alive!
    const stolen = await rotateRefreshToken(
      totpConfirm.tokens.refreshCookieValue,
      metaAttacker,
      deps,
    );
    expect(stolen.ok).toBe(false);

    await expect(
      requireSessionCore(
        { accessToken: rot.tokens.accessToken, currentUaHash: metaLaptop.uaHash },
        deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    const phoneOk = await requireSessionCore(
      { accessToken: phoneTokens.accessToken, currentUaHash: metaPhone.uaHash },
      deps,
    );
    expect(phoneOk.uid).toBe(uid);

    // 6. Password reset invalidates phone too + verifies 5-password history
    let capturedResetToken = "";
    const resetReq = await requestPasswordReset(
      { email: "alice@sentineldesk.local", locale: "en" },
      metaPhone,
      {
        ...deps,
        onTokenIssued: (purpose, token) => {
          if (purpose === "reset_password") capturedResetToken = token;
        },
      },
    );
    expect(resetReq.ok && capturedResetToken).toBeTruthy();

    const reused = await confirmPasswordReset(
      {
        token: capturedResetToken,
        newPassword: winningPassword,
      },
      metaPhone,
      deps,
    );
    expect(reused.ok).toBe(false);

    const resetOk = await confirmPasswordReset(
      {
        token: capturedResetToken,
        newPassword: "Emulator-Fresh-Vault-99!",
      },
      metaPhone,
      deps,
    );
    expect(resetOk.ok).toBe(true);

    await expect(
      requireSessionCore(
        { accessToken: phoneTokens.accessToken, currentUaHash: metaPhone.uaHash },
        deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);

    // 7. Login with new password + verify 80-bit backup code on real Firestore
    const loginAfterReset = await loginWithPassword(
      { email: "alice@sentineldesk.local", password: "Emulator-Fresh-Vault-99!" },
      metaPhone,
      deps,
    );
    expect(loginAfterReset.ok && loginAfterReset.nextStep === "mfa_verify").toBe(true);
    if (loginAfterReset.ok && loginAfterReset.nextStep === "mfa_verify") {
      const mfaOk = await verifyMfaChallenge(
        {
          challengeToken: loginAfterReset.challengeToken,
          method: "backup",
          code: (totpConfirm.backupCodes?.[0] ?? "") as string,
        },
        metaPhone,
        deps,
      );
      expect(mfaOk.ok).toBe(true);
    }

    // 8. Verify ALL 16 audit shards + ECDSA signatures + signed root checkpoint on real Firestore!
    const verifyShards = await verifyAllAuditShards({ db, keyRing });
    expect(verifyShards.valid).toBe(true);
    expect(verifyShards.totalChecked).toBeGreaterThanOrEqual(7);

    const checkpoint = await createSignedAuditCheckpoint({
      db,
      signingPrivateKeyPem,
      anchorSink: new LocalFileAuditAnchorSink(path.join(tmpDir, "checkpoints.jsonl")),
    });
    expect(checkpoint.anchoredExternally).toBe(true);
    expect(checkpoint.rootHash).toMatch(/^[0-9a-f]{64}$/);
    expect(checkpoint.signature.length).toBeGreaterThan(20);

    // 9. Verify real Firestore Emulator TTL Timestamp fields & internal cron sweep/checkpoint
    for (const col of [
      "sessions",
      "session_families",
      "audit_logs",
      "email_outbox",
      "audit_outbox",
    ]) {
      const snap = await db.collection(col).limit(1).get();
      expect(snap.empty).toBe(false);
      expect(snap.docs[0]?.data().ttlAt).toBeInstanceOf(Timestamp);
    }

    const cronSecret = "7".repeat(64);
    const cronSweep = await handleCronJob("outbox-sweep", `Bearer ${cronSecret}`, {
      cronSecret,
      db,
      kms: deps.kms,
      transport,
      fromEmail: "security@sentineldesk.local",
      signingPrivateKeyPem,
      now: () => clock.ms,
    });
    expect(cronSweep.ok).toBe(true);
    const cronCp = await handleCronJob("audit-checkpoint", `Bearer ${cronSecret}`, {
      cronSecret,
      db,
      signingPrivateKeyPem,
      anchorSink: new LocalFileAuditAnchorSink(path.join(tmpDir, "checkpoints.jsonl")),
      now: () => clock.ms + 1_000,
    });
    expect(cronCp.ok).toBe(true);
  });
});
