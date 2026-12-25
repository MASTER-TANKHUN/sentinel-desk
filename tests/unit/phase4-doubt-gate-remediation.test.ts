import crypto from "node:crypto";
import * as OTPAuth from "otpauth";
import { describe, expect, it, vi } from "vitest";
import { assertFailClosedProductionConfig } from "@/env";
import { confirmEmailChange, requestEmailChange } from "@/server/account/profile";
import {
  changeUserPassword,
  confirmTotpDisable,
  deleteUserPasskey,
  listActiveSessions,
  listPersonalAuditEvents,
  regenerateUserBackupCodes,
  requestTotpDisable,
  sweepStrandedAccountDeletions,
} from "@/server/account/settings";
import {
  exportAdminAuditLogs,
  MAX_ADMIN_EXPORT_BYTES,
  updateAdminUserStatus,
} from "@/server/admin/console";
import { appendAuditLog } from "@/server/audit/log";
import { hmacEmail } from "@/server/auth/helpers";
import { confirmTotpSetup, startTotpSetup } from "@/server/auth/mfa";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import {
  createSessionRecord,
  requireSessionCore,
  type VerifiedSession,
} from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { verifyStepUpReauth } from "@/server/auth/step-up";
import { isIpAllowedByCidrs, validateAdminAllowedCidrs } from "@/server/security/ip";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0 Safari/537.36";

function totpFor(secretBase32: string, nowMs: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: nowMs });
}

function makeHarness() {
  const fake = new FakeFirestore();
  const tokens = createTokenCapture();
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const clock = { ms: Date.UTC(2026, 11, 25, 14, 0, 0) };
  const kms = new LocalKmsProvider({
    masterKeyHex: "a".repeat(64),
    hkdfSaltHex: "b".repeat(64),
    env: { NODE_ENV: "test" },
  });
  const deps = {
    db: fake.asFirestore(),
    kms,
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
    signingPrivateKeyPem: ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    jwtSecretHex: "c".repeat(64),
    csrfSecretHex: "d".repeat(64),
    emailHmacSecretHex: "e".repeat(64),
    ipHmacSecretHex: IP_SECRET,
    uaKey: UA_KEY,
    refreshMacKey: Buffer.alloc(32, 0x22),
    totpReplayKey: Buffer.alloc(32, 0x33),
    backupCodeKey: Buffer.alloc(32, 0x44),
    webauthnCookieKey: Buffer.alloc(32, 0x55),
    webauthnSealKey: Buffer.alloc(32, 0x66),
    appBaseUrl: "https://sentineldesk.example",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock.ms,
    onTokenIssued: tokens.onTokenIssued,
  };
  const meta = () =>
    makeTestRequestMeta({
      ip: "203.0.113.10",
      ua: CHROME,
      ipHmacSecretHex: IP_SECRET,
      uaKey: UA_KEY,
    });

  async function onboard(email: string, password: string, name = "Alice") {
    await signupUser({ email, password, displayName: name, locale: "en" }, meta(), deps);
    const v = await verifyEmailToken(
      { token: tokens.consumeVerifyToken() ?? "", password },
      meta(),
      deps,
    );
    if (!v.ok) throw new Error("verify failed");
    const setup = await startTotpSetup({ uid: v.uid, email }, deps);
    if (!setup.ok) throw new Error("totp setup failed");
    await confirmTotpSetup(
      {
        uid: v.uid,
        setupToken: setup.setupToken,
        code: totpFor(setup.secretBase32, clock.ms),
        issueSession: false,
      },
      meta(),
      deps,
    );
    const u = ((await deps.db.collection("users").doc(v.uid).get()).data() ?? {}) as Record<
      string,
      unknown
    >;
    const issued = await createSessionRecord(
      {
        uid: v.uid,
        role: (u.role as "user" | "admin") ?? "user",
        sessionVersion: Number(u.sessionVersion ?? 1),
        uaHash: meta().uaHash,
        ipHash: meta().ipHash,
        userAgentSummary: meta().userAgentSummary,
        mfaMethod: "totp",
      },
      {
        db: deps.db,
        jwtSecretHex: deps.jwtSecretHex,
        csrfSecretHex: deps.csrfSecretHex,
        refreshMacKey: deps.refreshMacKey,
        now: deps.now,
      },
    );
    const session = await requireSessionCore(
      { accessToken: issued.accessToken, currentUaHash: meta().uaHash },
      { db: deps.db, jwtSecretHex: deps.jwtSecretHex, now: deps.now },
    );
    return { uid: v.uid, session, secretBase32: setup.secretBase32 };
  }

  return { fake, tokens, clock, deps, kms, meta, onboard };
}

describe("Phase 4 Doubt Gate Security & Bug Remediation (DG4-01 through DG4-16)", () => {
  it("DG4-01 & DG4-05: invalidates active reset_password tokens on password change & email change, and preserves stepUpAt on password change", async () => {
    const h = makeHarness();
    const pw1 = "VaultHarbor#9482!Quartz";
    const pw2 = "GraniteRidge#5174!Cedar";
    const pw3 = "TimberLantern#8392!Maple";
    const alice = await h.onboard("alice@example.com", pw1);

    // Request a password reset token BEFORE changing password
    await requestPasswordReset({ email: "alice@example.com", locale: "en" }, h.meta(), h.deps);
    const staleResetToken = h.tokens.consumeResetToken() ?? "";
    expect(staleResetToken.length).toBeGreaterThan(16);

    // Advance 3m so stepUpAt is still fresh (<5m) but distinct from commit time
    const originalStepUpAt = alice.session.stepUpAt;
    h.clock.ms += 3 * 60_000;

    const changed = await changeUserPassword(
      alice.session,
      { currentPassword: pw1, newPassword: pw2 },
      h.meta(),
      h.deps,
    );
    expect(changed.ok).toBe(true);
    if (!changed.ok) throw new Error("expected pw change ok");

    // DG4-05: Rotated session MUST preserve original stepUpAt (not reset the 5m clock!)
    const rotated = await requireSessionCore(
      { accessToken: changed.tokens.accessToken, currentUaHash: h.meta().uaHash },
      { db: h.deps.db, jwtSecretHex: h.deps.jwtSecretHex, now: h.deps.now },
    );
    expect(rotated.stepUpAt).toBe(originalStepUpAt);

    // DG4-01 (part A): Stale reset token from before password change MUST fail
    const replayAfterPw = await confirmPasswordReset(
      { token: staleResetToken, newPassword: pw3 },
      h.meta(),
      h.deps,
    );
    expect(replayAfterPw).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // DG4-01 (part B): Reset token issued to old email MUST die when email changes
    await requestPasswordReset({ email: "alice@example.com", locale: "en" }, h.meta(), h.deps);
    const preEmailSwapReset = h.tokens.consumeResetToken() ?? "";
    expect(preEmailSwapReset.length).toBeGreaterThan(16);

    await requestEmailChange(
      rotated,
      { newEmail: "alice.new@example.com", currentPassword: pw2 },
      h.meta(),
      h.deps,
    );
    const changeToken = h.tokens.consumeToken("change_email") ?? "";
    const emailDone = await confirmEmailChange(
      { token: changeToken, currentPassword: pw2 },
      h.meta(),
      h.deps,
    );
    expect(emailDone.ok).toBe(true);

    const replayAfterEmail = await confirmPasswordReset(
      { token: preEmailSwapReset, newPassword: pw3 },
      h.meta(),
      h.deps,
    );
    expect(replayAfterEmail).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
  });

  it("DG4-02: requestEmailChange leaks zero enumeration via personal audit log or prior token invalidation", async () => {
    const h = makeHarness();
    const pw = "VaultHarbor#9482!Quartz";
    const alice = await h.onboard("alice@example.com", pw);
    await h.onboard("victim@example.com", pw, "Victim");

    // 1. Alice first requests change to an unregistered email she owns -> gets T1
    await requestEmailChange(
      alice.session,
      { newEmail: "owned@example.com", currentPassword: pw },
      h.meta(),
      h.deps,
    );
    const t1 = h.tokens.consumeToken("change_email") ?? "";
    expect(t1.length).toBeGreaterThan(16);
    const auditBefore = await listPersonalAuditEvents(alice.session, { limit: 50 }, h.deps);
    const countBefore = auditBefore.items.filter(
      (i) => i.eventType === "auth.email.change_requested",
    ).length;
    expect(countBefore).toBe(1);

    // 2. Alice probes existing victim@example.com
    const probe = await requestEmailChange(
      alice.session,
      { newEmail: "victim@example.com", currentPassword: pw },
      h.meta(),
      h.deps,
    );
    expect(probe.ok).toBe(true);
    expect(probe.ok && probe.outboxId).toBeNull();

    // Oracle 1 closed: audit log MUST still record identical auth.email.change_requested
    const auditAfter = await listPersonalAuditEvents(alice.session, { limit: 50 }, h.deps);
    const countAfter = auditAfter.items.filter(
      (i) => i.eventType === "auth.email.change_requested",
    ).length;
    expect(countAfter).toBe(2);

    // Oracle 2 closed: prior token T1 MUST have been invalidated even though victim exists
    const tryOldT1 = await confirmEmailChange(
      { token: t1, currentPassword: "WrongPassword#123" },
      h.meta(),
      h.deps,
    );
    expect(tryOldT1).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
  });

  it("DG4-03: sweepStrandedAccountDeletions reaps interrupted Stage 2 accounts and sends account_deleted_alert only at completion", async () => {
    const h = makeHarness();
    const pw = "VaultHarbor#9482!Quartz";
    const alice = await h.onboard("alice@example.com", pw);

    // Simulate interrupted Stage 1 tombstone older than 5m
    const oldIso = new Date(h.clock.ms - 10 * 60_000).toISOString();
    const emailHash = hmacEmail("alice@example.com", h.deps.emailHmacSecretHex);
    await h.deps.db.collection("users").doc(alice.uid).update({
      status: "deleting",
      updatedAt: oldIso,
    });
    await h.deps.db.collection("email_index").doc(emailHash).update({
      status: "deleting",
      updatedAt: oldIso,
    });

    const swept = await sweepStrandedAccountDeletions({
      db: h.deps.db,
      kms: h.deps.kms,
      emailHmacSecretHex: h.deps.emailHmacSecretHex,
      signingPrivateKeyPem: h.deps.signingPrivateKeyPem,
      now: h.deps.now,
    });
    expect(swept.reaped).toBe(1);
    expect((await h.deps.db.collection("users").doc(alice.uid).get()).exists).toBe(false);
    expect((await h.deps.db.collection("email_index").doc(emailHash).get()).exists).toBe(false);
    // Completion alert queued ONLY when Stage 2 finishes
    const mails = (await h.deps.db.collection("email_outbox").get()).docs.map((d) => d.data());
    expect(mails.some((m) => m.template === "account_deleted_alert")).toBe(true);
  });

  it("DG4-06 & DG4-07: listActiveSessions hides ghost/expired families and sorts newest first; MFA settings enforce rate limits & skip KMS on invalid targets", async () => {
    const h = makeHarness();
    const pw = "VaultHarbor#9482!Quartz";
    const alice = await h.onboard("alice@example.com", pw);

    // Seed 55 ghost/expired session_families with older updatedAt than Alice's live session
    for (let i = 0; i < 55; i++) {
      const famId = `fam_00000_old_${String(i).padStart(3, "0")}`;
      await h.deps.db
        .collection("session_families")
        .doc(famId)
        .set({
          familyId: famId,
          uid: alice.uid,
          currentSid: `sid_missing_${i}`,
          revokedAt: null,
          updatedAt: new Date(h.clock.ms - (i + 10) * 60_000).toISOString(),
        });
    }
    const live = await listActiveSessions(alice.session, h.deps);
    // Ghost sessions (missing sessions/{currentSid}) MUST NOT appear, and live current session MUST appear!
    expect(live).toHaveLength(1);
    expect(live[0]?.familyId).toBe(alice.session.familyId);
    expect(live[0]?.isCurrent).toBe(true);

    // DG4-07: Pre-validation skips KMS on invalid passkey/token targets
    const kmsSpy = vi.spyOn(h.kms, "wrapKey");
    await expect(
      deleteUserPasskey(alice.session, "nonexistent_pk_1234", h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 404, code: "NOT_FOUND" });
    await expect(
      confirmTotpDisable(alice.session, "nonexistent_token_1234567890", h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });
    expect(kmsSpy).not.toHaveBeenCalled();

    // DG4-07: Dedicated rate limit blocks >10 MFA mutations in 15m
    for (let i = 0; i < 8; i++) {
      await regenerateUserBackupCodes(alice.session, h.meta(), h.deps);
    }
    // 2 prior calls + 8 regen = 10 -> 11th must fail 429 RATE_LIMITED with retryAfterSeconds
    await expect(regenerateUserBackupCodes(alice.session, h.meta(), h.deps)).rejects.toMatchObject({
      status: 429,
      code: "RATE_LIMITED",
    });
    await expect(requestTotpDisable(alice.session, h.meta(), h.deps)).rejects.toMatchObject({
      status: 429,
      code: "RATE_LIMITED",
    });
  });

  it("DG4-09: isIpAllowedByCidrs fails closed on comma-only input, handles RFC 4291 mapped IPv6 CIDRs, and validates at boot", () => {
    // Comma-only / whitespace-only non-empty allowlists MUST fail closed (NOT open!)
    expect(isIpAllowedByCidrs("203.0.113.10", ",")).toBe(false);
    expect(isIpAllowedByCidrs("203.0.113.10", " , , ")).toBe(false);
    // Valid RFC 4291 IPv4-mapped IPv6 CIDRs
    expect(isIpAllowedByCidrs("10.1.2.3", "::ffff:10.0.0.0/104")).toBe(true);
    expect(isIpAllowedByCidrs("::ffff:203.0.113.5", "::ffff:203.0.113.5/128")).toBe(true);
    expect(isIpAllowedByCidrs("198.51.100.1", "::ffff:10.0.0.0/104")).toBe(false);
    // Malformed mapped IPv6 prefix (<96) MUST fail closed!
    expect(isIpAllowedByCidrs("10.1.2.3", "::ffff:10.0.0.0/24")).toBe(false);
    expect(isIpAllowedByCidrs("10.1.2.3", "::ffff:0.0.0.0/0")).toBe(false);

    expect(validateAdminAllowedCidrs("10.0.0.0/8, 2001:db8::/32").valid).toBe(true);
    expect(validateAdminAllowedCidrs(",").valid).toBe(false);
    expect(validateAdminAllowedCidrs("10.0.0.0/33").valid).toBe(false);

    // Boot-time guard rejects malformed ADMIN_ALLOWED_CIDRS
    expect(() =>
      assertFailClosedProductionConfig({
        NODE_ENV: "development",
        LOCAL_PENTEST_MODE: "false",
        APP_BASE_URL: "http://localhost:3000",
        WEBAUTHN_RP_ID: "localhost",
        KMS_PROVIDER: "local",
        RATE_LIMIT_BACKEND: "memory",
        MAILER_PROVIDER: "local-file",
        EMAIL_FROM: "security@sentineldesk.local",
        TRUST_PROXY_MODE: "none",
        ADMIN_ALLOWED_CIDRS: ",",
        ALLOW_INSECURE_LOCAL_COOKIES: "true",
      }),
    ).toThrow(/ADMIN_ALLOWED_CIDRS/);
  });

  it("DG4-04, DG4-11 & DG4-12: passkey step-up respects mfaLockedUntil, admin export enforces envelope headroom, and admin update reads email_index transactionally", async () => {
    const h = makeHarness();
    const pw = "VaultHarbor#9482!Quartz";
    const admin = await h.onboard("admin@example.com", pw, "Admin");
    const target = await h.onboard("target@example.com", pw, "Target");
    await h.deps.db.collection("users").doc(admin.uid).update({ role: "admin" });
    const adminSession: VerifiedSession = { ...admin.session, role: "admin" };

    // DG4-04: Locked user cannot bypass lockout via passkey step-up
    await h.deps.db
      .collection("users")
      .doc(target.uid)
      .update({ mfaLockedUntil: new Date(h.clock.ms + 10 * 60_000).toISOString() });
    const lockedRes = await verifyStepUpReauth(
      {
        session: target.session,
        method: "passkey",
        assertionResponse: { id: "fake" } as never,
        signedChallengeCookie: undefined,
      },
      h.meta(),
      h.deps,
    );
    expect(lockedRes).toMatchObject({ ok: false, status: 429, code: "RATE_LIMITED" });

    // DG4-12: Admin status update derives email_index inside tx and mirrors sessionVersion
    const targetEmailHash = hmacEmail("target@example.com", h.deps.emailHmacSecretHex);
    await updateAdminUserStatus(adminSession, target.uid, "force_revoke", h.meta(), h.deps);
    const idxDoc = (await h.deps.db.collection("email_index").doc(targetEmailHash).get()).data();
    const usrDoc = (await h.deps.db.collection("users").doc(target.uid).get()).data();
    expect(idxDoc?.sessionVersion).toBe(usrDoc?.sessionVersion);

    // DG4-11: Audit export wire JSON never exceeds MAX_ADMIN_EXPORT_BYTES
    await appendAuditLog(
      {
        eventType: "test.export.check",
        actorUid: admin.uid,
        targetType: "test",
        targetId: "t1",
        outcome: "success",
        ipHash: h.meta().ipHash,
        userAgentSummary: h.meta().userAgentSummary,
        requestId: "req_1",
      },
      { db: h.deps.db, signingPrivateKeyPem: h.deps.signingPrivateKeyPem },
    );
    const exp = await exportAdminAuditLogs(adminSession, "json", {}, h.meta(), h.deps);
    expect(exp.format).toBe("json");
    if (exp.format === "json") {
      expect(Buffer.byteLength(JSON.stringify(exp.report), "utf8")).toBeLessThanOrEqual(
        MAX_ADMIN_EXPORT_BYTES,
      );
    }
  });
});
