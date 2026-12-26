import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  confirmEmailChange,
  EMAIL_CHANGE_REVERT_TTL_MS,
  requestEmailChange,
  revertEmailChange,
} from "@/server/account/profile";
import { hmacEmail } from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { requestPasswordReset } from "@/server/auth/password-reset";
import {
  createSessionRecord,
  requireSessionCore,
  type UserDocument,
  type VerifiedSession,
} from "@/server/auth/session";
import { signupUser } from "@/server/auth/signup";
import { createApiToken, verifyBearerPat } from "@/server/domain/api-tokens";
import { dispatchOutboxEntry, type RenderedEmailMessage } from "@/server/mail/outbox";
import { hashPassword, verifyPassword } from "@/server/security/argon2";
import { classifyRouteZone } from "@/server/security/headers";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

async function setupRevertHarness() {
  const fake = new FakeFirestore();
  const db = fake.asFirestore();
  const clock = { ms: Date.UTC(2026, 11, 26, 12, 0, 0) };
  const kms = new LocalKmsProvider({
    masterKeyHex: "12".repeat(32),
    hkdfSaltHex: "23".repeat(32),
    env: { NODE_ENV: "test" },
  });
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const signingPrivateKeyPem = ec.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const jwtSecretHex = "34".repeat(32);
  const csrfSecretHex = "45".repeat(32);
  const emailHmacSecretHex = "56".repeat(32);
  const ipHmacSecretHex = "67".repeat(32);
  const uaKey = Buffer.alloc(32, 0x78);
  const refreshMacKey = Buffer.alloc(32, 0x89);
  const meta = makeTestRequestMeta({ ipHmacSecretHex, uaKey });

  const uid = "usr_victim_1";
  const oldEmail = "victim@example.com";
  const newEmail = "attacker@evil.example";
  const initialPassword = "Solar-Harbor-Original-9481!";
  const passwordHash = await hashPassword(initialPassword);

  const userDoc: UserDocument = {
    uid,
    email: oldEmail,
    passwordHash,
    passwordHistory: [passwordHash],
    defaultWorkspaceId: "ws_victim",
    displayName: "Victim Operator",
    locale: "en",
    role: "user",
    status: "active",
    sessionVersion: 1,
    emailVerified: true,
    mfaEnabled: true,
    createdAt: new Date(clock.ms - 60_000).toISOString(),
    updatedAt: new Date(clock.ms - 60_000).toISOString(),
  };
  await db.collection("users").doc(uid).set(userDoc);
  await db
    .collection("email_index")
    .doc(hmacEmail(oldEmail, emailHmacSecretHex))
    .set({
      uid,
      status: "active",
      sessionVersion: 1,
      pendingExpiresAt: null,
      updatedAt: new Date(clock.ms - 60_000).toISOString(),
    });

  const issuedTokens: Record<string, string[]> = {};
  const sentEmails: RenderedEmailMessage[] = [];
  const transport = {
    send: async (msg: RenderedEmailMessage) => {
      sentEmails.push(msg);
    },
  };

  const deps = {
    db,
    kms,
    rateLimiter: new LocalSlidingWindowRateLimiter({ now: () => clock.ms }),
    signingPrivateKeyPem,
    jwtSecretHex,
    csrfSecretHex,
    emailHmacSecretHex,
    ipHmacSecretHex,
    uaKey,
    refreshMacKey,
    appBaseUrl: "https://sentineldesk.example",
    allowLocalTurnstileBypass: true,
    constantTimeFloorMs: 0,
    now: () => clock.ms,
    onTokenIssued: (purpose: string, token: string) => {
      issuedTokens[purpose] ??= [];
      issuedTokens[purpose].push(token);
    },
  };

  const makeActiveSession = async (sessionVersion: number, email: string) => {
    const tokens = await createSessionRecord(
      {
        uid,
        role: "user",
        sessionVersion,
        uaHash: meta.uaHash,
        ipHash: meta.ipHash,
        userAgentSummary: meta.userAgentSummary,
        mfaMethod: "totp",
      },
      { db, jwtSecretHex, csrfSecretHex, refreshMacKey, now: () => clock.ms },
    );
    const verified: VerifiedSession = {
      uid,
      sid: tokens.sid,
      familyId: tokens.familyId,
      role: "user",
      email,
      displayName: "Victim Operator",
      defaultWorkspaceId: "ws_victim",
      sessionVersion,
      mfaMethod: "totp",
      stepUpAt: new Date(clock.ms).toISOString(),
      stepUpScope: "full",
      uaHash: meta.uaHash,
    };
    return { tokens, verified };
  };

  const performEmailChange = async (fromEmail: string, toEmail: string, sessionVersion: number) => {
    const { verified } = await makeActiveSession(sessionVersion, fromEmail);
    const reqRes = await requestEmailChange(
      verified,
      { newEmail: toEmail, currentPassword: initialPassword },
      meta,
      deps,
    );
    expect(reqRes.ok).toBe(true);
    const changeToken = issuedTokens.change_email?.at(-1) ?? "";
    expect(changeToken.length).toBeGreaterThanOrEqual(16);
    const confirmRes = await confirmEmailChange(
      { token: changeToken, currentPassword: initialPassword },
      meta,
      deps,
    );
    expect(confirmRes.ok).toBe(true);
    if (!confirmRes.ok) throw new Error("expected confirmEmailChange to succeed");
    for (const outboxId of confirmRes.alertOutboxIds) {
      await dispatchOutboxEntry(outboxId, {
        db,
        kms,
        transport,
        fromEmail: "security@sentineldesk.example",
        now: () => clock.ms,
      });
    }
    return {
      confirmRes,
      revertToken: issuedTokens.revert_email_change?.at(-1) ?? "",
    };
  };

  return {
    fake,
    db,
    clock,
    meta,
    deps,
    uid,
    oldEmail,
    newEmail,
    initialPassword,
    sentEmails,
    makeActiveSession,
    performEmailChange,
  };
}

describe("72h self-service email-change revert link", () => {
  it("sends a 72h revert link ONLY to the old mailbox, reserves the old email against hijacking signups, and releases it after 72h", async () => {
    const h = await setupRevertHarness();
    const { revertToken } = await h.performEmailChange(h.oldEmail, h.newEmail, 1);
    expect(revertToken.length).toBeGreaterThanOrEqual(16);

    // 1. Old email receives the revert URL; new email must NOT receive any revert URL
    const oldAlert = h.sentEmails.find((m) => m.toEmail === h.oldEmail);
    const newAlert = h.sentEmails.find((m) => m.toEmail === h.newEmail);
    expect(oldAlert?.text).toContain(
      `/en/auth/revert-email-change#token=${encodeURIComponent(revertToken)}`,
    );
    expect(newAlert).toBeDefined();
    expect(newAlert?.text).not.toContain("revert-email-change");
    expect(newAlert?.html).not.toContain("revert-email-change");

    // 2. Trap #1: Stranger trying to sign up with the old email during the 72h window is blocked
    const hijackSignup = await signupUser(
      {
        email: h.oldEmail,
        password: "Stranger-Strong-Password-2026!",
        displayName: "Squatter",
        locale: "en",
      },
      h.meta,
      h.deps,
    );
    expect(hijackSignup).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });
    expect(h.fake.store.get("users")?.size).toBe(1);

    // 3. Old reserved email cannot be used to log in or trigger password reset while reserved
    const oldLogin = await loginWithPassword(
      { email: h.oldEmail, password: h.initialPassword },
      h.meta,
      h.deps,
    );
    expect(oldLogin).toMatchObject({ ok: false, status: 401, code: "INVALID_CREDENTIALS" });
    const oldReset = await requestPasswordReset(
      { email: h.oldEmail, locale: "en" },
      h.meta,
      h.deps,
    );
    expect(oldReset).toEqual({ ok: true, code: "CHECK_YOUR_EMAIL", outboxId: null });

    // 4. After 72h expires, the revert link fails AND the old email is cleanly released for new signups
    h.clock.ms += EMAIL_CHANGE_REVERT_TTL_MS + 1_000;
    const expiredRevert = await revertEmailChange(
      { token: revertToken, newPassword: "Brand-New-Recovery-Password-2026!" },
      h.meta,
      h.deps,
    );
    expect(expiredRevert).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    const laterSignup = await signupUser(
      {
        email: h.oldEmail,
        password: "Legit-New-Owner-Password-2026!",
        displayName: "New Owner",
        locale: "en",
      },
      h.meta,
      h.deps,
    );
    expect(laterSignup.ok).toBe(true);
    if (laterSignup.ok) {
      expect(laterSignup.outboxId).toBeTruthy();
    }
  });

  it("Trap #2: reverts email (even across double-hop A->B->C), enforces a brand-new password, revokes every session & PAT, and signs audit", async () => {
    const h = await setupRevertHarness();
    const { revertToken } = await h.performEmailChange(h.oldEmail, h.newEmail, 1);

    // Attacker tries to defeat rollback by immediately hopping B -> C
    await h.performEmailChange(h.newEmail, "hop2@evil.example", 2);

    // Attacker now has an active session (sessionVersion 3) and a freshly minted PAT
    const attackerSession = await h.makeActiveSession(3, "hop2@evil.example");
    const { rawToken: attackerPat } = await createApiToken(
      {
        actor: {
          kind: "session",
          uid: h.uid,
          sid: attackerSession.verified.sid,
          workspaceId: "ws_victim",
          role: "user",
          email: "hop2@evil.example",
          displayName: "Victim Operator",
          sessionVersion: 3,
        },
        reqMeta: h.meta,
      },
      { name: "attacker-pat", scopes: ["findings:read"], expiresInDays: 365 },
      { db: h.db, rateLimiter: h.deps.rateLimiter },
    );

    // Must reject weak password and reusing the compromised password
    const weakRes = await revertEmailChange(
      { token: revertToken, newPassword: "short" },
      h.meta,
      h.deps,
    );
    expect(weakRes).toMatchObject({ ok: false, status: 400, code: "WEAK_PASSWORD" });

    const reusedRes = await revertEmailChange(
      { token: revertToken, newPassword: h.initialPassword },
      h.meta,
      h.deps,
    );
    expect(reusedRes).toEqual({ ok: false, status: 400, code: "PASSWORD_REUSED" });

    // Victim submits revert token + brand-new strong password
    const recoveryPassword = "Cobalt-Meadow-Recovered-7319!";
    const revertRes = await revertEmailChange(
      { token: revertToken, newPassword: recoveryPassword },
      h.meta,
      h.deps,
    );
    expect(revertRes.ok).toBe(true);

    // Email restored to A, password replaced, sessionVersion bumped to 4, C unlinked
    const freshUser = (await h.db.collection("users").doc(h.uid).get()).data() as UserDocument;
    expect(freshUser.email).toBe(h.oldEmail);
    expect(freshUser.sessionVersion).toBe(4);
    expect(await verifyPassword(freshUser.passwordHash, recoveryPassword)).toBe(true);
    expect(await verifyPassword(freshUser.passwordHash, h.initialPassword)).toBe(false);

    const oldIdx = await h.db
      .collection("email_index")
      .doc(hmacEmail(h.oldEmail, h.deps.emailHmacSecretHex))
      .get();
    expect(oldIdx.data()).toMatchObject({ uid: h.uid, status: "active", sessionVersion: 4 });
    const hop2Idx = await h.db
      .collection("email_index")
      .doc(hmacEmail("hop2@evil.example", h.deps.emailHmacSecretHex))
      .get();
    expect(hop2Idx.exists).toBe(false);

    // Attacker's cookie session AND PAT are both dead immediately
    await expect(
      requireSessionCore(
        { accessToken: attackerSession.tokens.accessToken, currentUaHash: h.meta.uaHash },
        { db: h.db, jwtSecretHex: h.deps.jwtSecretHex, now: () => h.clock.ms },
      ),
    ).rejects.toMatchObject({ status: 401 });
    await expect(
      verifyBearerPat(attackerPat, h.meta, { db: h.db, rateLimiter: h.deps.rateLimiter }),
    ).rejects.toMatchObject({ code: "INVALID_API_TOKEN", status: 401 });

    // Single-use token cannot be replayed
    const replay = await revertEmailChange(
      { token: revertToken, newPassword: "Another-Strong-Password-2026!" },
      h.meta,
      h.deps,
    );
    expect(replay).toEqual({ ok: false, status: 400, code: "INVALID_OR_EXPIRED_TOKEN" });

    // Signed audit event recorded
    const auditLogs = [...(h.fake.store.get("audit_logs")?.values() ?? [])];
    const revertAudit = auditLogs.find((e) => e.eventType === "auth.email.change_reverted");
    expect(revertAudit?.signature).toBeTruthy();

    // Route zone enforces no-referrer token isolation
    expect(classifyRouteZone("/en/auth/revert-email-change")).toBe("auth_token");
    expect(classifyRouteZone("/th/auth/revert-email-change")).toBe("auth_token");
  });
});
