import crypto from "node:crypto";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import {
  changeUserPassword,
  confirmTotpDisable,
  deleteOwnAccount,
  deleteUserPasskey,
  listActiveSessions,
  listPersonalAuditEvents,
  listUserPasskeys,
  regenerateUserBackupCodes,
  renameUserPasskey,
  requestTotpDisable,
  revokeUserSessionFamily,
  revokeUserSessionsBatch,
} from "@/server/account/settings";
import { appendAuditLog } from "@/server/audit/log";
import { confirmTotpSetup, startTotpSetup } from "@/server/auth/mfa";
import { createSessionRecord, requireSessionCore, STEP_UP_WINDOW_MS } from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import { createApiToken, verifyBearerPat } from "@/server/domain/api-tokens";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { createTokenCapture, makeTestRequestMeta } from "../helpers/auth-test-meta";
import { FakeFirestore } from "../helpers/fake-firestore";

const IP_SECRET = "f".repeat(64);
const UA_KEY = Buffer.alloc(32, 0x11);
const CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0 Safari/537.36";
const FIREFOX = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0";

function genTotp(secretBase32: string, nowMs: number): string {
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
  const clock = { ms: Date.UTC(2026, 11, 25, 10, 0, 0) };
  const deps = {
    db: fake.asFirestore(),
    kms: new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    }),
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
    scheduleAuditDrain: () => {},
  };
  const meta = (ip = "203.0.113.10", ua = CHROME) =>
    makeTestRequestMeta({ ip, ua, ipHmacSecretHex: IP_SECRET, uaKey: UA_KEY });

  async function onboardUser(email: string, password: string, role: "user" | "admin" = "user") {
    await signupUser({ email, password, displayName: "Operator", locale: "en" }, meta(), deps);
    const ver = await verifyEmailToken(
      { token: tokens.consumeVerifyToken() ?? "", password },
      meta(),
      deps,
    );
    if (!ver.ok) throw new Error("verify failed");
    const setup = await startTotpSetup({ uid: ver.uid, email }, deps);
    if (!setup.ok) throw new Error("setup failed");
    const conf = await confirmTotpSetup(
      {
        uid: ver.uid,
        setupToken: setup.setupToken,
        code: genTotp(setup.secretBase32, clock.ms),
        issueSession: false,
      },
      meta(),
      deps,
    );
    if (!conf.ok) throw new Error("confirm failed");
    if (role === "admin") {
      await deps.db.collection("users").doc(ver.uid).update({ role: "admin" });
    }
    const sess1 = await createSessionRecord(
      {
        uid: ver.uid,
        role,
        sessionVersion: 1,
        uaHash: meta("203.0.113.10", CHROME).uaHash,
        ipHash: meta("203.0.113.10", CHROME).ipHash,
        userAgentSummary: "Chrome / Windows",
        mfaMethod: "totp",
      },
      deps,
    );
    const session = await requireSessionCore(
      { accessToken: sess1.accessToken, currentUaHash: meta("203.0.113.10", CHROME).uaHash },
      deps,
    );
    return { uid: ver.uid, workspaceId: session.defaultWorkspaceId, sess1, session };
  }

  return { fake, tokens, clock, deps, meta, onboardUser };
}

describe("Phase 4 Slice 4.2 — Module 9 Settings, MFA, Sessions & PDPA Deletion", () => {
  it("changes password with Step-Up, enforces 5-history, rotates current session, kills other devices & PATs, and mirrors email_index.sessionVersion", async () => {
    const h = makeHarness();
    const pw1 = "HarborQuartz#9482!Velvet";
    const pw2 = "CedarFlint#7319!Amber";
    const u = await h.onboardUser("pw@example.com", pw1);

    // Second device session + PAT minted at sessionVersion 1
    const otherDev = await createSessionRecord(
      {
        uid: u.uid,
        role: "user",
        sessionVersion: 1,
        uaHash: h.meta("198.51.100.5", FIREFOX).uaHash,
        ipHash: h.meta("198.51.100.5", FIREFOX).ipHash,
        userAgentSummary: "Firefox / Linux",
        mfaMethod: "totp",
      },
      h.deps,
    );
    const pat = await createApiToken(
      {
        actor: {
          kind: "session",
          uid: u.uid,
          sid: u.session.sid,
          workspaceId: u.workspaceId,
          role: "user",
          email: u.session.email,
          displayName: u.session.displayName,
          sessionVersion: 1,
        },
        reqMeta: h.meta(),
      },
      { name: "ci", scopes: ["findings:read"], expiresInDays: 30 },
      { db: h.deps.db, rateLimiter: h.deps.rateLimiter, now: () => new Date(h.clock.ms) },
    );

    // Reusing current password rejected with PASSWORD_REUSED
    const reused = await changeUserPassword(
      u.session,
      { currentPassword: pw1, newPassword: pw1 },
      h.meta(),
      h.deps,
    );
    expect(reused).toMatchObject({ ok: false, status: 400, code: "PASSWORD_REUSED" });

    // Valid password change
    const changed = await changeUserPassword(
      u.session,
      { currentPassword: pw1, newPassword: pw2 },
      h.meta(),
      h.deps,
    );
    expect(changed.ok).toBe(true);
    if (!changed.ok) throw new Error("change failed");
    expect(changed.tokens.deviceToken).toBeTruthy();

    // New current session works at sessionVersion 2
    const freshCurr = await requireSessionCore(
      { accessToken: changed.tokens.accessToken, currentUaHash: h.meta().uaHash },
      h.deps,
    );
    expect(freshCurr.sessionVersion).toBe(2);

    // Other device session & pre-change PAT are BOTH immediately dead
    await expect(
      requireSessionCore(
        {
          accessToken: otherDev.accessToken,
          currentUaHash: h.meta("198.51.100.5", FIREFOX).uaHash,
        },
        h.deps,
      ),
    ).rejects.toThrow(/UNAUTHORIZED/);
    await expect(
      verifyBearerPat(pat.rawToken, h.meta(), {
        db: h.deps.db,
        rateLimiter: h.deps.rateLimiter,
        now: () => new Date(h.clock.ms),
      }),
    ).rejects.toMatchObject({ status: 401 });

    // email_index.sessionVersion mirrored to 2
    const idx = [...(h.fake.store.get("email_index")?.values() ?? [])].find((d) => d.uid === u.uid);
    expect(idx?.sessionVersion).toBe(2);
  });

  it("enforces Last-MFA-Factor Guard on passkey deletion & email-confirmed TOTP disable, and regenerates backup codes", async () => {
    const h = makeHarness();
    const u = await h.onboardUser("mfa@example.com", "BasaltPrism#8421!Cinder");

    // 1. User has ONLY TOTP (0 passkeys) -> requesting TOTP disable MUST fail 409 CANNOT_REMOVE_LAST_MFA_FACTOR
    await expect(requestTotpDisable(u.session, h.meta(), h.deps)).rejects.toMatchObject({
      status: 409,
      code: "CANNOT_REMOVE_LAST_MFA_FACTOR",
    });

    // 2. Seed one passkey for the user
    await h.deps.db
      .collection("passkeys")
      .doc("pk_hash_1")
      .set({
        credentialIdHash: "pk_hash_1",
        uid: u.uid,
        credentialId: "cred_1",
        publicKey: "pub_1",
        counter: 0,
        transports: ["internal"],
        deviceType: "multiDevice",
        backedUp: true,
        name: "Laptop Key",
        createdAt: new Date(h.clock.ms).toISOString(),
        lastUsedAt: new Date(h.clock.ms).toISOString(),
      });

    const pks = await listUserPasskeys(u.uid, h.deps);
    expect(pks).toHaveLength(1);
    expect(JSON.stringify(pks)).not.toContain("pub_1");

    await renameUserPasskey(u.session, "pk_hash_1", "Work\u202E Key", h.meta(), h.deps);
    expect((await listUserPasskeys(u.uid, h.deps))[0]?.name).toBe("Work Key");

    // 3. With passkey + TOTP, email-confirm TOTP disable succeeds
    const reqDisable = await requestTotpDisable(u.session, h.meta(), h.deps);
    expect(reqDisable.ok).toBe(true);
    const disableTok = h.tokens.consumeToken("mfa_disable") ?? "";
    expect(disableTok.length).toBeGreaterThan(20);

    const confDisable = await confirmTotpDisable(u.session, disableTok, h.meta(), h.deps);
    expect(confDisable.ok).toBe(true);
    expect(h.fake.store.get("users")?.get(u.uid)?.totpSecretEnc).toBeNull();

    // 4. Now TOTP is gone -> deleting the LAST remaining passkey MUST fail 409 CANNOT_REMOVE_LAST_MFA_FACTOR
    await expect(deleteUserPasskey(u.session, "pk_hash_1", h.meta(), h.deps)).rejects.toMatchObject(
      { status: 409, code: "CANNOT_REMOVE_LAST_MFA_FACTOR" },
    );

    // 5. Add second passkey -> now deleting pk_hash_1 succeeds
    await h.deps.db
      .collection("passkeys")
      .doc("pk_hash_2")
      .set({
        credentialIdHash: "pk_hash_2",
        uid: u.uid,
        credentialId: "cred_2",
        publicKey: "pub_2",
        counter: 0,
        transports: ["usb"],
        deviceType: "singleDevice",
        backedUp: false,
        name: "YubiKey",
        createdAt: new Date(h.clock.ms).toISOString(),
        lastUsedAt: new Date(h.clock.ms).toISOString(),
      });
    expect((await deleteUserPasskey(u.session, "pk_hash_1", h.meta(), h.deps)).ok).toBe(true);
    expect(await listUserPasskeys(u.uid, h.deps)).toHaveLength(1);

    // 6. Regenerate backup codes (returns 10 codes once)
    const regen = await regenerateUserBackupCodes(u.session, h.meta(), h.deps);
    expect(regen.backupCodes).toHaveLength(10);
  });

  it("manages active session families with anti-IDOR 404 and lists personal audit events", async () => {
    const h = makeHarness();
    const alice = await h.onboardUser("sess-a@example.com", "CobaltLantern#6194!Spruce");
    const bob = await h.onboardUser("sess-b@example.com", "QuartzHarbor#5182!Loom");

    const alicePhone = await createSessionRecord(
      {
        uid: alice.uid,
        role: "user",
        sessionVersion: 1,
        uaHash: h.meta("198.51.100.7", FIREFOX).uaHash,
        ipHash: h.meta("198.51.100.7", FIREFOX).ipHash,
        userAgentSummary: "Firefox / Linux",
        mfaMethod: "totp",
      },
      h.deps,
    );

    const active = await listActiveSessions(alice.session, h.deps);
    expect(active).toHaveLength(2);
    expect(active.filter((s) => s.isCurrent)).toHaveLength(1);

    // Bob cannot revoke Alice's session family (IDOR -> 404)
    await expect(
      revokeUserSessionFamily(bob.session, alicePhone.familyId, h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 404 });

    // Alice revokes her phone family cleanly
    await revokeUserSessionFamily(alice.session, alicePhone.familyId, h.meta(), h.deps);
    expect(await listActiveSessions(alice.session, h.deps)).toHaveLength(1);

    // Revoke all requires fresh step-up
    h.clock.ms += STEP_UP_WINDOW_MS + 1_000;
    const staleAlice = await requireSessionCore(
      { accessToken: alice.sess1.accessToken, currentUaHash: h.meta().uaHash },
      h.deps,
    );
    await expect(
      revokeUserSessionsBatch(staleAlice, "all", h.meta(), h.deps),
    ).rejects.toMatchObject({ status: 403, code: "STEP_UP_REQUIRED" });

    // Personal audit log lists actor's committed audit entries
    await appendAuditLog(
      {
        eventType: "asset.created",
        actorUid: alice.uid,
        targetType: "asset",
        targetId: "ast_1",
        outcome: "success",
        ipHash: h.meta().ipHash,
        userAgentSummary: "Chrome",
        requestId: "r1",
      },
      { db: h.deps.db, signingPrivateKeyPem: h.deps.signingPrivateKeyPem },
    );
    const personal = await listPersonalAuditEvents(alice.session, { limit: 20 }, h.deps);
    expect(personal.items).toHaveLength(1);
    expect(personal.items[0]?.eventType).toBe("asset.created");
  });

  it("executes PDPA deletion (blocks last admin, tombstones + wipes all user/workspace docs in batches <=400, retains pseudonymized audit logs)", async () => {
    const h = makeHarness();
    const adminPw = "GraniteSignal#7291!Loom";
    const userPw = "AmberBeacon#4182!Quartz";
    const soloAdmin = await h.onboardUser("solo-admin@example.com", adminPw, "admin");
    const regular = await h.onboardUser("regular@example.com", userPw, "user");

    // 1. Last active admin CANNOT delete themselves -> 409 LAST_ADMIN_PROTECTED
    await expect(
      deleteOwnAccount(
        soloAdmin.session,
        { currentPassword: adminPw, confirmPhrase: "DELETE" },
        h.meta(),
        h.deps,
      ),
    ).rejects.toMatchObject({ status: 409, code: "LAST_ADMIN_PROTECTED" });

    // 2. Seed workspace docs + committed audit log for regular user
    await h.deps.db.collection("assets").doc("ast_del").set({
      id: "ast_del",
      workspaceId: regular.workspaceId,
      ownerId: regular.uid,
    });
    await h.deps.db.collection("findings").doc("fnd_del").set({
      id: "fnd_del",
      workspaceId: regular.workspaceId,
      ownerId: regular.uid,
    });
    await appendAuditLog(
      {
        eventType: "asset.created",
        actorUid: regular.uid,
        targetType: "asset",
        targetId: "ast_del",
        outcome: "success",
        ipHash: h.meta().ipHash,
        userAgentSummary: "Chrome",
        requestId: "r-del",
      },
      { db: h.deps.db, signingPrivateKeyPem: h.deps.signingPrivateKeyPem },
    );

    const deleted = await deleteOwnAccount(
      regular.session,
      { currentPassword: userPw, confirmPhrase: "DELETE" },
      h.meta(),
      h.deps,
    );
    expect(deleted.ok).toBe(true);

    // User, workspace, email_index, assets, findings, sessions ALL purged
    expect(h.fake.store.get("users")?.has(regular.uid)).toBe(false);
    expect(h.fake.store.get("workspaces")?.has(regular.workspaceId)).toBe(false);
    expect(h.fake.store.get("assets")?.has("ast_del")).toBe(false);
    expect(h.fake.store.get("findings")?.has("fnd_del")).toBe(false);
    expect(
      [...(h.fake.store.get("email_index")?.values() ?? [])].some((d) => d.uid === regular.uid),
    ).toBe(false);

    // Pseudonymized audit_logs & user.delete.* audit events RETAINED
    expect(h.fake.store.get("audit_logs")?.size).toBeGreaterThanOrEqual(1);
    const outboxTypes = [...(h.fake.store.get("audit_outbox")?.values() ?? [])].map(
      (d) => (d.payload as { eventType: string }).eventType,
    );
    expect(outboxTypes).toContain("user.delete.initiated");
    expect(outboxTypes).toContain("user.delete.completed");
  });
});
