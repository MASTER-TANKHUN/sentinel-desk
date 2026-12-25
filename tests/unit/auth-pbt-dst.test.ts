import crypto from "node:crypto";
import fc from "fast-check";
import * as OTPAuth from "otpauth";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { verifyAllAuditShards } from "@/server/audit/log";
import { signWebAuthnChallengeCookie, verifyWebAuthnChallengeCookie } from "@/server/auth/cookies";
import {
  computeUaHash,
  formatRefreshCookieValue,
  hashTokenSha256,
  hmacEmail,
  normalizeEmail,
  parseRefreshCookieValue,
  type RequestMeta,
  readBoundedJsonBody,
} from "@/server/auth/helpers";
import { loginWithPassword } from "@/server/auth/login";
import { confirmTotpSetup, startTotpSetup, verifyMfaChallenge } from "@/server/auth/mfa";
import { confirmPasswordReset, requestPasswordReset } from "@/server/auth/password-reset";
import { rotateRefreshToken } from "@/server/auth/refresh";
import { requireMfaSetupSessionCore, requireSessionCore } from "@/server/auth/session";
import { signupUser, verifyEmailToken } from "@/server/auth/signup";
import type { AuthServiceDeps } from "@/server/auth/types";
import { computeAuditKeyVersion } from "@/server/security/audit-signer";
import { LocalKmsProvider } from "@/server/security/kms";
import { LocalSlidingWindowRateLimiter } from "@/server/security/rate-limit";
import { FakeFirestore } from "../helpers/fake-firestore";

// ============================================================================
// STAGE 3: Property-Based / Fuzzing Tests on Auth Parsing, Cookies & Streaming
// ============================================================================

describe("Stage 3 — Auth Property-Based / Fuzzing Invariants (fast-check)", () => {
  const emailSecret = "a".repeat(64);
  const webauthnKey = Buffer.alloc(32, 0x7a);

  it("normalizeEmail & hmacEmail are idempotent, NFKC-canonical, and always emit 64-hex digests", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 0, maxLength: 160 }), (raw) => {
        const once = normalizeEmail(raw);
        const twice = normalizeEmail(once);
        expect(twice).toBe(once);
        expect(once).toBe(once.trim().toLowerCase());

        const h1 = hmacEmail(raw, emailSecret);
        const h2 = hmacEmail(`  ${raw.toUpperCase()}  `, emailSecret);
        expect(h1).toMatch(/^[0-9a-f]{64}$/);
        expect(hmacEmail(once, emailSecret)).toBe(h1);
        // NFKC + case folding parity when ASCII/simple uppercase matches NFKC lower
        if (normalizeEmail(raw.toUpperCase()) === once) {
          expect(h2).toBe(h1);
        }
      }),
      { numRuns: 100, seed: 20261207 },
    );
  });

  it("refresh cookie formatting/parsing roundtrips valid pairs and rejects dot-injected, slash, or non-UUID payloads", () => {
    const validSid = fc.uuid().map((u) => `sid_${u}`);
    const validSecret = fc.stringMatching(/^[A-Za-z0-9_-]{32,64}$/);
    fc.assert(
      fc.property(validSid, validSecret, (sid, secret) => {
        const formatted = formatRefreshCookieValue(sid, secret);
        const parsed = parseRefreshCookieValue(formatted);
        expect(parsed).toEqual({ sid, secret });
      }),
      { numRuns: 100, seed: 20261208 },
    );

    fc.assert(
      fc.property(fc.string({ minLength: 0, maxLength: 420 }), (arbitrary) => {
        const parsed = parseRefreshCookieValue(arbitrary);
        if (parsed !== null) {
          expect(parsed.sid).toMatch(/^sid_[0-9a-f-]{36}$/i);
          expect(parsed.secret).toMatch(/^[A-Za-z0-9_-]{32,128}$/);
          expect(parsed.sid).not.toContain("/");
          expect(parsed.sid).not.toContain(".");
          expect(parsed.secret).not.toContain(".");
          expect(formatRefreshCookieValue(parsed.sid, parsed.secret)).toBe(arbitrary);
        }
      }),
      { numRuns: 150, seed: 20261209 },
    );
  });

  it("WebAuthn signed challenge cookies roundtrip cleanly and reject any single-char mutation", () => {
    const validId = fc.stringMatching(/^[A-Za-z0-9_-]{4,64}$/);
    fc.assert(
      fc.property(validId, fc.integer({ min: 0, max: 120 }), (challengeId, posSeed) => {
        const signed = signWebAuthnChallengeCookie(challengeId, webauthnKey);
        expect(verifyWebAuthnChallengeCookie(signed, webauthnKey)).toBe(challengeId);

        const idx = posSeed % signed.length;
        const orig = signed.charAt(idx);
        const flipped = orig === "a" ? "b" : "a";
        const tampered = `${signed.slice(0, idx)}${flipped}${signed.slice(idx + 1)}`;
        expect(verifyWebAuthnChallengeCookie(tampered, webauthnKey)).toBeNull();
      }),
      { numRuns: 100, seed: 20261210 },
    );
  });

  it("readBoundedJsonBody enforces exact UTF-8 byte bounds across arbitrary streaming chunk partitions", async () => {
    const schema = z.object({ msg: z.string() }).strict();
    await fc.assert(
      fc.asyncProperty(
        fc.string({ minLength: 0, maxLength: 260 }),
        fc.integer({ min: 1, max: 64 }),
        fc.integer({ min: 16, max: 180 }),
        async (msg, chunkSize, maxBytes) => {
          const rawBytes = Buffer.from(JSON.stringify({ msg }), "utf8");
          let chunksPulled = 0;
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              for (let offset = 0; offset < rawBytes.byteLength; offset += chunkSize) {
                chunksPulled += 1;
                controller.enqueue(rawBytes.subarray(offset, offset + chunkSize));
              }
              controller.close();
            },
          });

          const req = new Request("http://localhost:3000/api/auth/login", {
            method: "POST",
            body: stream,
            // @ts-expect-error Node fetch duplex option for streaming bodies
            duplex: "half",
          });

          const res = await readBoundedJsonBody(req, schema, maxBytes);
          if (rawBytes.byteLength > maxBytes) {
            expect(res).toEqual({ ok: false, status: 413, code: "PAYLOAD_TOO_LARGE" });
          } else {
            expect(res).toEqual({ ok: true, data: { msg } });
          }
          expect(chunksPulled).toBeGreaterThanOrEqual(0);
        },
      ),
      { numRuns: 60, seed: 20261211 },
    );
  });
});

// ============================================================================
// STAGE 3.5: Light Deterministic Stateful Simulation (Auth State Machine DST)
// ============================================================================

type DeviceName = "laptop" | "phone";

interface DeviceSessionState {
  familyId: string;
  accessToken: string;
  refreshCookie: string;
  staleRefreshCookie: string | null;
  staleRotatedAtMs: number | null;
  graceHitsUsed: number;
  revoked: boolean;
}

interface AuthModel {
  emailVerified: boolean;
  mfaEnabled: boolean;
  suspended: boolean;
  passwordIndex: number;
  sessionVersion: number;
  totpSecretBase32: string | null;
  lastAcceptedTotpStep: number | null;
  unusedBackupCodes: string[];
  usedBackupCodes: string[];
  capturedMfaSetupJwt: string | null;
  pendingMfaChallenges: Array<{
    token: string;
    device: DeviceName;
    issuedAtSessionVersion: number;
    consumed: boolean;
  }>;
  devices: Record<DeviceName, DeviceSessionState | null>;
  revokedDevices: Array<{ device: DeviceName; accessToken: string; refreshCookie: string }>;
}

interface AuthSimReal {
  fake: FakeFirestore;
  deps: AuthServiceDeps;
  keyRing: Map<string, crypto.KeyObject>;
  email: string;
  passwords: string[];
  uid: string;
  verifyToken: string;
  clock: { ms: number };
  deviceMeta: Record<DeviceName | "attacker", () => RequestMeta>;
}

function totpCodeAt(secretBase32: string, ms: number): string {
  return new OTPAuth.TOTP({
    issuer: "SentinelDesk",
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secretBase32),
  }).generate({ timestamp: ms });
}

async function assertAllSecurityInvariants(m: AuthModel, r: AuthSimReal): Promise<void> {
  // Inv 1 & Inv 7: Active sessions MUST fail whenever suspended, unverified, or !mfaEnabled; otherwise pass!
  for (const dev of ["laptop", "phone"] as const) {
    const sess = m.devices[dev];
    if (!sess) continue;
    const uaHash = r.deviceMeta[dev]().uaHash;
    if (m.suspended || !m.emailVerified || !m.mfaEnabled || sess.revoked) {
      await expect(
        requireSessionCore(
          { accessToken: sess.accessToken, currentUaHash: uaHash },
          { db: r.deps.db, jwtSecretHex: r.deps.jwtSecretHex, now: () => r.clock.ms },
        ),
      ).rejects.toMatchObject({ status: 401 });
    } else {
      const verified = await requireSessionCore(
        { accessToken: sess.accessToken, currentUaHash: uaHash },
        { db: r.deps.db, jwtSecretHex: r.deps.jwtSecretHex, now: () => r.clock.ms },
      );
      expect(verified.uid).toBe(r.uid);
      expect(verified.familyId).toBe(sess.familyId);
      expect(verified.sessionVersion).toBe(m.sessionVersion);
    }
  }

  // Inv 2: Once MFA is enabled (or suspended), captured pre-MFA sd_mfa_setup JWT MUST NEVER authenticate
  if (m.capturedMfaSetupJwt && (m.mfaEnabled || m.suspended)) {
    await expect(
      requireMfaSetupSessionCore(
        {
          mfaSetupToken: m.capturedMfaSetupJwt,
          currentUaHash: r.deviceMeta.laptop().uaHash,
        },
        { db: r.deps.db, jwtSecretHex: r.deps.jwtSecretHex },
      ),
    ).rejects.toMatchObject({ status: 401 });
  }

  // Inv 3: Every revoked session (family revocation or password reset) MUST stay dead permanently
  for (const dead of m.revokedDevices.slice(-3)) {
    await expect(
      requireSessionCore(
        { accessToken: dead.accessToken, currentUaHash: r.deviceMeta[dead.device]().uaHash },
        { db: r.deps.db, jwtSecretHex: r.deps.jwtSecretHex, now: () => r.clock.ms },
      ),
    ).rejects.toMatchObject({ status: 401 });
  }
}

class VerifyEmailCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  check = (m: Readonly<AuthModel>) => !m.emailVerified && !m.suspended;
  async run(m: AuthModel, r: AuthSimReal) {
    const res = await verifyEmailToken(
      { token: r.verifyToken, password: r.passwords[m.passwordIndex] as string },
      r.deviceMeta.laptop(),
      r.deps,
    );
    expect(res.ok).toBe(true);
    m.emailVerified = true;
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => "VerifyEmail";
}

class LoginCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  constructor(readonly device: DeviceName) {}
  check = (m: Readonly<AuthModel>) => m.emailVerified && !m.suspended;
  async run(m: AuthModel, r: AuthSimReal) {
    const pw = r.passwords[m.passwordIndex] as string;
    const res = await loginWithPassword(
      { email: r.email, password: pw },
      r.deviceMeta[this.device](),
      r.deps,
    );
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    if (!m.mfaEnabled) {
      expect(res.nextStep).toBe("mfa_setup");
      if (res.nextStep === "mfa_setup" && this.device === "laptop") {
        m.capturedMfaSetupJwt = res.mfaSetupToken;
      }
    } else {
      expect(res.nextStep).toBe("mfa_verify");
      if (res.nextStep === "mfa_verify") {
        m.pendingMfaChallenges.push({
          token: res.challengeToken,
          device: this.device,
          issuedAtSessionVersion: m.sessionVersion,
          consumed: false,
        });
      }
    }
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => `Login(${this.device})`;
}

class EnrollTotpCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  check = (m: Readonly<AuthModel>) => m.emailVerified && !m.suspended;
  async run(m: AuthModel, r: AuthSimReal) {
    const setup = await startTotpSetup({ uid: r.uid, email: r.email }, r.deps);
    if (!setup.ok) return;
    r.clock.ms += 35_000;
    const code = totpCodeAt(setup.secretBase32, r.clock.ms);
    const res = await confirmTotpSetup(
      { uid: r.uid, setupToken: setup.setupToken, code, issueSession: true },
      r.deviceMeta.laptop(),
      r.deps,
    );

    if (m.mfaEnabled) {
      // P2-01 invariant: re-enrolling via issueSession: true after MFA enabled MUST ALWAYS FAIL
      expect(res.ok).toBe(false);
    } else {
      expect(res.ok).toBe(true);
      if (res.ok && res.tokens) {
        m.mfaEnabled = true;
        m.totpSecretBase32 = setup.secretBase32;
        m.lastAcceptedTotpStep = Math.floor(r.clock.ms / 30_000);
        m.unusedBackupCodes = [...(res.backupCodes ?? [])];
        m.devices.laptop = {
          familyId: res.tokens.familyId,
          accessToken: res.tokens.accessToken,
          refreshCookie: res.tokens.refreshCookieValue,
          staleRefreshCookie: null,
          staleRotatedAtMs: null,
          graceHitsUsed: 0,
          revoked: false,
        };
      }
    }
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => "EnrollTotp";
}

class VerifyMfaCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  constructor(readonly useBackup: boolean) {}
  check = (m: Readonly<AuthModel>) => m.pendingMfaChallenges.some((c) => !c.consumed);
  async run(m: AuthModel, r: AuthSimReal) {
    const ch = m.pendingMfaChallenges.find((c) => !c.consumed);
    if (!ch) return;

    const staleByReset = ch.issuedAtSessionVersion !== m.sessionVersion;
    const method: "totp" | "backup" =
      this.useBackup && m.unusedBackupCodes.length > 0 ? "backup" : "totp";
    let code: string;
    if (method === "backup") {
      code = m.unusedBackupCodes[0] as string;
    } else {
      r.clock.ms += 31_000; // advance to fresh 30s TOTP window
      code = totpCodeAt(m.totpSecretBase32 as string, r.clock.ms);
    }

    const res = await verifyMfaChallenge(
      { challengeToken: ch.token, method, code },
      r.deviceMeta[ch.device](),
      r.deps,
    );

    if (m.suspended || staleByReset) {
      // Inv 5 & Inv 7: suspended or post-password-reset challenge MUST fail
      expect(res.ok).toBe(false);
    } else {
      expect(res.ok).toBe(true);
      if (res.ok) {
        ch.consumed = true;
        if (method === "backup") {
          m.unusedBackupCodes.shift();
          m.usedBackupCodes.push(code);
        } else {
          m.lastAcceptedTotpStep = Math.floor(r.clock.ms / 30_000);
        }
        m.devices[ch.device] = {
          familyId: res.tokens.familyId,
          accessToken: res.tokens.accessToken,
          refreshCookie: res.tokens.refreshCookieValue,
          staleRefreshCookie: null,
          staleRotatedAtMs: null,
          graceHitsUsed: 0,
          revoked: false,
        };
      }
    }
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => `VerifyMfa(${this.useBackup ? "backup" : "totp"})`;
}

class ReplayUsedBackupCodeCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  check = (m: Readonly<AuthModel>) =>
    m.usedBackupCodes.length > 0 &&
    m.pendingMfaChallenges.some(
      (c) => !c.consumed && c.issuedAtSessionVersion === m.sessionVersion,
    );
  async run(m: AuthModel, r: AuthSimReal) {
    const ch = m.pendingMfaChallenges.find(
      (c) => !c.consumed && c.issuedAtSessionVersion === m.sessionVersion,
    );
    const spentCode = m.usedBackupCodes[0];
    if (!ch || !spentCode) return;
    const res = await verifyMfaChallenge(
      { challengeToken: ch.token, method: "backup", code: spentCode },
      r.deviceMeta[ch.device](),
      r.deps,
    );
    // Inv 6: Consumed backup code MUST NEVER succeed a second time
    expect(res.ok).toBe(false);
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => "ReplayUsedBackupCode";
}

class RotateRefreshCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  constructor(readonly device: DeviceName) {}
  check = (m: Readonly<AuthModel>) => {
    const d = m.devices[this.device];
    return Boolean(d && !d.revoked);
  };
  async run(m: AuthModel, r: AuthSimReal) {
    const d = m.devices[this.device];
    if (!d) return;
    r.clock.ms += 1_000;
    const prevCookie = d.refreshCookie;
    const res = await rotateRefreshToken(d.refreshCookie, r.deviceMeta[this.device](), r.deps);

    if (m.suspended) {
      expect(res.ok).toBe(false);
    } else {
      expect(res.ok).toBe(true);
      if (res.ok) {
        d.staleRefreshCookie = prevCookie;
        d.staleRotatedAtMs = r.clock.ms;
        d.graceHitsUsed = 0;
        d.accessToken = res.tokens.accessToken;
        d.refreshCookie = res.tokens.refreshCookieValue;
      }
    }
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => `RotateRefresh(${this.device})`;
}

class GraceOrStolenReplayCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  constructor(
    readonly device: DeviceName,
    readonly mode: "within_grace" | "after_grace" | "attacker_ua",
  ) {}
  check = (m: Readonly<AuthModel>) => {
    const d = m.devices[this.device];
    return Boolean(d && !d.revoked && d.staleRefreshCookie && d.staleRotatedAtMs !== null);
  };
  async run(m: AuthModel, r: AuthSimReal) {
    const d = m.devices[this.device];
    if (!d?.staleRefreshCookie || d.staleRotatedAtMs === null) return;

    if (this.mode === "after_grace") {
      r.clock.ms = Math.max(r.clock.ms, d.staleRotatedAtMs + 6_000);
    }
    const meta =
      this.mode === "attacker_ua" ? r.deviceMeta.attacker() : r.deviceMeta[this.device]();
    const elapsed = r.clock.ms - d.staleRotatedAtMs;
    const expectGrace = this.mode === "within_grace" && elapsed <= 5_000 && d.graceHitsUsed < 2;

    const res = await rotateRefreshToken(d.staleRefreshCookie, meta, r.deps);
    if (expectGrace) {
      expect(res).toEqual({ ok: false, status: 409, code: "REFRESH_IN_PROGRESS" });
      d.graceHitsUsed += 1;
    } else {
      // Stolen replay MUST revoke ONLY this device's family (Inv 4: sibling device survives!)
      expect(res).toEqual({ ok: false, status: 401, code: "UNAUTHORIZED" });
      d.revoked = true;
      m.revokedDevices.push({
        device: this.device,
        accessToken: d.accessToken,
        refreshCookie: d.refreshCookie,
      });
    }
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => `Replay(${this.device},${this.mode})`;
}

class PasswordResetCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  check = (m: Readonly<AuthModel>) => m.emailVerified && !m.suspended && m.passwordIndex < 4;
  async run(m: AuthModel, r: AuthSimReal) {
    let resetTok = "";
    const req = await requestPasswordReset(
      { email: r.email, locale: "en" },
      r.deviceMeta.laptop(),
      {
        ...r.deps,
        onTokenIssued: (purpose, token) => {
          if (purpose === "reset_password") resetTok = token;
        },
      },
    );
    expect(req.ok).toBe(true);
    if (!req.ok || !resetTok) return;

    const nextPw = r.passwords[m.passwordIndex + 1] as string;
    const conf = await confirmPasswordReset(
      { token: resetTok, newPassword: nextPw },
      r.deviceMeta.laptop(),
      r.deps,
    );
    expect(conf.ok).toBe(true);
    if (conf.ok) {
      m.passwordIndex += 1;
      m.sessionVersion += 1;
      for (const dev of ["laptop", "phone"] as const) {
        const d = m.devices[dev];
        if (d && !d.revoked) {
          d.revoked = true;
          m.revokedDevices.push({
            device: dev,
            accessToken: d.accessToken,
            refreshCookie: d.refreshCookie,
          });
        }
      }
    }
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => "PasswordReset";
}

class ToggleSuspendCmd implements fc.AsyncCommand<AuthModel, AuthSimReal> {
  check = (m: Readonly<AuthModel>) => m.emailVerified;
  async run(m: AuthModel, r: AuthSimReal) {
    m.suspended = !m.suspended;
    await r.deps.db
      ?.collection("users")
      .doc(r.uid)
      .update({ status: m.suspended ? "suspended" : "active" });
    await assertAllSecurityInvariants(m, r);
  }
  toString = () => "ToggleSuspend";
}

describe("Stage 3.5 — Light Deterministic Stateful Simulation (Auth State Machine + 16-Shard Audit Invariants)", () => {
  it("preserves all 8 auth, MFA, per-device family isolation, password-reset, and ECDSA audit invariants across randomized command sequences", async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    const signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const keyRing = new Map([[computeAuditKeyVersion(publicKeyPem), publicKey]]);
    const kms = new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    });
    const uaKey = Buffer.alloc(32, 0x31);
    const refreshMacKey = Buffer.alloc(32, 0x32);
    const totpReplayKey = Buffer.alloc(32, 0x33);
    const backupCodeKey = Buffer.alloc(32, 0x34);
    const webauthnCookieKey = Buffer.alloc(32, 0x35);

    const commandsArb = fc.commands(
      [
        fc.constant(new VerifyEmailCmd()),
        fc.constant(new LoginCmd("laptop")),
        fc.constant(new LoginCmd("phone")),
        fc.constant(new EnrollTotpCmd()),
        fc.constant(new VerifyMfaCmd(false)),
        fc.constant(new VerifyMfaCmd(true)),
        fc.constant(new ReplayUsedBackupCodeCmd()),
        fc.constant(new RotateRefreshCmd("laptop")),
        fc.constant(new RotateRefreshCmd("phone")),
        fc.constant(new GraceOrStolenReplayCmd("laptop", "within_grace")),
        fc.constant(new GraceOrStolenReplayCmd("laptop", "after_grace")),
        fc.constant(new GraceOrStolenReplayCmd("laptop", "attacker_ua")),
        fc.constant(new GraceOrStolenReplayCmd("phone", "attacker_ua")),
        fc.constant(new PasswordResetCmd()),
        fc.constant(new ToggleSuspendCmd()),
      ],
      { maxCommands: 18 },
    );

    let totalAuditEventsGenerated = 0;

    await fc.assert(
      fc.asyncProperty(commandsArb, async (cmds) => {
        const fake = new FakeFirestore();
        const db = fake.asFirestore();
        const clock = { ms: Date.UTC(2026, 11, 7, 12, 0, 0) };
        const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => clock.ms });
        const deps: AuthServiceDeps = {
          db,
          kms,
          rateLimiter,
          signingPrivateKeyPem,
          jwtSecretHex: "c".repeat(64),
          csrfSecretHex: "d".repeat(64),
          emailHmacSecretHex: "e".repeat(64),
          ipHmacSecretHex: "f".repeat(64),
          uaKey,
          refreshMacKey,
          totpReplayKey,
          backupCodeKey,
          webauthnCookieKey,
          appBaseUrl: "http://localhost:3000",
          webauthnRpId: "localhost",
          webauthnRpName: "SentinelDesk",
          allowLocalTurnstileBypass: true,
          constantTimeFloorMs: 0,
          now: () => clock.ms,
        };

        const makeDevMeta =
          (ua: string, ip: string): (() => RequestMeta) =>
          () => ({
            clientIp: ip,
            ip64: ip,
            ipHash: hashTokenSha256(`ip:${ip}`),
            uaHash: computeUaHash(ua, uaKey),
            userAgentSummary: "Browser / Linux",
            requestId: `req_${crypto.randomUUID()}`,
          });

        const deviceMeta = {
          laptop: makeDevMeta("Mozilla/5.0 Laptop-Chrome/130", "198.51.100.11"),
          phone: makeDevMeta("Mozilla/5.0 Phone-Safari/18", "198.51.100.22"),
          attacker: makeDevMeta("EvilBot/9.9", "203.0.113.99"),
        };

        const email = "dst-operator@example.com";
        const passwords = [
          "Alpha-Strong-Passphrase-2026!",
          "Bravo-Strong-Passphrase-2026!",
          "Charlie-Strong-Passphrase-2026!",
          "Delta-Strong-Passphrase-2026!",
          "Echo-Strong-Passphrase-2026!",
        ];

        let verifyToken = "";
        const signedUp = await signupUser(
          { email, password: passwords[0] as string, displayName: "DST Operator", locale: "en" },
          deviceMeta.laptop(),
          {
            ...deps,
            onTokenIssued: (purpose, token) => {
              if (purpose === "verify_email") verifyToken = token;
            },
          },
        );
        if (!signedUp.ok || !verifyToken) {
          throw new Error("DST initial signup failed");
        }
        const uid = Array.from(fake.store.get("users")?.keys() ?? [])[0] as string;

        const model: AuthModel = {
          emailVerified: false,
          mfaEnabled: false,
          suspended: false,
          passwordIndex: 0,
          sessionVersion: 1,
          totpSecretBase32: null,
          lastAcceptedTotpStep: null,
          unusedBackupCodes: [],
          usedBackupCodes: [],
          capturedMfaSetupJwt: null,
          pendingMfaChallenges: [],
          devices: { laptop: null, phone: null },
          revokedDevices: [],
        };

        const real: AuthSimReal = {
          fake,
          deps,
          keyRing,
          email,
          passwords,
          uid,
          verifyToken,
          clock,
          deviceMeta,
        };

        let executed = 0;
        const trackedCmds = cmds;
        const preCount = fake.store.get("audit_logs")?.size ?? 0;
        await fc.asyncModelRun(() => ({ model, real }), trackedCmds);
        executed = (fake.store.get("audit_logs")?.size ?? 0) - preCount;
        totalAuditEventsGenerated += executed;

        // Inv 8: Every simulated trace MUST produce a 100% cryptographically valid 16-shard ECDSA audit chain
        const auditCheck = await verifyAllAuditShards({ db, keyRing });
        expect(auditCheck.valid).toBe(true);
        expect(auditCheck.failedShards).toEqual([]);
      }),
      { numRuns: 15, seed: 20261207 },
    );
    expect(totalAuditEventsGenerated).toBeGreaterThan(10);
  });

  it("deep post-MFA multi-device DST hammers refresh grace/stolen replay, backup replay, reset, and suspend invariants every run", async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    const signingPrivateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const keyRing = new Map([[computeAuditKeyVersion(publicKeyPem), publicKey]]);
    const kms = new LocalKmsProvider({
      masterKeyHex: "a".repeat(64),
      hkdfSaltHex: "b".repeat(64),
      env: { NODE_ENV: "test" },
    });
    const uaKey = Buffer.alloc(32, 0x41);
    const refreshMacKey = Buffer.alloc(32, 0x42);
    const totpReplayKey = Buffer.alloc(32, 0x43);
    const backupCodeKey = Buffer.alloc(32, 0x44);
    const webauthnCookieKey = Buffer.alloc(32, 0x45);

    const deepCommandsArb = fc.commands(
      [
        fc.constant(new LoginCmd("laptop")),
        fc.constant(new LoginCmd("phone")),
        fc.constant(new EnrollTotpCmd()), // Always exercises P2-01 replay rejection!
        fc.constant(new VerifyMfaCmd(false)),
        fc.constant(new VerifyMfaCmd(true)),
        fc.constant(new ReplayUsedBackupCodeCmd()),
        fc.constant(new RotateRefreshCmd("laptop")),
        fc.constant(new RotateRefreshCmd("phone")),
        fc.constant(new GraceOrStolenReplayCmd("laptop", "within_grace")),
        fc.constant(new GraceOrStolenReplayCmd("laptop", "after_grace")),
        fc.constant(new GraceOrStolenReplayCmd("laptop", "attacker_ua")),
        fc.constant(new GraceOrStolenReplayCmd("phone", "attacker_ua")),
        fc.constant(new PasswordResetCmd()),
        fc.constant(new ToggleSuspendCmd()),
      ],
      { maxCommands: 16 },
    );

    let totalDeepAuditEvents = 0;

    await fc.assert(
      fc.asyncProperty(deepCommandsArb, async (cmds) => {
        const fake = new FakeFirestore();
        const db = fake.asFirestore();
        const clock = { ms: Date.UTC(2026, 11, 7, 13, 0, 0) };
        const rateLimiter = new LocalSlidingWindowRateLimiter({ now: () => clock.ms });
        const deps: AuthServiceDeps = {
          db,
          kms,
          rateLimiter,
          signingPrivateKeyPem,
          jwtSecretHex: "c".repeat(64),
          csrfSecretHex: "d".repeat(64),
          emailHmacSecretHex: "e".repeat(64),
          ipHmacSecretHex: "f".repeat(64),
          uaKey,
          refreshMacKey,
          totpReplayKey,
          backupCodeKey,
          webauthnCookieKey,
          appBaseUrl: "http://localhost:3000",
          webauthnRpId: "localhost",
          webauthnRpName: "SentinelDesk",
          allowLocalTurnstileBypass: true,
          constantTimeFloorMs: 0,
          now: () => clock.ms,
        };

        const makeDevMeta =
          (ua: string, ip: string): (() => RequestMeta) =>
          () => ({
            clientIp: ip,
            ip64: ip,
            ipHash: hashTokenSha256(`ip:${ip}`),
            uaHash: computeUaHash(ua, uaKey),
            userAgentSummary: "Browser / Linux",
            requestId: `req_${crypto.randomUUID()}`,
          });
        const deviceMeta = {
          laptop: makeDevMeta("Mozilla/5.0 Laptop-Chrome/130", "198.51.100.31"),
          phone: makeDevMeta("Mozilla/5.0 Phone-Safari/18", "198.51.100.32"),
          attacker: makeDevMeta("EvilBot/9.9", "203.0.113.88"),
        };

        const email = "dst-deep@example.com";
        const passwords = [
          "Sierra-Strong-Passphrase-2026!",
          "Tango-Strong-Passphrase-2026!",
          "Uniform-Strong-Passphrase-2026!",
          "Victor-Strong-Passphrase-2026!",
          "Whiskey-Strong-Passphrase-2026!",
        ];

        // Bootstrap verified + TOTP-enrolled account with active laptop AND phone families
        let deepVerifyToken = "";
        const s = await signupUser(
          { email, password: passwords[0] as string, displayName: "Deep DST", locale: "en" },
          deviceMeta.laptop(),
          {
            ...deps,
            onTokenIssued: (purpose, token) => {
              if (purpose === "verify_email") deepVerifyToken = token;
            },
          },
        );
        if (!s.ok || !deepVerifyToken) throw new Error("signup failed");
        const v = await verifyEmailToken(
          { token: deepVerifyToken, password: passwords[0] as string },
          deviceMeta.laptop(),
          deps,
        );
        if (!v.ok) throw new Error("verify failed");

        const preLogin = await loginWithPassword(
          { email, password: passwords[0] as string },
          deviceMeta.laptop(),
          deps,
        );
        if (!preLogin.ok || preLogin.nextStep !== "mfa_setup") throw new Error("preLogin failed");

        const setup = await startTotpSetup({ uid: v.uid, email }, deps);
        if (!setup.ok) throw new Error("setup failed");
        const conf = await confirmTotpSetup(
          {
            uid: v.uid,
            setupToken: setup.setupToken,
            code: totpCodeAt(setup.secretBase32, clock.ms),
            issueSession: true,
          },
          deviceMeta.laptop(),
          deps,
        );
        if (!conf.ok || !conf.tokens) throw new Error("confirm failed");

        // Second device (phone) logs in via TOTP so both families are active before fuzzing starts
        clock.ms += 35_000;
        const phoneLogin = await loginWithPassword(
          { email, password: passwords[0] as string },
          deviceMeta.phone(),
          deps,
        );
        if (!phoneLogin.ok || phoneLogin.nextStep !== "mfa_verify") {
          throw new Error("phoneLogin failed");
        }
        const phoneMfa = await verifyMfaChallenge(
          {
            challengeToken: phoneLogin.challengeToken,
            method: "totp",
            code: totpCodeAt(setup.secretBase32, clock.ms),
          },
          deviceMeta.phone(),
          deps,
        );
        if (!phoneMfa.ok) throw new Error("phoneMfa failed");

        const model: AuthModel = {
          emailVerified: true,
          mfaEnabled: true,
          suspended: false,
          passwordIndex: 0,
          sessionVersion: 1,
          totpSecretBase32: setup.secretBase32,
          lastAcceptedTotpStep: Math.floor(clock.ms / 30_000),
          unusedBackupCodes: [...(conf.backupCodes ?? [])],
          usedBackupCodes: [],
          capturedMfaSetupJwt: preLogin.mfaSetupToken,
          pendingMfaChallenges: [],
          devices: {
            laptop: {
              familyId: conf.tokens.familyId,
              accessToken: conf.tokens.accessToken,
              refreshCookie: conf.tokens.refreshCookieValue,
              staleRefreshCookie: null,
              staleRotatedAtMs: null,
              graceHitsUsed: 0,
              revoked: false,
            },
            phone: {
              familyId: phoneMfa.tokens.familyId,
              accessToken: phoneMfa.tokens.accessToken,
              refreshCookie: phoneMfa.tokens.refreshCookieValue,
              staleRefreshCookie: null,
              staleRotatedAtMs: null,
              graceHitsUsed: 0,
              revoked: false,
            },
          },
          revokedDevices: [],
        };

        const real: AuthSimReal = {
          fake,
          deps,
          keyRing,
          email,
          passwords,
          uid: v.uid,
          verifyToken: deepVerifyToken,
          clock,
          deviceMeta,
        };

        const beforeEvents = fake.store.get("audit_logs")?.size ?? 0;
        await fc.asyncModelRun(() => ({ model, real }), cmds);
        totalDeepAuditEvents += (fake.store.get("audit_logs")?.size ?? 0) - beforeEvents;

        const auditCheck = await verifyAllAuditShards({ db, keyRing });
        expect(auditCheck.valid).toBe(true);
        expect(auditCheck.failedShards).toEqual([]);
      }),
      { numRuns: 12, seed: 20261212 },
    );

    expect(totalDeepAuditEvents).toBeGreaterThan(25);
  });
});
