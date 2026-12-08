import { beforeEach, describe, expect, it, vi } from "vitest";
import { FakeFirestore } from "../helpers/fake-firestore";

const mocks = vi.hoisted(() => ({
  cookieMap: new Map<string, string>(),
  headerMap: new Map<string, string>(),
  fake: null as FakeFirestore | null,
}));

vi.mock("next/headers", () => ({
  cookies: vi.fn(async () => ({
    get: (name: string) => {
      const value = mocks.cookieMap.get(name);
      return value !== undefined ? { name, value } : undefined;
    },
  })),
  headers: vi.fn(async () => ({
    get: (name: string) => mocks.headerMap.get(name.toLowerCase()) ?? null,
  })),
}));

vi.mock("@/server/firebase/admin", async () => {
  const { Timestamp } = await import("firebase-admin/firestore");
  return {
    getAdminDb: () => {
      if (!mocks.fake) {
        throw new Error("FakeFirestore not initialized");
      }
      return mocks.fake.asFirestore();
    },
    ttlAtFromMs: (ms: number) => Timestamp.fromMillis(ms),
  };
});

const ENV_JWT_SECRET = "aa".repeat(32);
const ENV_CSRF_SECRET = "bb".repeat(32);
const ENV_MASTER_HEX = "cc".repeat(32);
const ENV_SALT_HEX = "dd".repeat(32);

vi.mock("@/env", async () => {
  const actual = await vi.importActual<typeof import("@/env")>("@/env");
  return {
    ...actual,
    getServerEnv: () => ({
      JWT_ACCESS_SECRET: ENV_JWT_SECRET,
      CSRF_SECRET: ENV_CSRF_SECRET,
      APP_MASTER_KEY: ENV_MASTER_HEX,
      HKDF_SALT: ENV_SALT_HEX,
    }),
  };
});

import { getCookieNames, shouldUseSecureCookies } from "@/server/auth/cookies";
import { computeUaHash } from "@/server/auth/helpers";
import {
  AuthError,
  createSessionRecord,
  requireAdminSession,
  requireMfaSetupSession,
  requireSession,
  revokeAllUserSessions,
  revokeTokenFamily,
  type UserDocument,
} from "@/server/auth/session";
import { deriveKeyFromHex, HKDF_PURPOSES } from "@/server/security/hkdf";
import { signMfaSetupToken } from "@/server/security/jwt";

const UA_KEY = deriveKeyFromHex(ENV_MASTER_HEX, ENV_SALT_HEX, HKDF_PURPOSES.UA_HMAC, 32);
const REFRESH_MAC_KEY = deriveKeyFromHex(
  ENV_MASTER_HEX,
  ENV_SALT_HEX,
  HKDF_PURPOSES.REFRESH_MAC,
  32,
);

function seedUser(
  fake: FakeFirestore,
  uid: string,
  overrides: Partial<UserDocument> = {},
): UserDocument {
  const nowIso = new Date().toISOString();
  const doc: UserDocument = {
    uid,
    email: `${uid}@sentineldesk.test`,
    passwordHash: "hash-placeholder",
    passwordHistory: ["hash-placeholder"],
    defaultWorkspaceId: `ws_${uid}`,
    displayName: "Wrapper Tester",
    locale: "en",
    role: "user",
    status: "active",
    sessionVersion: 1,
    emailVerified: true,
    mfaEnabled: true,
    createdAt: nowIso,
    updatedAt: nowIso,
    ...overrides,
  };
  const users = fake.store.get("users") ?? new Map<string, Record<string, unknown>>();
  users.set(doc.uid, { ...doc });
  fake.store.set("users", users);
  return doc;
}

describe("Next.js RSC session wrappers & revokeAllUserSessions edge cases", () => {
  beforeEach(() => {
    mocks.cookieMap.clear();
    mocks.headerMap.clear();
    mocks.fake = new FakeFirestore();
  });

  it("requireSession, requireAdminSession, and requireMfaSetupSession read cookies/headers and enforce auth", async () => {
    const fake = mocks.fake as FakeFirestore;
    const db = fake.asFirestore();
    const nowMs = Date.now();
    const ua = "SentinelBrowser/2.0";
    const uaHash = computeUaHash(ua, UA_KEY);
    const adminUser = seedUser(fake, "u_admin_rsc", { role: "admin" });

    // Missing cookie rejects immediately
    mocks.headerMap.set("user-agent", ua);
    await expect(requireSession()).rejects.toMatchObject({ code: "UNAUTHORIZED", status: 401 });
    await expect(requireAdminSession()).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      status: 401,
    });
    await expect(requireMfaSetupSession()).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      status: 401,
    });

    const created = await createSessionRecord(
      {
        uid: adminUser.uid,
        role: adminUser.role,
        sessionVersion: adminUser.sessionVersion,
        mfaMethod: "passkey",
        uaHash,
        userAgentSummary: "SentinelBrowser",
        ipHash: "11".repeat(32),
      },
      {
        db,
        jwtSecretHex: ENV_JWT_SECRET,
        csrfSecretHex: ENV_CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => nowMs,
      },
    );

    const activeCookies = getCookieNames(shouldUseSecureCookies());
    mocks.cookieMap.set(activeCookies.access, created.accessToken);
    const s = await requireSession();
    expect(s.uid).toBe("u_admin_rsc");
    expect(s.role).toBe("admin");

    const adm = await requireAdminSession();
    expect(adm.uid).toBe("u_admin_rsc");
    expect(adm.sid).toBe(created.sid);

    // Missing user-agent header hashes empty string and fails UA binding
    mocks.headerMap.delete("user-agent");
    await expect(requireSession()).rejects.toMatchObject({ code: "UNAUTHORIZED", status: 401 });
    await expect(requireAdminSession()).rejects.toMatchObject({
      code: "UNAUTHORIZED",
      status: 401,
    });

    // Empty UA session succeeds when header absent
    const emptyUaHash = computeUaHash("", UA_KEY);
    const emptyUaSession = await createSessionRecord(
      {
        uid: adminUser.uid,
        role: adminUser.role,
        sessionVersion: adminUser.sessionVersion,
        mfaMethod: "totp",
        uaHash: emptyUaHash,
        userAgentSummary: "Unknown",
        ipHash: "22".repeat(32),
      },
      {
        db,
        jwtSecretHex: ENV_JWT_SECRET,
        csrfSecretHex: ENV_CSRF_SECRET,
        refreshMacKey: REFRESH_MAC_KEY,
        now: () => nowMs,
      },
    );
    mocks.cookieMap.set(activeCookies.access, emptyUaSession.accessToken);
    expect((await requireSession()).sid).toBe(emptyUaSession.sid);
    expect((await requireAdminSession()).sid).toBe(emptyUaSession.sid);

    // requireMfaSetupSession validates mfaSetup cookie + UA header (and empty UA fallback)
    const pendingUser = seedUser(fake, "u_mfa_rsc", { mfaEnabled: false });
    const setupToken = await signMfaSetupToken(
      { uid: pendingUser.uid, sid: "setup_sid_1", sessionVersion: 1, uaHash },
      ENV_JWT_SECRET,
    );
    mocks.cookieMap.set(activeCookies.mfaSetup, setupToken);
    mocks.headerMap.set("user-agent", ua);
    const setupRes = await requireMfaSetupSession();
    expect(setupRes.uid).toBe("u_mfa_rsc");
    expect(setupRes.uaHash).toBe(uaHash);

    mocks.headerMap.delete("user-agent");
    await expect(requireMfaSetupSession()).rejects.toBeInstanceOf(AuthError);
    const emptySetupToken = await signMfaSetupToken(
      { uid: pendingUser.uid, sid: "setup_sid_2", sessionVersion: 1, uaHash: emptyUaHash },
      ENV_JWT_SECRET,
    );
    mocks.cookieMap.set(activeCookies.mfaSetup, emptySetupToken);
    expect((await requireMfaSetupSession()).uid).toBe("u_mfa_rsc");
  });

  it("revokeAllUserSessions & revokeTokenFamily handle empty sets, default sessionVersion, and already-revoked sessions", async () => {
    const fake = mocks.fake as FakeFirestore;
    const db = fake.asFirestore();
    const nowMs = Date.parse("2025-11-01T10:00:00.000Z");

    // Missing user -> 404 NOT_FOUND
    await expect(
      revokeAllUserSessions("missing_uid", { db, now: () => nowMs }),
    ).rejects.toMatchObject({ code: "NOT_FOUND", status: 404 });

    // Empty token family returns 0 without committing
    expect(await revokeTokenFamily("missing_fam", { db, now: () => nowMs })).toBe(0);

    // User with missing sessionVersion and 0 sessions bumps 1 -> 2
    const userDoc = seedUser(fake, "u_rev_1");
    const rawMap = fake.store.get("users") as Map<string, Record<string, unknown>>;
    rawMap.set("u_rev_1", { ...userDoc, sessionVersion: undefined });
    const v1 = await revokeAllUserSessions("u_rev_1", { db, now: () => nowMs });
    expect(v1).toBe(2);
    expect(rawMap.get("u_rev_1")?.sessionVersion).toBe(2);
    expect(rawMap.get("u_rev_1")?.updatedAt).toBe("2025-11-01T10:00:00.000Z");

    // User with 1 already-revoked session and 2 active sessions only stamps the 2 active ones
    const originalRevokedAt = "2025-10-01T00:00:00.000Z";
    fake.store.set(
      "sessions",
      new Map([
        [
          "s_old",
          {
            sid: "s_old",
            uid: "u_rev_1",
            familyId: "fam_a",
            revokedAt: originalRevokedAt,
          },
        ],
        [
          "s_act_1",
          {
            sid: "s_act_1",
            uid: "u_rev_1",
            familyId: "fam_a",
            revokedAt: null,
          },
        ],
        [
          "s_act_2",
          {
            sid: "s_act_2",
            uid: "u_rev_1",
            familyId: "fam_b",
            revokedAt: null,
          },
        ],
      ]),
    );

    const v2 = await revokeAllUserSessions("u_rev_1", {
      db,
      now: () => nowMs + 60_000,
    });
    expect(v2).toBe(3);
    const sessions = fake.store.get("sessions") as Map<string, Record<string, unknown>>;
    expect(sessions.get("s_old")?.revokedAt).toBe(originalRevokedAt);
    expect(sessions.get("s_act_1")?.revokedAt).toBe("2025-11-01T10:01:00.000Z");
    expect(sessions.get("s_act_2")?.revokedAt).toBe("2025-11-01T10:01:00.000Z");

    // Second revokeAllUserSessions with all sessions already revoked leaves timestamps intact (changed === 0)
    const v3 = await revokeAllUserSessions("u_rev_1", {
      db,
      now: () => nowMs + 120_000,
    });
    expect(v3).toBe(4);
    expect(sessions.get("s_act_1")?.revokedAt).toBe("2025-11-01T10:01:00.000Z");

    // revokeTokenFamily when all docs already revoked returns 0
    expect(await revokeTokenFamily("fam_a", { db, now: () => nowMs + 180_000 })).toBe(0);
  });
});
