import { SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import {
  ACCESS_TOKEN_TTL_SECONDS,
  JWT_AUDIENCE,
  JWT_ISSUER,
  MFA_SETUP_TOKEN_TTL_SECONDS,
  signAccessToken,
  signMfaSetupToken,
  verifyAccessToken,
  verifyMfaSetupToken,
} from "@/server/security/jwt";

const SECRET_A = "c1".repeat(32);
const SECRET_B = "d2".repeat(32);
const SECRET_A_BUF = Buffer.from(SECRET_A, "hex");

describe("jwt security module (ASVS 5.0 V9 / ADR-02)", () => {
  it("signs and verifies access JWT with strict claims and exact TTL defaults", async () => {
    expect(ACCESS_TOKEN_TTL_SECONDS).toBe(900);
    expect(MFA_SETUP_TOKEN_TTL_SECONDS).toBe(600);

    const token = await signAccessToken(
      {
        uid: "user-123",
        sid: "sess-abc",
        fid: "fam-xyz",
        role: "admin",
        sessionVersion: 3,
        uaHash: "a".repeat(64),
      },
      SECRET_A,
    );

    const claims = await verifyAccessToken(token, SECRET_A);
    expect(claims).toEqual({
      type: "access",
      uid: "user-123",
      sid: "sess-abc",
      fid: "fam-xyz",
      role: "admin",
      sessionVersion: 3,
      uaHash: "a".repeat(64),
    });
  });

  it("rejects short or non-hex secrets cleanly", async () => {
    await expect(
      signAccessToken(
        { uid: "u", sid: "s", fid: "f", role: "user", sessionVersion: 1, uaHash: "a" },
        "short-secret",
      ),
    ).rejects.toThrow(/64 hex/i);
    await expect(verifyAccessToken("a.b.c", "not-hex!")).rejects.toThrow(/64 hex/i);
  });

  it("enforces strict type separation between access and mfa_setup tokens", async () => {
    const setupToken = await signMfaSetupToken(
      {
        uid: "user-123",
        sid: "sess-pending",
        sessionVersion: 1,
        uaHash: "b".repeat(64),
      },
      SECRET_A,
    );

    expect(await verifyMfaSetupToken(setupToken, SECRET_A)).toEqual({
      type: "mfa_setup",
      uid: "user-123",
      sid: "sess-pending",
      sessionVersion: 1,
      uaHash: "b".repeat(64),
    });

    await expect(verifyAccessToken(setupToken, SECRET_A)).rejects.toThrow(/expected access/i);

    const expiredSetup = await signMfaSetupToken(
      { uid: "user-123", sid: "sess-pending", sessionVersion: 1, uaHash: "b".repeat(64) },
      SECRET_A,
      -5,
    );
    await expect(verifyMfaSetupToken(expiredSetup, SECRET_A)).rejects.toThrow();

    const accessToken = await signAccessToken(
      {
        uid: "user-123",
        sid: "sess-abc",
        fid: "fam-xyz",
        role: "user",
        sessionVersion: 1,
        uaHash: "b".repeat(64),
      },
      SECRET_A,
    );
    await expect(verifyMfaSetupToken(accessToken, SECRET_A)).rejects.toThrow(/expected mfa_setup/i);
  });

  it("rejects wrong secret, expired, alg:none, mismatched sub/uid, missing claims, invalid sessionVersion, and bad role", async () => {
    const valid = await signAccessToken(
      { uid: "u1", sid: "s1", fid: "f1", role: "user", sessionVersion: 1, uaHash: "e".repeat(64) },
      SECRET_A,
    );
    await expect(verifyAccessToken(valid, SECRET_B)).rejects.toThrow();

    const expired = await signAccessToken(
      { uid: "u1", sid: "s1", fid: "f1", role: "user", sessionVersion: 1, uaHash: "e".repeat(64) },
      SECRET_A,
      -10,
    );
    await expect(verifyAccessToken(expired, SECRET_A)).rejects.toThrow();

    // alg:none unsigned JWT
    const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({
        iss: JWT_ISSUER,
        aud: JWT_AUDIENCE,
        sub: "u1",
        type: "access",
        uid: "u1",
        sid: "s1",
        fid: "f1",
        role: "admin",
        sessionVersion: 1,
        uaHash: "e".repeat(64),
        exp: Math.floor(Date.now() / 1000) + 300,
      }),
    ).toString("base64url");
    await expect(verifyAccessToken(`${header}.${payload}.`, SECRET_A)).rejects.toThrow();

    const makeRaw = (claims: Record<string, unknown>, sub = "u1") =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "HS256" })
        .setIssuer(JWT_ISSUER)
        .setAudience(JWT_AUDIENCE)
        .setSubject(sub)
        .setExpirationTime("5m")
        .sign(SECRET_A_BUF);

    const baseAccess = {
      type: "access",
      uid: "u1",
      sid: "s1",
      fid: "f1",
      role: "user",
      sessionVersion: 1,
      uaHash: "e".repeat(64),
    };

    await expect(
      verifyAccessToken(await makeRaw({ ...baseAccess, role: "root" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRaw(baseAccess, "other-sub"), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRaw({ ...baseAccess, sid: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRaw({ ...baseAccess, fid: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRaw({ ...baseAccess, uaHash: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(
        await makeRaw({ ...baseAccess, uid: "x".repeat(257) }, "x".repeat(257)),
        SECRET_A,
      ),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRaw({ ...baseAccess, sessionVersion: 0 }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRaw({ ...baseAccess, sessionVersion: 1.5 }), SECRET_A),
    ).rejects.toThrow(/malformed/i);

    const baseSetup = {
      type: "mfa_setup",
      uid: "u1",
      sid: "s1",
      sessionVersion: 1,
      uaHash: "e".repeat(64),
    };
    await expect(
      verifyMfaSetupToken(await makeRaw(baseSetup, "other-sub"), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyMfaSetupToken(await makeRaw({ ...baseSetup, sid: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyMfaSetupToken(await makeRaw({ ...baseSetup, uaHash: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyMfaSetupToken(await makeRaw({ ...baseSetup, sessionVersion: 0 }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
  });
});
