import crypto from "node:crypto";
import { SignJWT } from "jose";
import { describe, expect, it, vi } from "vitest";
import {
  ACCESS_TOKEN_TTL_SECONDS,
  ACCESS_TOKEN_TYP,
  JWT_AUDIENCE,
  JWT_ISSUER,
  MFA_SETUP_TOKEN_TTL_SECONDS,
  MFA_SETUP_TOKEN_TYP,
  signAccessToken,
  signMfaSetupToken,
  verifyAccessToken,
  verifyMfaSetupToken,
} from "@/server/security/jwt";

const SECRET_A = "c1".repeat(32);
const SECRET_B = "d2".repeat(32);

function deriveTestJwtKey(secretHex: string, domain: "access" | "mfa_setup"): Uint8Array {
  return crypto
    .createHmac("sha256", Buffer.from(secretHex, "hex"))
    .update(`sentineldesk:jwt:${domain}`, "utf8")
    .digest();
}

describe("jwt security module (ASVS 5.0 V9 / ADR-02)", () => {
  it("signs and verifies access JWT with strict claims, distinct typ, and exact TTL defaults", async () => {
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

  it("rejects short, odd-length (F22), or non-hex secrets and invalid TTL bounds (F08)", async () => {
    await expect(
      signAccessToken(
        { uid: "u", sid: "s", fid: "f", role: "user", sessionVersion: 1, uaHash: "a" },
        "short-secret",
      ),
    ).rejects.toThrow(/hex/i);
    await expect(
      signAccessToken(
        { uid: "u", sid: "s", fid: "f", role: "user", sessionVersion: 1, uaHash: "a" },
        `${SECRET_A}0`,
      ),
    ).rejects.toThrow(/hex/i);
    await expect(verifyAccessToken("a.b.c", "not-hex!")).rejects.toThrow(/hex/i);

    // Invalid TTLs must fail on signing
    await expect(
      signAccessToken(
        { uid: "u", sid: "s", fid: "f", role: "user", sessionVersion: 1, uaHash: "a" },
        SECRET_A,
        0,
      ),
    ).rejects.toThrow(/ttl/i);
    await expect(
      signAccessToken(
        { uid: "u", sid: "s", fid: "f", role: "user", sessionVersion: 1, uaHash: "a" },
        SECRET_A,
        -5,
      ),
    ).rejects.toThrow(/ttl/i);
    await expect(
      signAccessToken(
        { uid: "u", sid: "s", fid: "f", role: "user", sessionVersion: 1, uaHash: "a" },
        SECRET_A,
        Number.NaN,
      ),
    ).rejects.toThrow(/ttl/i);
    await expect(
      signAccessToken(
        { uid: "u", sid: "s", fid: "f", role: "user", sessionVersion: 1, uaHash: "a" },
        SECRET_A,
        86_400,
      ),
    ).rejects.toThrow(/ttl/i);
    await expect(
      signMfaSetupToken(
        { uid: "u", sid: "s", sessionVersion: 1, uaHash: "a" },
        SECRET_A,
        MFA_SETUP_TOKEN_TTL_SECONDS + 1,
      ),
    ).rejects.toThrow(/ttl/i);
  });

  it("enforces strict type & subkey separation between access and mfa_setup tokens and rejects expired tokens", async () => {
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

    await expect(verifyAccessToken(setupToken, SECRET_A)).rejects.toThrow();

    // Verify expiration via fake timers
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date("2026-11-29T00:00:00Z"));
      const shortAccess = await signAccessToken(
        {
          uid: "u1",
          sid: "s1",
          fid: "f1",
          role: "user",
          sessionVersion: 1,
          uaHash: "b".repeat(64),
        },
        SECRET_A,
        30,
      );
      const shortSetup = await signMfaSetupToken(
        { uid: "u1", sid: "s1", sessionVersion: 1, uaHash: "b".repeat(64) },
        SECRET_A,
        30,
      );
      vi.advanceTimersByTime(35_000);
      await expect(verifyAccessToken(shortAccess, SECRET_A)).rejects.toThrow();
      await expect(verifyMfaSetupToken(shortSetup, SECRET_A)).rejects.toThrow();
    } finally {
      vi.useRealTimers();
    }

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
    await expect(verifyMfaSetupToken(accessToken, SECRET_A)).rejects.toThrow();
  });

  it("rejects immortal tokens (no exp/iat), multi-audience arrays, oversized tokens, wrong typ, unsafe sessionVersion, and malformed claims (F08)", async () => {
    const valid = await signAccessToken(
      { uid: "u1", sid: "s1", fid: "f1", role: "user", sessionVersion: 1, uaHash: "e".repeat(64) },
      SECRET_A,
    );
    await expect(verifyAccessToken(valid, SECRET_B)).rejects.toThrow();
    await expect(verifyAccessToken("a".repeat(4097), SECRET_A)).rejects.toThrow(/length/i);
    await expect(verifyMfaSetupToken("a".repeat(4097), SECRET_A)).rejects.toThrow(/length/i);

    const accessKey = deriveTestJwtKey(SECRET_A, "access");
    const setupKey = deriveTestJwtKey(SECRET_A, "mfa_setup");
    const nowSec = Math.floor(Date.now() / 1000);

    const baseAccess = {
      type: "access",
      uid: "u1",
      sid: "s1",
      fid: "f1",
      role: "user",
      sessionVersion: 1,
      uaHash: "e".repeat(64),
    };

    // Immortal token without exp
    const noExp = await new SignJWT(baseAccess)
      .setProtectedHeader({ alg: "HS256", typ: ACCESS_TOKEN_TYP })
      .setIssuer(JWT_ISSUER)
      .setAudience(JWT_AUDIENCE)
      .setSubject("u1")
      .setIssuedAt(nowSec)
      .sign(accessKey);
    await expect(verifyAccessToken(noExp, SECRET_A)).rejects.toThrow();

    // Token without iat
    const noIat = await new SignJWT(baseAccess)
      .setProtectedHeader({ alg: "HS256", typ: ACCESS_TOKEN_TYP })
      .setIssuer(JWT_ISSUER)
      .setAudience(JWT_AUDIENCE)
      .setSubject("u1")
      .setExpirationTime(nowSec + 300)
      .sign(accessKey);
    await expect(verifyAccessToken(noIat, SECRET_A)).rejects.toThrow();

    // Multi-audience array
    const multiAud = await new SignJWT(baseAccess)
      .setProtectedHeader({ alg: "HS256", typ: ACCESS_TOKEN_TYP })
      .setIssuer(JWT_ISSUER)
      .setAudience([JWT_AUDIENCE, "https://other.example"])
      .setSubject("u1")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(accessKey);
    await expect(verifyAccessToken(multiAud, SECRET_A)).rejects.toThrow();

    // Wrong typ header ("JWT" instead of "sd+access+jwt")
    const wrongTyp = await new SignJWT(baseAccess)
      .setProtectedHeader({ alg: "HS256", typ: "JWT" })
      .setIssuer(JWT_ISSUER)
      .setAudience(JWT_AUDIENCE)
      .setSubject("u1")
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 300)
      .sign(accessKey);
    await expect(verifyAccessToken(wrongTyp, SECRET_A)).rejects.toThrow();

    // Exceeds maxTokenAge (iat too old even if exp is in future)
    const staleIat = await new SignJWT(baseAccess)
      .setProtectedHeader({ alg: "HS256", typ: ACCESS_TOKEN_TYP })
      .setIssuer(JWT_ISSUER)
      .setAudience(JWT_AUDIENCE)
      .setSubject("u1")
      .setIssuedAt(nowSec - ACCESS_TOKEN_TTL_SECONDS - 60)
      .setExpirationTime(nowSec + 300)
      .sign(accessKey);
    await expect(verifyAccessToken(staleIat, SECRET_A)).rejects.toThrow();

    // alg:none unsigned JWT
    const header = Buffer.from(JSON.stringify({ alg: "none", typ: ACCESS_TOKEN_TYP })).toString(
      "base64url",
    );
    const payload = Buffer.from(
      JSON.stringify({
        iss: JWT_ISSUER,
        aud: JWT_AUDIENCE,
        sub: "u1",
        ...baseAccess,
        iat: nowSec,
        exp: nowSec + 300,
      }),
    ).toString("base64url");
    await expect(verifyAccessToken(`${header}.${payload}.`, SECRET_A)).rejects.toThrow();

    const makeRawAccess = (claims: Record<string, unknown>, sub = "u1") =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "HS256", typ: ACCESS_TOKEN_TYP })
        .setIssuer(JWT_ISSUER)
        .setAudience(JWT_AUDIENCE)
        .setSubject(sub)
        .setIssuedAt(nowSec)
        .setExpirationTime(nowSec + 300)
        .sign(accessKey);

    await expect(
      verifyAccessToken(await makeRawAccess({ ...baseAccess, role: "root" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRawAccess(baseAccess, "other-sub"), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRawAccess({ ...baseAccess, sid: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRawAccess({ ...baseAccess, fid: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRawAccess({ ...baseAccess, uaHash: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRawAccess({ ...baseAccess, sessionVersion: 0 }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyAccessToken(await makeRawAccess({ ...baseAccess, sessionVersion: 1e21 }), SECRET_A),
    ).rejects.toThrow(/malformed/i);

    const baseSetup = {
      type: "mfa_setup",
      uid: "u1",
      sid: "s1",
      sessionVersion: 1,
      uaHash: "e".repeat(64),
    };
    const makeRawSetup = (claims: Record<string, unknown>, sub = "u1") =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "HS256", typ: MFA_SETUP_TOKEN_TYP })
        .setIssuer(JWT_ISSUER)
        .setAudience(JWT_AUDIENCE)
        .setSubject(sub)
        .setIssuedAt(nowSec)
        .setExpirationTime(nowSec + 300)
        .sign(setupKey);

    await expect(
      verifyMfaSetupToken(await makeRawSetup(baseSetup, "other-sub"), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyMfaSetupToken(await makeRawSetup({ ...baseSetup, sid: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyMfaSetupToken(await makeRawSetup({ ...baseSetup, uaHash: "" }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
    await expect(
      verifyMfaSetupToken(await makeRawSetup({ ...baseSetup, sessionVersion: 0 }), SECRET_A),
    ).rejects.toThrow(/malformed/i);
  });
});
