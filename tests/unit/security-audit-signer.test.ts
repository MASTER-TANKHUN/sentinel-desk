import crypto from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  AUDIT_GENESIS_HASH,
  buildAuditVerifyKeyRing,
  canonicalJson,
  computeAuditEntryHash,
  computeAuditKeyVersion,
  selectAuditShard,
  signAuditHash,
  verifyAuditHashSignature,
  verifyAuditShardChain,
} from "@/server/security/audit-signer";
import { generateAuditKeyPair } from "../../scripts/generate-audit-keys";

describe("audit-signer security module (ADR-03)", () => {
  it("produces deterministic canonical JSON ignoring undefined fields and key order", () => {
    const a = canonicalJson({
      b: 2,
      z: undefined,
      a: { y: true, x: "hi" },
      c: [3, { k2: 2, k1: 1 }],
    });
    const b = canonicalJson({ c: [3, { k1: 1, k2: 2 }], a: { x: "hi", y: true }, b: 2 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"x":"hi","y":true},"b":2,"c":[3,{"k1":1,"k2":2}]}');
  });

  it("rejects non-ECDSA-P256 keys (e.g. RSA or P-384) and malformed verify JSON maps", () => {
    const { publicKey: rsaPub } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPem = rsaPub.export({ type: "spki", format: "pem" }).toString();
    expect(() => computeAuditKeyVersion(rsaPem)).toThrow(/prime256v1/i);

    const { publicKey: p384Pub } = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    const p384Pem = p384Pub.export({ type: "spki", format: "pem" }).toString();
    expect(() => computeAuditKeyVersion(p384Pem)).toThrow(/prime256v1/i);

    const validKey = generateAuditKeyPair();
    expect(() =>
      buildAuditVerifyKeyRing(
        validKey.publicPem,
        JSON.stringify({ "ec-p256-wrongversion": validKey.publicPem }),
      ),
    ).toThrow(/mismatch/i);
    expect(() => buildAuditVerifyKeyRing(validKey.publicPem, "[]")).toThrow(/JSON object/i);
    expect(() => buildAuditVerifyKeyRing(validKey.publicPem, JSON.stringify({ k: 123 }))).toThrow(
      /Invalid PEM/i,
    );
  });

  it("signs and verifies ECDSA P-256 hashes across zero-downtime key rotation via keyRing", () => {
    const keyV1 = generateAuditKeyPair();
    const keyV2 = generateAuditKeyPair();

    // Escaped \n PEM support
    expect(computeAuditKeyVersion(keyV1.publicPem.replace(/\n/g, "\\n"))).toBe(keyV1.keyVersion);
    expect(keyV1.keyVersion).not.toBe(keyV2.keyVersion);

    const hash1 = computeAuditEntryHash({
      shard: 3,
      seq: 1,
      prevHash: AUDIT_GENESIS_HASH,
      eventType: "auth.login.success",
      actorUid: "uid-alice",
      targetType: "session",
      targetId: "sess-1",
      outcome: "success",
      ipHash: "a".repeat(64),
      requestId: "req-1",
      createdAt: "2026-11-29T00:00:00.000Z",
      metadata: { method: "passkey" },
    });
    const sig1 = signAuditHash(hash1, keyV1.privatePem);
    expect(sig1.keyVersion).toBe(keyV1.keyVersion);

    const keyRing = buildAuditVerifyKeyRing(
      keyV2.publicPem,
      JSON.stringify({ [keyV1.keyVersion]: keyV1.publicPem }),
    );

    expect(verifyAuditHashSignature(hash1, sig1.signature, sig1.keyVersion, keyRing)).toBe(true);
    expect(verifyAuditHashSignature("f".repeat(64), sig1.signature, sig1.keyVersion, keyRing)).toBe(
      false,
    );
    expect(verifyAuditHashSignature(hash1, "", sig1.keyVersion, keyRing)).toBe(false);
    expect(verifyAuditHashSignature(hash1, sig1.signature, "ec-p256-unknown", keyRing)).toBe(false);

    const hash2 = computeAuditEntryHash({
      shard: 3,
      seq: 2,
      prevHash: hash1,
      eventType: "admin.role.change",
      actorUid: "uid-admin",
      targetType: "user",
      targetId: "uid-bob",
      outcome: "success",
      ipHash: "b".repeat(64),
      requestId: "req-2",
      createdAt: "2026-11-29T00:01:00.000Z",
      metadata: { nextRole: "user" },
    });
    const sig2 = signAuditHash(hash2, keyV2.privatePem);
    expect(verifyAuditHashSignature(hash2, sig2.signature, sig2.keyVersion, keyRing)).toBe(true);
  });

  it("verifies full shard chain and reports exact failure reasons for every tampering class", () => {
    const key = generateAuditKeyPair();
    const keyRing = buildAuditVerifyKeyRing(key.publicPem);

    const base1 = {
      shard: 5,
      seq: 1,
      prevHash: AUDIT_GENESIS_HASH,
      eventType: "finding.evidence.reveal",
      actorUid: "uid-1",
      targetType: "finding",
      targetId: "find-1",
      outcome: "success" as const,
      ipHash: "1".repeat(64),
      requestId: "req-a",
      createdAt: "2026-11-29T01:00:00.000Z",
      metadata: {},
    };
    const entryHash1 = computeAuditEntryHash(base1);
    const s1 = signAuditHash(entryHash1, key.privatePem);
    const e1 = {
      ...base1,
      entryHash: entryHash1,
      signature: s1.signature,
      keyVersion: s1.keyVersion,
    };

    const base2 = {
      ...base1,
      seq: 2,
      prevHash: entryHash1,
      requestId: "req-b",
      createdAt: "2026-11-29T01:05:00.000Z",
    };
    const entryHash2 = computeAuditEntryHash(base2);
    const s2 = signAuditHash(entryHash2, key.privatePem);
    const e2 = {
      ...base2,
      entryHash: entryHash2,
      signature: s2.signature,
      keyVersion: s2.keyVersion,
    };

    expect(verifyAuditShardChain([e1, e2], keyRing)).toEqual({ valid: true, checked: 2 });
    expect(verifyAuditShardChain([{ ...base1, entryHash: entryHash1 }], keyRing)).toEqual({
      valid: true,
      checked: 1,
    });

    expect(verifyAuditShardChain([{ ...e1, seq: 0 }], keyRing)).toEqual({
      valid: false,
      failedIndex: 0,
      reason: "INVALID_INITIAL_SEQ",
    });

    expect(verifyAuditShardChain([e1, { ...e2, seq: 3 }], keyRing)).toEqual({
      valid: false,
      failedIndex: 1,
      reason: "NON_MONOTONIC_SEQ",
    });

    expect(verifyAuditShardChain([e1, { ...e2, prevHash: "f".repeat(64) }], keyRing)).toEqual({
      valid: false,
      failedIndex: 1,
      reason: "BROKEN_PREV_HASH",
    });

    expect(verifyAuditShardChain([{ ...e1, metadata: { forged: true } }, e2], keyRing)).toEqual({
      valid: false,
      failedIndex: 0,
      reason: "ENTRY_HASH_MISMATCH",
    });

    expect(verifyAuditShardChain([e1, { ...e2, signature: "AAAA" }], keyRing)).toEqual({
      valid: false,
      failedIndex: 1,
      reason: "INVALID_ECDSA_SIGNATURE",
    });

    expect(verifyAuditShardChain([e1, { ...e2, keyVersion: undefined }], keyRing)).toEqual({
      valid: false,
      failedIndex: 1,
      reason: "INVALID_ECDSA_SIGNATURE",
    });
  });

  it("shards authenticated events by actorUid and spreads anonymous/unauthenticated events via ipHash+requestId", () => {
    const shardA1 = selectAuditShard({
      actorUid: "uid-alice",
      ipHash: "a".repeat(64),
      requestId: "req-1",
    });
    const shardA2 = selectAuditShard({
      actorUid: "uid-alice",
      ipHash: "b".repeat(64),
      requestId: "req-2",
    });
    expect(shardA1).toBe(shardA2);

    const anonShards = new Set<number>();
    const unauthShards = new Set<number>();
    for (let i = 0; i < 64; i++) {
      anonShards.add(
        selectAuditShard({ actorUid: "anonymous", ipHash: "c".repeat(64), requestId: `r-${i}` }),
      );
      unauthShards.add(
        selectAuditShard({
          actorUid: "unauthenticated",
          ipHash: "c".repeat(64),
          requestId: `r-${i}`,
        }),
      );
    }
    expect(anonShards.size).toBeGreaterThanOrEqual(8);
    expect(unauthShards.size).toBeGreaterThanOrEqual(8);
  });

  it("PBT: selectAuditShard always returns an integer in [0, 15]", () => {
    fc.assert(
      fc.property(
        fc.option(fc.string({ maxLength: 32 }), { nil: null }),
        fc.string({ minLength: 1, maxLength: 64 }),
        fc.string({ minLength: 1, maxLength: 64 }),
        (actorUid, ipHash, requestId) => {
          const shard = selectAuditShard({ actorUid, ipHash, requestId });
          expect(Number.isInteger(shard)).toBe(true);
          expect(shard).toBeGreaterThanOrEqual(0);
          expect(shard).toBeLessThanOrEqual(15);
        },
      ),
      { numRuns: 100 },
    );
  });
});
