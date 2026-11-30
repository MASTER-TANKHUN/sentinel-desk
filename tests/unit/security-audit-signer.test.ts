import crypto from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  AUDIT_GENESIS_HASH,
  buildAuditVerifyKeyRing,
  canonicalJson,
  computeAuditEntryHash,
  computeAuditKeyVersion,
  isCriticalAuditEvent,
  type SignedAuditEntry,
  selectAuditShard,
  signAuditHash,
  verifyAuditHashSignature,
  verifyAuditShardChain,
} from "@/server/security/audit-signer";
import { generateAuditKeyPair } from "../../scripts/generate-audit-keys";

describe("audit-signer security module (ADR-03)", () => {
  it("produces deterministic canonical JSON supporting Date/toJSON and rejecting NaN/Infinity/cycles/excess depth (F07a-c)", () => {
    const a = canonicalJson({
      b: 2,
      z: undefined,
      a: { y: true, x: "hi" },
      c: [3, { k2: 2, k1: 1 }],
    });
    const b = canonicalJson({ c: [3, { k1: 1, k2: 2 }], a: { x: "hi", y: true }, b: 2 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"x":"hi","y":true},"b":2,"c":[3,{"k1":1,"k2":2}]}');

    // Date and custom toJSON must serialize properly (never collapse to {})
    const d1 = canonicalJson({ d: new Date("2026-11-29T00:00:00.000Z") });
    const d2 = canonicalJson({ d: new Date("2026-11-30T00:00:00.000Z") });
    expect(d1).toBe('{"d":"2026-11-29T00:00:00.000Z"}');
    expect(d1).not.toBe(d2);

    // Reject non-finite numbers
    expect(() => canonicalJson({ x: Number.NaN })).toThrow(/finite/i);
    expect(() => canonicalJson({ x: Number.POSITIVE_INFINITY })).toThrow(/finite/i);

    // Reject circular references cleanly
    const cyclic: Record<string, unknown> = { name: "loop" };
    cyclic.self = cyclic;
    expect(() => canonicalJson(cyclic)).toThrow(/circular/i);

    // Reject excessive nesting depth, unsupported types, and normalize -0 while permitting shared DAG refs
    const shared = { tag: "shared" };
    expect(canonicalJson({ left: shared, right: shared, negZero: -0 })).toBe(
      '{"left":{"tag":"shared"},"negZero":0,"right":{"tag":"shared"}}',
    );
    expect(() => canonicalJson({ fn: () => 1 })).toThrow(/Unsupported value type/i);
    expect(() => canonicalJson({ big: 1n })).toThrow(/Unsupported value type/i);

    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 40; i++) {
      deep = { nested: deep };
    }
    expect(() => canonicalJson(deep)).toThrow(/depth/i);

    // Critical event classification
    for (const critical of [
      "admin.role.change",
      "auth.mfa.disable",
      "auth.password.reset",
      "auth.refresh.replay_detected",
      "auth.token_family.revoked",
      "finding.evidence.reveal",
      "user.delete.confirm",
      "api_token.create",
    ]) {
      expect(isCriticalAuditEvent(critical), `Expected critical: ${critical}`).toBe(true);
    }
    expect(isCriticalAuditEvent("finding.view")).toBe(false);
    expect(isCriticalAuditEvent("asset.list")).toBe(false);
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

  it("hashes userAgentSummary (F07d) and separates entry vs checkpoint ECDSA signature domains across key rotation (F07e)", () => {
    const keyV1 = generateAuditKeyPair();
    const keyV2 = generateAuditKeyPair();

    expect(computeAuditKeyVersion(keyV1.publicPem.replace(/\n/g, "\\n"))).toBe(keyV1.keyVersion);
    expect(keyV1.keyVersion).not.toBe(keyV2.keyVersion);

    const basePayload = {
      shard: 3,
      seq: 1,
      prevHash: AUDIT_GENESIS_HASH,
      eventType: "auth.login.success",
      actorUid: "uid-alice",
      targetType: "session",
      targetId: "sess-1",
      outcome: "success" as const,
      ipHash: "a".repeat(64),
      userAgentSummary: "Chrome 131 / Windows",
      requestId: "req-1",
      createdAt: "2026-11-29T00:00:00.000Z",
      metadata: { method: "passkey" },
    };
    const hash1 = computeAuditEntryHash(basePayload);
    const hashAltUa = computeAuditEntryHash({
      ...basePayload,
      userAgentSummary: "curl/8.0",
    });
    expect(hash1).not.toBe(hashAltUa);

    const sigEntry = signAuditHash(hash1, keyV1.privatePem, "entry");
    const sigCheckpoint = signAuditHash(hash1, keyV1.privatePem, "checkpoint");
    expect(sigEntry.keyVersion).toBe(keyV1.keyVersion);

    const keyRing = buildAuditVerifyKeyRing(
      keyV2.publicPem,
      JSON.stringify({ [keyV1.keyVersion]: keyV1.publicPem }),
    );

    expect(
      verifyAuditHashSignature(hash1, sigEntry.signature, sigEntry.keyVersion, keyRing, "entry"),
    ).toBe(true);
    // Domain separation: entry signature MUST NOT verify as checkpoint and vice versa
    expect(
      verifyAuditHashSignature(
        hash1,
        sigEntry.signature,
        sigEntry.keyVersion,
        keyRing,
        "checkpoint",
      ),
    ).toBe(false);
    expect(
      verifyAuditHashSignature(
        hash1,
        sigCheckpoint.signature,
        sigCheckpoint.keyVersion,
        keyRing,
        "checkpoint",
      ),
    ).toBe(true);
    expect(
      verifyAuditHashSignature(
        hash1,
        sigCheckpoint.signature,
        sigCheckpoint.keyVersion,
        keyRing,
        "entry",
      ),
    ).toBe(false);

    expect(
      verifyAuditHashSignature("f".repeat(64), sigEntry.signature, sigEntry.keyVersion, keyRing),
    ).toBe(false);
    expect(verifyAuditHashSignature(hash1, "", sigEntry.keyVersion, keyRing)).toBe(false);
    expect(
      verifyAuditHashSignature(hash1, "!!!not-base64url!!!", sigEntry.keyVersion, keyRing),
    ).toBe(false);
    expect(
      verifyAuditHashSignature("not-a-hash", sigEntry.signature, sigEntry.keyVersion, keyRing),
    ).toBe(false);
    expect(verifyAuditHashSignature(hash1, sigEntry.signature, "ec-p256-unknown", keyRing)).toBe(
      false,
    );
    expect(() => signAuditHash("not-a-hash", keyV1.privatePem)).toThrow(/64-character/i);

    // Key rotation: keyV2 signs new entry
    const hash2 = computeAuditEntryHash({
      ...basePayload,
      seq: 2,
      prevHash: hash1,
      eventType: "admin.role.change",
      requestId: "req-2",
    });
    const sig2 = signAuditHash(hash2, keyV2.privatePem, "entry");
    expect(verifyAuditHashSignature(hash2, sig2.signature, sig2.keyVersion, keyRing, "entry")).toBe(
      true,
    );
  });

  it("blocks signature stripping, genesis truncation, cross-shard mixing, sparse holes, and uppercase hash malleability (F06)", () => {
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
      userAgentSummary: "Firefox 133",
      requestId: "req-a",
      createdAt: "2026-11-29T01:00:00.000Z",
      metadata: {},
    };
    const entryHash1 = computeAuditEntryHash(base1);
    const s1 = signAuditHash(entryHash1, key.privatePem, "entry");
    const e1: SignedAuditEntry = {
      ...base1,
      entryHash: entryHash1,
      signature: s1.signature,
      keyVersion: s1.keyVersion,
    };

    const base2 = {
      ...base1,
      seq: 2,
      prevHash: entryHash1,
      eventType: "finding.view",
      requestId: "req-b",
      createdAt: "2026-11-29T01:05:00.000Z",
    };
    const entryHash2 = computeAuditEntryHash(base2);
    const e2UnsignedNonCritical: SignedAuditEntry = { ...base2, entryHash: entryHash2 };

    // Valid chain (critical signed + non-critical unsigned)
    expect(
      verifyAuditShardChain([e1, e2UnsignedNonCritical], keyRing, { expectedShard: 5 }),
    ).toEqual({
      valid: true,
      checked: 2,
    });

    // F06a: Signature stripping on critical event MUST fail
    expect(
      verifyAuditShardChain([{ ...base1, entryHash: entryHash1 }], keyRing, { expectedShard: 5 }),
    ).toEqual({
      valid: false,
      failedIndex: 0,
      reason: "MISSING_REQUIRED_SIGNATURE",
    });

    // F06b: Genesis truncation (seq: 42 with genesis prevHash) MUST fail
    const truncBase = { ...base1, seq: 42 };
    const truncHash = computeAuditEntryHash(truncBase);
    const truncSig = signAuditHash(truncHash, key.privatePem, "entry");
    expect(
      verifyAuditShardChain(
        [
          {
            ...truncBase,
            entryHash: truncHash,
            signature: truncSig.signature,
            keyVersion: truncSig.keyVersion,
          },
        ],
        keyRing,
        { expectedShard: 5 },
      ),
    ).toEqual({
      valid: false,
      failedIndex: 0,
      reason: "INVALID_INITIAL_SEQ",
    });

    // Checkpoint resumption at seq 42 with non-genesis anchor succeeds when expectedStartSeq=42
    const cpAnchor = "a".repeat(64);
    const cpBase = { ...base1, seq: 42, prevHash: cpAnchor };
    const cpHash = computeAuditEntryHash(cpBase);
    const cpSig = signAuditHash(cpHash, key.privatePem, "entry");
    expect(
      verifyAuditShardChain(
        [
          {
            ...cpBase,
            entryHash: cpHash,
            signature: cpSig.signature,
            keyVersion: cpSig.keyVersion,
          },
        ],
        keyRing,
        { anchorPrevHash: cpAnchor, expectedShard: 5, expectedStartSeq: 42 },
      ),
    ).toEqual({ valid: true, checked: 1 });

    // F06c: Cross-shard splicing MUST fail
    const otherShardBase = { ...base2, shard: 9 };
    const otherShardHash = computeAuditEntryHash(otherShardBase);
    expect(
      verifyAuditShardChain([e1, { ...otherShardBase, entryHash: otherShardHash }], keyRing, {
        expectedShard: 5,
      }),
    ).toEqual({
      valid: false,
      failedIndex: 1,
      reason: "SHARD_MISMATCH",
    });

    // F06d: Sparse hole MUST fail
    expect(
      verifyAuditShardChain([e1, undefined as unknown as SignedAuditEntry], keyRing, {
        expectedShard: 5,
      }),
    ).toEqual({
      valid: false,
      failedIndex: 1,
      reason: "MISSING_ENTRY",
    });

    // F06e: Uppercase hash malleability MUST fail
    expect(
      verifyAuditShardChain([{ ...e1, entryHash: entryHash1.toUpperCase() }], keyRing, {
        expectedShard: 5,
      }),
    ).toEqual({
      valid: false,
      failedIndex: 0,
      reason: "INVALID_HASH_FORMAT",
    });

    // Standard tamper checks
    expect(
      verifyAuditShardChain([e1, { ...e2UnsignedNonCritical, seq: 3 }], keyRing, {
        expectedShard: 5,
      }),
    ).toEqual({ valid: false, failedIndex: 1, reason: "NON_MONOTONIC_SEQ" });

    expect(
      verifyAuditShardChain([e1, { ...e2UnsignedNonCritical, prevHash: "f".repeat(64) }], keyRing, {
        expectedShard: 5,
      }),
    ).toEqual({ valid: false, failedIndex: 1, reason: "BROKEN_PREV_HASH" });

    expect(
      verifyAuditShardChain(
        [{ ...e1, metadata: { forged: true } }, e2UnsignedNonCritical],
        keyRing,
        { expectedShard: 5 },
      ),
    ).toEqual({ valid: false, failedIndex: 0, reason: "ENTRY_HASH_MISMATCH" });

    expect(
      verifyAuditShardChain([{ ...e1, signature: "AAAA" }], keyRing, { expectedShard: 5 }),
    ).toEqual({ valid: false, failedIndex: 0, reason: "INVALID_ECDSA_SIGNATURE" });

    // Tampered/corrupted metadata (e.g. NaN or Infinity stored in Firestore) must return valid:false without crashing
    expect(
      verifyAuditShardChain(
        [{ ...e1, metadata: { cvss: Number.NaN } }, e2UnsignedNonCritical],
        keyRing,
        { expectedShard: 5 },
      ),
    ).toEqual({ valid: false, failedIndex: 0, reason: "INVALID_ENTRY_PAYLOAD" });
  });

  it("shards authenticated events by actorUid and spreads anonymous/unauthenticated case-insensitively (F07g)", () => {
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
        selectAuditShard({ actorUid: "Anonymous", ipHash: "c".repeat(64), requestId: `r-${i}` }),
      );
      unauthShards.add(
        selectAuditShard({
          actorUid: "UNAUTHENTICATED",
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
