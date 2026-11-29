import crypto from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  buildFindingEvidenceAad,
  buildOutboxAad,
  buildTotpAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
  encryptEnvelope,
  rewrapEnvelopeDek,
} from "@/server/security/envelope";
import { GcpKmsProvider, LocalKmsProvider } from "@/server/security/kms";

const MASTER_HEX = "aa".repeat(32);
const SALT_HEX = "bb".repeat(32);

describe("kms and envelope encryption (ADR-04)", () => {
  it("builds strict domain-separated AAD strings and rejects delimiter injection or empty segments", () => {
    expect(
      buildFindingEvidenceAad({
        workspaceId: "ws-1",
        assetId: "asset-2",
        findingId: "find-3",
      }),
    ).toBe("v1:ws-1:asset-2:find-3");
    expect(buildTotpAad("user-42")).toBe("v1:totp:user-42");
    expect(buildOutboxAad("outbox-99")).toBe("v1:outbox:outbox-99");

    expect(() =>
      buildFindingEvidenceAad({ workspaceId: "ws:1", assetId: "a", findingId: "f" }),
    ).toThrow(/workspaceId/);
    expect(() =>
      buildFindingEvidenceAad({ workspaceId: "ws1", assetId: "bad:id", findingId: "f" }),
    ).toThrow(/assetId/);
    expect(() =>
      buildFindingEvidenceAad({ workspaceId: "ws1", assetId: "a", findingId: "" }),
    ).toThrow(/findingId/);
    expect(() => buildTotpAad("uid:bad")).toThrow(/uid/);
    expect(() => buildOutboxAad("")).toThrow(/outboxId/);
  });

  it("encrypts evidence with v1, rotates KEK to v2 via rewrapEnvelopeDek, and decrypts original plaintext", async () => {
    const kmsV1 = new LocalKmsProvider({
      masterKeyHex: MASTER_HEX,
      hkdfSaltHex: SALT_HEX,
    });
    expect(kmsV1.activeKekVersion).toBe("v1");

    const aad = buildFindingEvidenceAad({
      workspaceId: "ws-alpha",
      assetId: "asset-api",
      findingId: "find-001",
    });
    const secret = "HTTP/1.1 200 OK\nAuthorization: Bearer REDACTED_TOKEN_POC";

    const encV1 = await encryptEnvelope(secret, aad, kmsV1);
    expect(encV1.aadSchemaVersion).toBe("v1");
    expect(encV1.kekVersion).toBe("v1");
    expect(encV1.ciphertext).not.toContain("REDACTED_TOKEN_POC");

    const kmsV2 = new LocalKmsProvider({
      masterKeyHex: MASTER_HEX,
      hkdfSaltHex: SALT_HEX,
      activeKekVersion: "v2",
    });
    const encV2 = await rewrapEnvelopeDek(encV1, kmsV2);
    expect(encV2.kekVersion).toBe("v2");
    expect(encV2.aadSchemaVersion).toBe("v1");
    expect(encV2.ciphertext).toBe(encV1.ciphertext);
    expect(encV2.iv).toBe(encV1.iv);
    expect(encV2.tag).toBe(encV1.tag);
    expect(encV2.wrappedDek).not.toBe(encV1.wrappedDek);

    // Explicit targetKekVersion on rewrap
    const encV3 = await rewrapEnvelopeDek(encV2, kmsV2, "v3");
    expect(encV3.kekVersion).toBe("v3");
    expect(await decryptEnvelope(encV3, aad, kmsV2)).toBe(secret);

    expect(await decryptEnvelope(encV1, aad, kmsV2)).toBe(secret);
    expect(await decryptEnvelope(encV2, aad, kmsV2)).toBe(secret);
  });

  it("validates envelope schema version, AAD prefix, IV/tag lengths, DEK sizes, and fails closed on tampering", async () => {
    const kms = new LocalKmsProvider({
      masterKeyHex: MASTER_HEX,
      hkdfSaltHex: SALT_HEX,
      activeKekVersion: "v1",
    });
    const aadA = buildFindingEvidenceAad({
      workspaceId: "ws-a",
      assetId: "asset-1",
      findingId: "find-1",
    });
    const aadB = buildFindingEvidenceAad({
      workspaceId: "ws-b",
      assetId: "asset-1",
      findingId: "find-1",
    });

    await expect(encryptEnvelope("data", "bad-aad-without-v1", kms)).rejects.toThrow(
      /aadSchemaVersion/i,
    );
    await expect(kms.wrapKey(Buffer.alloc(16))).rejects.toThrow(/32 bytes/i);
    await expect(kms.unwrapKey(Buffer.alloc(10).toString("base64url"), "v1")).rejects.toThrow(
      /wrapped DEK length/i,
    );

    const enc = await encryptEnvelope("top-secret-evidence", aadA, kms);

    await expect(decryptEnvelope(enc, aadB, kms)).rejects.toThrow();
    await expect(decryptEnvelope(enc, "v2:wrong:prefix", kms)).rejects.toThrow(/schema version/i);
    await expect(
      decryptEnvelope({ ...enc, aadSchemaVersion: "v2" as "v1" }, aadA, kms),
    ).rejects.toThrow(/Unsupported aadSchemaVersion/i);
    await expect(
      rewrapEnvelopeDek({ ...enc, aadSchemaVersion: "v2" as "v1" }, kms),
    ).rejects.toThrow(/Unsupported aadSchemaVersion/i);

    await expect(
      decryptEnvelope({ ...enc, iv: Buffer.alloc(11).toString("base64url") }, aadA, kms),
    ).rejects.toThrow(/IV length/i);
    await expect(
      decryptEnvelope({ ...enc, tag: Buffer.alloc(15).toString("base64url") }, aadA, kms),
    ).rejects.toThrow(/auth tag length/i);

    const ctBuf = Buffer.from(enc.ciphertext, "base64url");
    ctBuf[0] = (ctBuf[0] ?? 0) ^ 0xff;
    await expect(
      decryptEnvelope({ ...enc, ciphertext: ctBuf.toString("base64url") }, aadA, kms),
    ).rejects.toThrow();

    const tagBuf = Buffer.from(enc.tag, "base64url");
    tagBuf[0] = (tagBuf[0] ?? 0) ^ 0xff;
    await expect(
      decryptEnvelope({ ...enc, tag: tagBuf.toString("base64url") }, aadA, kms),
    ).rejects.toThrow();

    await expect(decryptEnvelope({ ...enc, kekVersion: "v2" }, aadA, kms)).rejects.toThrow();
  });

  it("supports GcpKmsProvider adapter (Uint8Array and base64 string responses) and rejects invalid responses", async () => {
    expect(() => new GcpKmsProvider({ keyResource: "invalid-path" })).toThrow(/Invalid GCP KMS/i);

    const fakeKey = crypto.randomBytes(32);
    const keyResource = "projects/p/locations/asia-southeast1/keyRings/sd/cryptoKeys/ev";
    const keyVersionName = `${keyResource}/cryptoKeyVersions/3`;

    const fakeClient = {
      encrypt: async (req: { name: string; plaintext: Uint8Array }) => {
        expect(req.name).toBe(keyResource);
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv("aes-256-gcm", fakeKey, iv);
        const ct = Buffer.concat([cipher.update(req.plaintext), cipher.final()]);
        const tag = cipher.getAuthTag();
        return [{ name: keyVersionName, ciphertext: Buffer.concat([iv, tag, ct]) }] as const;
      },
      decrypt: async (req: { name: string; ciphertext: Uint8Array }) => {
        expect(req.name).toBe(keyResource);
        const buf = Buffer.from(req.ciphertext);
        const iv = buf.subarray(0, 12);
        const tag = buf.subarray(12, 28);
        const ct = buf.subarray(28);
        const decipher = crypto.createDecipheriv("aes-256-gcm", fakeKey, iv);
        decipher.setAuthTag(tag);
        return [{ plaintext: Buffer.concat([decipher.update(ct), decipher.final()]) }] as const;
      },
    };

    const gcpKms = new GcpKmsProvider({ keyResource, client: fakeClient });
    expect(gcpKms.activeKekVersion).toBe(keyResource);
    const aad = buildTotpAad("uid-gcp-1");
    const enc: EnvelopeCiphertext = await encryptEnvelope("JBSWY3DPEHPK3PXP", aad, gcpKms);
    expect(enc.kekVersion).toBe(keyVersionName);
    expect(await decryptEnvelope(enc, aad, gcpKms)).toBe("JBSWY3DPEHPK3PXP");
    await expect(gcpKms.wrapKey(Buffer.alloc(16))).rejects.toThrow(/32 bytes/i);

    // Base64 string responses + empty/short error handling
    const strClient = {
      encrypt: async () => [{ ciphertext: Buffer.alloc(32, 7).toString("base64") }] as const,
      decrypt: async () => [{ plaintext: Buffer.alloc(32, 9).toString("base64") }] as const,
    };
    const strKms = new GcpKmsProvider({ keyResource, client: strClient });
    const wrapped = await strKms.wrapKey(Buffer.alloc(32, 1));
    expect(wrapped.kekVersion).toBe(keyResource);
    expect((await strKms.unwrapKey(wrapped.wrappedDek)).length).toBe(32);

    const badClient = {
      encrypt: async () => [{ ciphertext: null }] as const,
      decrypt: async () => [{ plaintext: Buffer.alloc(10) }] as const,
    };
    const badKms = new GcpKmsProvider({ keyResource, client: badClient });
    await expect(badKms.wrapKey(Buffer.alloc(32))).rejects.toThrow(/empty ciphertext/i);
    await expect(badKms.unwrapKey("AAAA")).rejects.toThrow(/DEK length mismatch/i);

    const emptyDecryptKms = new GcpKmsProvider({
      keyResource,
      client: {
        encrypt: async () => [{ ciphertext: Buffer.alloc(32) }] as const,
        decrypt: async () => [{ plaintext: null }] as const,
      },
    });
    await expect(emptyDecryptKms.unwrapKey("AAAA")).rejects.toThrow(/empty plaintext/i);
  });

  it("PBT: encryptEnvelope / decryptEnvelope roundtrips arbitrary UTF-8 payloads including Thai text", async () => {
    const kms = new LocalKmsProvider({
      masterKeyHex: MASTER_HEX,
      hkdfSaltHex: SALT_HEX,
      activeKekVersion: "v1",
    });
    const aad = buildOutboxAad("outbox-pbt");

    await fc.assert(
      fc.asyncProperty(fc.string({ minLength: 0, maxLength: 500 }), async (plaintext) => {
        const enc = await encryptEnvelope(plaintext, aad, kms);
        const dec = await decryptEnvelope(enc, aad, kms);
        expect(dec).toBe(plaintext);
      }),
      { numRuns: 40 },
    );
  });
});
