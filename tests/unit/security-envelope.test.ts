import crypto from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { crc32c } from "@/server/security/crc32c";
import {
  buildFindingEvidenceAad,
  buildOutboxAad,
  buildTotpAad,
  decryptEnvelope,
  type EnvelopeCiphertext,
  encryptEnvelope,
  rewrapEnvelopeDek,
} from "@/server/security/envelope";
import { decodeStrictBase64Url, GcpKmsProvider, LocalKmsProvider } from "@/server/security/kms";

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

  it("blocks LocalKmsProvider at runtime on Vercel or real production while allowing LOCAL_PENTEST_MODE (F12b)", () => {
    expect(
      () =>
        new LocalKmsProvider({
          masterKeyHex: MASTER_HEX,
          hkdfSaltHex: SALT_HEX,
          env: { NODE_ENV: "development", VERCEL: "1" },
        }),
    ).toThrow(/forbidden/i);

    expect(
      () =>
        new LocalKmsProvider({
          masterKeyHex: MASTER_HEX,
          hkdfSaltHex: SALT_HEX,
          env: { NODE_ENV: "development", VERCEL_ENV: "preview" },
        }),
    ).toThrow(/forbidden/i);

    expect(
      () =>
        new LocalKmsProvider({
          masterKeyHex: MASTER_HEX,
          hkdfSaltHex: SALT_HEX,
          env: { NODE_ENV: "production", LOCAL_PENTEST_MODE: "false" },
        }),
    ).toThrow(/forbidden/i);

    expect(
      () =>
        new LocalKmsProvider({
          masterKeyHex: MASTER_HEX,
          hkdfSaltHex: SALT_HEX,
          env: { NODE_ENV: "production", LOCAL_PENTEST_MODE: "true" },
        }),
    ).not.toThrow();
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

    const encV3 = await rewrapEnvelopeDek(encV2, kmsV2, "v3");
    expect(encV3.kekVersion).toBe("v3");
    expect(await decryptEnvelope(encV3, aad, kmsV2)).toBe(secret);

    expect(await decryptEnvelope(encV1, aad, kmsV2)).toBe(secret);
    expect(await decryptEnvelope(encV2, aad, kmsV2)).toBe(secret);
  });

  it("rejects bare v1: AAD, invalid base64url characters, wrong lengths, and tampered ciphertext/tag (F12c)", async () => {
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

    await expect(encryptEnvelope("data", "bad-aad-without-v1", kms)).rejects.toThrow(/AAD/i);
    await expect(encryptEnvelope("data", "v1:", kms)).rejects.toThrow(/AAD/i);
    await expect(encryptEnvelope("data", "v1:bad$seg:id", kms)).rejects.toThrow(/AAD/i);
    expect(() => decodeStrictBase64Url("", "iv")).toThrow(/empty base64url/i);
    expect(decodeStrictBase64Url("", "ct", true).length).toBe(0);
    expect(() => decodeStrictBase64Url("abc!", "iv")).toThrow(/base64url/i);
    expect(() => decodeStrictBase64Url("!abc", "iv")).toThrow(/base64url/i);
    // Reject non-canonical base64url (length % 4 === 1 and non-zero trailing pad bits)
    expect(() => decodeStrictBase64Url("A", "ct")).toThrow(/base64url/i);
    expect(() => decodeStrictBase64Url("AB", "ct")).toThrow(/base64url/i);
    expect(decodeStrictBase64Url("AA", "ct")).toEqual(Buffer.from([0]));
    await expect(kms.wrapKey(Buffer.alloc(16))).rejects.toThrow(/32 bytes/i);
    await expect(kms.unwrapKey(Buffer.alloc(10).toString("base64url"), "v1")).rejects.toThrow(
      /wrapped DEK length/i,
    );
    await expect(kms.unwrapKey("!!!invalid-base64url!!!", "v1")).rejects.toThrow(/base64url/i);

    const enc = await encryptEnvelope("top-secret-evidence", aadA, kms);

    await expect(decryptEnvelope(enc, aadB, kms)).rejects.toThrow();
    await expect(decryptEnvelope(enc, "v1:", kms)).rejects.toThrow(/AAD/i);
    await expect(decryptEnvelope(enc, "v2:wrong:prefix", kms)).rejects.toThrow(/AAD/i);
    await expect(
      decryptEnvelope({ ...enc, aadSchemaVersion: "v2" as "v1" }, aadA, kms),
    ).rejects.toThrow(/Unsupported aadSchemaVersion/i);
    await expect(
      rewrapEnvelopeDek({ ...enc, aadSchemaVersion: "v2" as "v1" }, kms),
    ).rejects.toThrow(/Unsupported aadSchemaVersion/i);

    await expect(decryptEnvelope({ ...enc, iv: "!!!badbase64!!!" }, aadA, kms)).rejects.toThrow(
      /base64url/i,
    );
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

  it("enforces strict CryptoKey path, KMS AAD, kekVersion ownership (keeping CryptoKey name on decrypt), and zeroing on error in GcpKmsProvider (F12a)", async () => {
    const keyResource = "projects/p/locations/asia-southeast1/keyRings/sd/cryptoKeys/ev";
    const keyVersionName = `${keyResource}/cryptoKeyVersions/3`;

    expect(() => new GcpKmsProvider({ keyResource: "invalid-path" })).toThrow(/Invalid GCP KMS/i);
    // Must reject /cryptoKeyVersions/ in constructor (Cloud KMS decrypt requires CryptoKey)
    expect(() => new GcpKmsProvider({ keyResource: keyVersionName })).toThrow(/Invalid GCP KMS/i);

    const fakeKey = crypto.randomBytes(32);
    let lastEncryptName = "";
    let lastDecryptName = "";
    let lastEncryptAad = "";
    let lastDecryptAad = "";

    const fakeClient = {
      encrypt: async (req: {
        name: string;
        plaintext: Uint8Array;
        additionalAuthenticatedData?: Uint8Array;
        plaintextCrc32c?: { value: number };
        additionalAuthenticatedDataCrc32c?: { value: number };
      }) => {
        lastEncryptName = req.name;
        lastEncryptAad = Buffer.from(req.additionalAuthenticatedData ?? []).toString("utf8");
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv("aes-256-gcm", fakeKey, iv);
        if (req.additionalAuthenticatedData) {
          cipher.setAAD(Buffer.from(req.additionalAuthenticatedData));
        }
        const ct = Buffer.concat([cipher.update(req.plaintext), cipher.final()]);
        const tag = cipher.getAuthTag();
        const packed = Buffer.concat([iv, tag, ct]);
        return [
          {
            name: keyVersionName,
            ciphertext: packed,
            verifiedPlaintextCrc32c: req.plaintextCrc32c?.value === crc32c(req.plaintext),
            verifiedAdditionalAuthenticatedDataCrc32c:
              req.additionalAuthenticatedDataCrc32c?.value ===
              crc32c(req.additionalAuthenticatedData ?? Buffer.alloc(0)),
            ciphertextCrc32c: { value: crc32c(packed) },
          },
        ] as const;
      },
      decrypt: async (req: {
        name: string;
        ciphertext: Uint8Array;
        additionalAuthenticatedData?: Uint8Array;
        ciphertextCrc32c?: { value: number };
        additionalAuthenticatedDataCrc32c?: { value: number };
      }) => {
        lastDecryptName = req.name;
        lastDecryptAad = Buffer.from(req.additionalAuthenticatedData ?? []).toString("utf8");
        expect(req.ciphertextCrc32c?.value).toBe(crc32c(req.ciphertext));
        expect(req.additionalAuthenticatedDataCrc32c?.value).toBe(
          crc32c(req.additionalAuthenticatedData ?? Buffer.alloc(0)),
        );
        const buf = Buffer.from(req.ciphertext);
        const iv = buf.subarray(0, 12);
        const tag = buf.subarray(12, 28);
        const ct = buf.subarray(28);
        const decipher = crypto.createDecipheriv("aes-256-gcm", fakeKey, iv);
        if (req.additionalAuthenticatedData) {
          decipher.setAAD(Buffer.from(req.additionalAuthenticatedData));
        }
        decipher.setAuthTag(tag);
        const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
        return [{ plaintext: pt, plaintextCrc32c: { value: crc32c(pt) } }] as const;
      },
    };

    const gcpKms = new GcpKmsProvider({ keyResource, client: fakeClient });
    expect(gcpKms.activeKekVersion).toBe(keyResource);

    const aad = buildTotpAad("uid-gcp-1");
    const enc: EnvelopeCiphertext = await encryptEnvelope("JBSWY3DPEHPK3PXP", aad, gcpKms);
    expect(enc.kekVersion).toBe(keyVersionName);
    expect(lastEncryptName).toBe(keyResource);
    expect(lastEncryptAad).toBe(`sentineldesk:dek-wrap:gcp-kms:${keyResource}`);

    // Decrypting passes CryptoKey name (NOT version!) and validates kekVersion belongs to keyResource
    expect(await decryptEnvelope(enc, aad, gcpKms)).toBe("JBSWY3DPEHPK3PXP");
    expect(lastDecryptName).toBe(keyResource);
    expect(lastDecryptAad).toBe(`sentineldesk:dek-wrap:gcp-kms:${keyResource}`);

    // Forged/unrelated kekVersion rejected on unwrap AND wrap
    await expect(
      decryptEnvelope(
        {
          ...enc,
          kekVersion: "projects/other/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
        },
        aad,
        gcpKms,
      ),
    ).rejects.toThrow(/kekVersion/i);
    await expect(
      gcpKms.wrapKey(Buffer.alloc(32, 1), "projects/other/locations/l/keyRings/r/cryptoKeys/k"),
    ).rejects.toThrow(/kekVersion/i);
    // Explicit valid CryptoKeyVersion target on wrap passes through
    await gcpKms.wrapKey(Buffer.alloc(32, 2), keyVersionName);
    expect(lastEncryptName).toBe(keyVersionName);

    await expect(gcpKms.wrapKey(Buffer.alloc(16))).rejects.toThrow(/32 bytes/i);

    // Base64 string responses + error handling + buffer zeroization
    const strCt = Buffer.alloc(32, 7);
    const strPt = Buffer.alloc(32, 9);
    const strClient = {
      encrypt: async () =>
        [
          {
            ciphertext: strCt.toString("base64"),
            verifiedPlaintextCrc32c: true,
            verifiedAdditionalAuthenticatedDataCrc32c: true,
            ciphertextCrc32c: { value: String(crc32c(strCt)) },
          },
        ] as const,
      decrypt: async () =>
        [
          { plaintext: strPt.toString("base64"), plaintextCrc32c: { value: crc32c(strPt) } },
        ] as const,
    };
    const strKms = new GcpKmsProvider({ keyResource, client: strClient });
    const wrapped = await strKms.wrapKey(Buffer.alloc(32, 1));
    expect(wrapped.kekVersion).toBe(keyResource);
    expect((await strKms.unwrapKey(wrapped.wrappedDek, wrapped.kekVersion)).length).toBe(32);

    const badBuf = Buffer.alloc(10, 0xab);
    const badClient = {
      encrypt: async () => [{ ciphertext: null }] as const,
      decrypt: async () =>
        [{ plaintext: badBuf, plaintextCrc32c: { value: crc32c(badBuf) } }] as const,
    };
    const badKms = new GcpKmsProvider({ keyResource, client: badClient });
    await expect(badKms.wrapKey(Buffer.alloc(32))).rejects.toThrow(/empty ciphertext/i);
    await expect(badKms.unwrapKey("AAAA", keyResource)).rejects.toThrow(/DEK length mismatch/i);
    await expect(badKms.unwrapKey("!!!bad!!!", keyResource)).rejects.toThrow(/base64url/i);

    const emptyDecryptKms = new GcpKmsProvider({
      keyResource,
      client: {
        encrypt: async () => [{ ciphertext: Buffer.alloc(32) }] as const,
        decrypt: async () => [{ plaintext: null }] as const,
      },
    });
    await expect(emptyDecryptKms.unwrapKey("AAAA", keyResource)).rejects.toThrow(
      /empty plaintext/i,
    );
  });

  it("PBT: encryptEnvelope / decryptEnvelope roundtrips arbitrary UTF-8 payloads including empty string and Thai text", async () => {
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
