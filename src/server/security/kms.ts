import "server-only";
import crypto from "node:crypto";
import { KeyManagementServiceClient } from "@google-cloud/kms";
import { type GcpServiceAccount, isRealProductionRuntime } from "@/env";
import { crc32c } from "./crc32c";
import { deriveKeyFromHex, kekInfo } from "./hkdf";

export interface WrappedKeyResult {
  wrappedDek: string;
  kekVersion: string;
}

export interface KmsProvider {
  readonly activeKekVersion: string;
  wrapKey(plaintextDek: Buffer, kekVersion?: string): Promise<WrappedKeyResult>;
  unwrapKey(wrappedDek: string, kekVersion: string): Promise<Buffer>;
}

const DEK_LENGTH = 32;
const WRAP_IV_LENGTH = 12;
const WRAP_TAG_LENGTH = 16;
const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const GCP_CRYPTO_KEY_RE =
  /^projects\/[^/\s]+\/locations\/[^/\s]+\/keyRings\/[^/\s]+\/cryptoKeys\/[^/\s]+$/;
const GCP_VERSION_SUFFIX_RE = /^\/cryptoKeyVersions\/[1-9][0-9]*$/;

export function decodeStrictBase64Url(encoded: string, label: string, allowEmpty = false): Buffer {
  if (encoded.length === 0) {
    if (allowEmpty) {
      return Buffer.alloc(0);
    }
    throw new Error(`Invalid empty base64url for ${label}.`);
  }
  if (encoded.length % 4 === 1 || !STRICT_BASE64URL_RE.test(encoded)) {
    throw new Error(`Invalid base64url characters in ${label}.`);
  }
  const decoded = Buffer.from(encoded, "base64url");
  if (decoded.toString("base64url") !== encoded) {
    throw new Error(`Non-canonical base64url encoding in ${label}.`);
  }
  return decoded;
}

function assertLocalKmsAllowed(env: Readonly<Record<string, string | undefined>>): void {
  if (isRealProductionRuntime(env) && env.ALLOW_LOCAL_KMS_OVERRIDE !== "true") {
    throw new Error(
      "LocalKmsProvider is forbidden on Vercel or production deployments; configure KMS_PROVIDER=gcp-kms.",
    );
  }
}

export interface LocalKmsOptions {
  masterKeyHex: string;
  hkdfSaltHex: string;
  activeKekVersion?: string;
  env?: Readonly<Record<string, string | undefined>>;
}

export class LocalKmsProvider implements KmsProvider {
  readonly activeKekVersion: string;
  private readonly masterKeyHex: string;
  private readonly hkdfSaltHex: string;

  constructor(options: LocalKmsOptions) {
    assertLocalKmsAllowed(options.env ?? process.env);
    this.masterKeyHex = options.masterKeyHex;
    this.hkdfSaltHex = options.hkdfSaltHex;
    this.activeKekVersion = options.activeKekVersion ?? "v1";
    deriveKeyFromHex(this.masterKeyHex, this.hkdfSaltHex, kekInfo(this.activeKekVersion), 32);
  }

  async wrapKey(plaintextDek: Buffer, kekVersion?: string): Promise<WrappedKeyResult> {
    if (plaintextDek.length !== DEK_LENGTH) {
      throw new Error(`DEK must be exactly ${DEK_LENGTH} bytes.`);
    }
    const version = kekVersion ?? this.activeKekVersion;
    const kek = deriveKeyFromHex(this.masterKeyHex, this.hkdfSaltHex, kekInfo(version), 32);
    try {
      const iv = crypto.randomBytes(WRAP_IV_LENGTH);
      const cipher = crypto.createCipheriv("aes-256-gcm", kek, iv);
      cipher.setAAD(Buffer.from(`sentineldesk:dek-wrap:${version}`, "utf8"));
      const encrypted = Buffer.concat([cipher.update(plaintextDek), cipher.final()]);
      const tag = cipher.getAuthTag();
      const packed = Buffer.concat([iv, tag, encrypted]).toString("base64url");
      return { wrappedDek: packed, kekVersion: version };
    } finally {
      kek.fill(0);
    }
  }

  async unwrapKey(wrappedDek: string, kekVersion: string): Promise<Buffer> {
    const raw = decodeStrictBase64Url(wrappedDek, "wrappedDek");
    if (raw.length !== WRAP_IV_LENGTH + WRAP_TAG_LENGTH + DEK_LENGTH) {
      throw new Error("Invalid wrapped DEK length.");
    }
    const iv = raw.subarray(0, WRAP_IV_LENGTH);
    const tag = raw.subarray(WRAP_IV_LENGTH, WRAP_IV_LENGTH + WRAP_TAG_LENGTH);
    const ciphertext = raw.subarray(WRAP_IV_LENGTH + WRAP_TAG_LENGTH);

    const kek = deriveKeyFromHex(this.masterKeyHex, this.hkdfSaltHex, kekInfo(kekVersion), 32);
    try {
      const decipher = crypto.createDecipheriv("aes-256-gcm", kek, iv);
      decipher.setAAD(Buffer.from(`sentineldesk:dek-wrap:${kekVersion}`, "utf8"));
      decipher.setAuthTag(tag);
      const dek = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      if (dek.length !== DEK_LENGTH) {
        dek.fill(0);
        throw new Error("Unwrapped DEK length mismatch.");
      }
      return dek;
    } finally {
      kek.fill(0);
    }
  }
}

export interface GcpKmsCrc32cValue {
  value?: number | string | null;
}

export interface GcpKmsClientLike {
  encrypt(request: {
    name: string;
    plaintext: Uint8Array;
    additionalAuthenticatedData?: Uint8Array;
    plaintextCrc32c?: { value: number };
    additionalAuthenticatedDataCrc32c?: { value: number };
  }): Promise<
    readonly [
      {
        name?: string | null;
        ciphertext?: Uint8Array | string | null;
        verifiedPlaintextCrc32c?: boolean | null;
        verifiedAdditionalAuthenticatedDataCrc32c?: boolean | null;
        ciphertextCrc32c?: GcpKmsCrc32cValue | null;
      },
    ]
  >;
  decrypt(request: {
    name: string;
    ciphertext: Uint8Array;
    additionalAuthenticatedData?: Uint8Array;
    ciphertextCrc32c?: { value: number };
    additionalAuthenticatedDataCrc32c?: { value: number };
  }): Promise<
    readonly [
      {
        plaintext?: Uint8Array | string | null;
        plaintextCrc32c?: GcpKmsCrc32cValue | null;
      },
    ]
  >;
}

function parseKmsCrc32c(field: GcpKmsCrc32cValue | null | undefined): number | null {
  if (!field || field.value === null || field.value === undefined) {
    return null;
  }
  let num: number;
  if (typeof field.value === "number") {
    num = field.value;
  } else {
    const str = String(field.value).trim();
    if (!/^\d+$/.test(str)) {
      return null;
    }
    num = Number(str);
  }
  if (!Number.isSafeInteger(num) || num < 0 || num > 0xffffffff) {
    return null;
  }
  return num;
}

export interface GcpKmsOptions {
  keyResource: string;
  /** Omit only where ambient credentials exist (GCP runtimes, workload identity). */
  credentials?: GcpServiceAccount | null;
  client?: GcpKmsClientLike;
}

export class GcpKmsProvider implements KmsProvider {
  readonly activeKekVersion: string;
  private readonly keyResource: string;
  private readonly kmsAad: Buffer;
  private readonly credentials: GcpServiceAccount | null;
  private client: GcpKmsClientLike | null;

  constructor(options: GcpKmsOptions) {
    if (!GCP_CRYPTO_KEY_RE.test(options.keyResource)) {
      throw new Error(
        "Invalid GCP KMS key resource path; must be a CryptoKey resource without /cryptoKeyVersions/.",
      );
    }
    this.keyResource = options.keyResource;
    this.activeKekVersion = options.keyResource;
    this.kmsAad = Buffer.from(`sentineldesk:dek-wrap:gcp-kms:${options.keyResource}`, "utf8");
    this.credentials = options.credentials ?? null;
    this.client = options.client ?? null;
  }

  private assertValidKekVersion(kekVersion: string): void {
    if (kekVersion === this.keyResource) {
      return;
    }
    if (
      kekVersion.startsWith(this.keyResource) &&
      GCP_VERSION_SUFFIX_RE.test(kekVersion.slice(this.keyResource.length))
    ) {
      return;
    }
    throw new Error(`Invalid kekVersion for configured GCP KMS CryptoKey: "${kekVersion}"`);
  }

  private getClient(): GcpKmsClientLike {
    if (!this.client) {
      this.client = new KeyManagementServiceClient(
        this.credentials
          ? { credentials: this.credentials, projectId: this.credentials.project_id }
          : {},
      ) as unknown as GcpKmsClientLike;
    }
    return this.client;
  }

  async wrapKey(plaintextDek: Buffer, kekVersion?: string): Promise<WrappedKeyResult> {
    if (plaintextDek.length !== DEK_LENGTH) {
      throw new Error(`DEK must be exactly ${DEK_LENGTH} bytes.`);
    }
    const targetName = kekVersion ?? this.keyResource;
    this.assertValidKekVersion(targetName);

    const plaintextCrc = crc32c(plaintextDek);
    const aadCrc = crc32c(this.kmsAad);

    const [response] = await this.getClient().encrypt({
      name: targetName,
      plaintext: plaintextDek,
      additionalAuthenticatedData: this.kmsAad,
      plaintextCrc32c: { value: plaintextCrc },
      additionalAuthenticatedDataCrc32c: { value: aadCrc },
    });
    if (!response.ciphertext) {
      throw new Error("Cloud KMS encrypt returned empty ciphertext.");
    }
    if (response.verifiedPlaintextCrc32c !== true) {
      throw new Error("Cloud KMS encrypt failed plaintext CRC32C verification.");
    }
    if (response.verifiedAdditionalAuthenticatedDataCrc32c !== true) {
      throw new Error("Cloud KMS encrypt failed AAD CRC32C verification.");
    }
    const ctBuf =
      typeof response.ciphertext === "string"
        ? Buffer.from(response.ciphertext, "base64")
        : Buffer.from(response.ciphertext);
    const responseCtCrc = parseKmsCrc32c(response.ciphertextCrc32c);
    if (responseCtCrc === null || responseCtCrc !== crc32c(ctBuf)) {
      throw new Error("Cloud KMS encrypt failed ciphertext CRC32C integrity check.");
    }

    const resolvedKekVersion = response.name ?? targetName;
    this.assertValidKekVersion(resolvedKekVersion);
    return {
      wrappedDek: ctBuf.toString("base64url"),
      kekVersion: resolvedKekVersion,
    };
  }

  async unwrapKey(wrappedDek: string, kekVersion: string): Promise<Buffer> {
    this.assertValidKekVersion(kekVersion);
    const ciphertext = decodeStrictBase64Url(wrappedDek, "wrappedDek");
    const ciphertextCrc = crc32c(ciphertext);
    const aadCrc = crc32c(this.kmsAad);

    // Per @google-cloud/kms symmetric decrypt API, `name` MUST be the CryptoKey resource;
    // Cloud KMS resolves the exact CryptoKeyVersion from the ciphertext envelope itself.
    const [response] = await this.getClient().decrypt({
      name: this.keyResource,
      ciphertext,
      additionalAuthenticatedData: this.kmsAad,
      ciphertextCrc32c: { value: ciphertextCrc },
      additionalAuthenticatedDataCrc32c: { value: aadCrc },
    });
    if (!response.plaintext) {
      throw new Error("Cloud KMS decrypt returned empty plaintext.");
    }
    const dek =
      typeof response.plaintext === "string"
        ? Buffer.from(response.plaintext, "base64")
        : Buffer.from(response.plaintext);
    const responsePlaintextCrc = parseKmsCrc32c(response.plaintextCrc32c);
    if (responsePlaintextCrc === null || responsePlaintextCrc !== crc32c(dek)) {
      dek.fill(0);
      throw new Error("Cloud KMS decrypt failed plaintext CRC32C integrity check.");
    }
    if (dek.length !== DEK_LENGTH) {
      dek.fill(0);
      throw new Error("Cloud KMS unwrapped DEK length mismatch.");
    }
    return dek;
  }
}
