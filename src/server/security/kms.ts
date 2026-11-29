import "server-only";
import crypto from "node:crypto";
import { KeyManagementServiceClient } from "@google-cloud/kms";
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

export interface LocalKmsOptions {
  masterKeyHex: string;
  hkdfSaltHex: string;
  activeKekVersion?: string;
}

export class LocalKmsProvider implements KmsProvider {
  readonly activeKekVersion: string;
  private readonly masterKeyHex: string;
  private readonly hkdfSaltHex: string;

  constructor(options: LocalKmsOptions) {
    this.masterKeyHex = options.masterKeyHex;
    this.hkdfSaltHex = options.hkdfSaltHex;
    this.activeKekVersion = options.activeKekVersion ?? "v1";
    // Validate inputs eagerly on construction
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
    const raw = Buffer.from(wrappedDek, "base64url");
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
        throw new Error("Unwrapped DEK length mismatch.");
      }
      return dek;
    } finally {
      kek.fill(0);
    }
  }
}

export interface GcpKmsClientLike {
  encrypt(request: {
    name: string;
    plaintext: Uint8Array;
  }): Promise<readonly [{ name?: string | null; ciphertext?: Uint8Array | string | null }]>;
  decrypt(request: {
    name: string;
    ciphertext: Uint8Array;
  }): Promise<readonly [{ plaintext?: Uint8Array | string | null }]>;
}

export interface GcpKmsOptions {
  keyResource: string;
  client?: GcpKmsClientLike;
}

export class GcpKmsProvider implements KmsProvider {
  readonly activeKekVersion: string;
  private readonly keyResource: string;
  private client: GcpKmsClientLike | null;

  constructor(options: GcpKmsOptions) {
    if (!options.keyResource.includes("/cryptoKeys/")) {
      throw new Error("Invalid GCP KMS key resource path.");
    }
    this.keyResource = options.keyResource;
    this.activeKekVersion = options.keyResource;
    this.client = options.client ?? null;
  }

  private getClient(): GcpKmsClientLike {
    if (!this.client) {
      this.client = new KeyManagementServiceClient() as unknown as GcpKmsClientLike;
    }
    return this.client;
  }

  async wrapKey(plaintextDek: Buffer): Promise<WrappedKeyResult> {
    if (plaintextDek.length !== DEK_LENGTH) {
      throw new Error(`DEK must be exactly ${DEK_LENGTH} bytes.`);
    }
    const [response] = await this.getClient().encrypt({
      name: this.keyResource,
      plaintext: plaintextDek,
    });
    if (!response.ciphertext) {
      throw new Error("Cloud KMS encrypt returned empty ciphertext.");
    }
    const ctBuf =
      typeof response.ciphertext === "string"
        ? Buffer.from(response.ciphertext, "base64")
        : Buffer.from(response.ciphertext);

    return {
      wrappedDek: ctBuf.toString("base64url"),
      kekVersion: response.name ?? this.keyResource,
    };
  }

  async unwrapKey(wrappedDek: string): Promise<Buffer> {
    const ciphertext = Buffer.from(wrappedDek, "base64url");
    const [response] = await this.getClient().decrypt({
      name: this.keyResource,
      ciphertext,
    });
    if (!response.plaintext) {
      throw new Error("Cloud KMS decrypt returned empty plaintext.");
    }
    const dek =
      typeof response.plaintext === "string"
        ? Buffer.from(response.plaintext, "base64")
        : Buffer.from(response.plaintext);
    if (dek.length !== DEK_LENGTH) {
      throw new Error("Cloud KMS unwrapped DEK length mismatch.");
    }
    return dek;
  }
}
