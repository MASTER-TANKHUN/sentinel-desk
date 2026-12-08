import "server-only";
import crypto from "node:crypto";

const HEX_ONLY_RE = /^[0-9a-fA-F]+$/;
const KEK_VERSION_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function isValidHexSecret32B(value: string): boolean {
  return value.length >= 64 && value.length % 2 === 0 && HEX_ONLY_RE.test(value);
}

export const HKDF_PURPOSES = {
  BACKUP_CODE_HMAC: "sentineldesk:v1:backup-code-hmac",
  TOTP_REPLAY_HMAC: "sentineldesk:v1:totp-replay-hmac",
  REFRESH_MAC: "sentineldesk:v1:refresh-mac",
  UA_HMAC: "sentineldesk:v1:ua-hmac",
  WEBAUTHN_CHALLENGE_COOKIE: "sentineldesk:v1:webauthn-challenge-cookie",
  WEBAUTHN_CHALLENGE_SEAL: "sentineldesk:v1:webauthn-challenge-seal",
} as const;

export function kekInfo(kekVersion: string): string {
  if (!KEK_VERSION_RE.test(kekVersion)) {
    throw new Error(`Invalid kekVersion format: "${kekVersion}"`);
  }
  return `sentineldesk:v1:kek:${kekVersion}`;
}

export function deriveKeyFromHex(
  masterKeyHex: string,
  saltHex: string,
  info: string,
  byteLength = 32,
): Buffer {
  if (!isValidHexSecret32B(masterKeyHex)) {
    throw new Error("HKDF masterKeyHex must be an even-length hex string (>= 64 hex chars).");
  }
  if (!isValidHexSecret32B(saltHex)) {
    throw new Error("HKDF saltHex must be an even-length hex string (>= 64 hex chars).");
  }
  if (info.length === 0) {
    throw new Error("HKDF info label must be non-empty.");
  }
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 64) {
    throw new Error("HKDF byteLength must be an integer between 16 and 64.");
  }

  const derived = crypto.hkdfSync(
    "sha256",
    Buffer.from(masterKeyHex, "hex"),
    Buffer.from(saltHex, "hex"),
    Buffer.from(info, "utf8"),
    byteLength,
  );
  return Buffer.from(derived);
}

export function hmacHex(key: Buffer, data: string): string {
  if (key.length < 16) {
    throw new Error("HMAC key must be at least 16 bytes.");
  }
  return crypto.createHmac("sha256", key).update(data, "utf8").digest("hex");
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length === 0 || a.length % 2 !== 0 || b.length === 0 || b.length % 2 !== 0) {
    return false;
  }
  if (!HEX_ONLY_RE.test(a) || !HEX_ONLY_RE.test(b)) {
    return false;
  }
  const bufA = Buffer.from(a, "hex");
  const bufB = Buffer.from(b, "hex");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}
