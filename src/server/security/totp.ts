import "server-only";
import * as OTPAuth from "otpauth";
import QRCode from "qrcode";
import { hmacHex, timingSafeEqualHex } from "./hkdf";

export const TOTP_ISSUER = "SentinelDesk";
export const TOTP_PERIOD_SECONDS = 30;
export const TOTP_REPLAY_WINDOW_MS = 90_000;

const TOTP_CODE_RE = /^[0-9]{6}$/;
const BASE32_RE = /^[A-Z2-7]{16,}$/;

export interface TotpUsedHashEntry {
  hash: string;
  expiresAtMs: number;
}

export interface TotpEnrollment {
  secretBase32: string;
  otpauthUri: string;
  qrSvg: string;
}

export async function generateTotpEnrollment(accountLabel: string): Promise<TotpEnrollment> {
  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: TOTP_ISSUER,
    label: accountLabel,
    algorithm: "SHA1",
    digits: 6,
    period: TOTP_PERIOD_SECONDS,
    secret,
  });

  const otpauthUri = totp.toString();
  const qrSvg = await QRCode.toString(otpauthUri, {
    type: "svg",
    margin: 2,
    width: 220,
    errorCorrectionLevel: "M",
  });

  return {
    secretBase32: secret.base32,
    otpauthUri,
    qrSvg,
  };
}

export function computeTotpReplayHash(
  uid: string,
  code: string,
  timeStep: number,
  hmacKey: Buffer,
): string {
  return hmacHex(hmacKey, `totp-replay:${uid}:${timeStep}:${code}`);
}

export interface VerifyTotpInput {
  secretBase32: string;
  code: string;
  uid: string;
  hmacKey: Buffer;
  usedHashes?: readonly TotpUsedHashEntry[];
  nowMs?: number;
}

export interface VerifyTotpResult {
  valid: boolean;
  replayHash?: string;
  expiresAtMs?: number;
  prunedUsedHashes: TotpUsedHashEntry[];
}

export function verifyTotpCode(input: VerifyTotpInput): VerifyTotpResult {
  const nowMs = input.nowMs ?? Date.now();
  const activeUsed = (input.usedHashes ?? []).filter((entry) => entry.expiresAtMs > nowMs);

  const normalizedCode = input.code.trim();
  const normalizedSecret = input.secretBase32.trim().toUpperCase();
  if (!TOTP_CODE_RE.test(normalizedCode) || !BASE32_RE.test(normalizedSecret)) {
    return { valid: false, prunedUsedHashes: activeUsed };
  }

  const totp = new OTPAuth.TOTP({
    issuer: TOTP_ISSUER,
    algorithm: "SHA1",
    digits: 6,
    period: TOTP_PERIOD_SECONDS,
    secret: OTPAuth.Secret.fromBase32(normalizedSecret),
  });

  const delta = totp.validate({ token: normalizedCode, window: 1, timestamp: nowMs });
  if (delta === null) {
    return { valid: false, prunedUsedHashes: activeUsed };
  }

  const matchedStep = Math.floor(nowMs / (TOTP_PERIOD_SECONDS * 1000)) + delta;
  const replayHash = computeTotpReplayHash(input.uid, normalizedCode, matchedStep, input.hmacKey);

  let alreadyUsed = false;
  for (const entry of activeUsed) {
    if (timingSafeEqualHex(entry.hash, replayHash)) {
      alreadyUsed = true;
    }
  }

  if (alreadyUsed) {
    return { valid: false, prunedUsedHashes: activeUsed };
  }

  return {
    valid: true,
    replayHash,
    expiresAtMs: nowMs + TOTP_REPLAY_WINDOW_MS,
    prunedUsedHashes: activeUsed,
  };
}
