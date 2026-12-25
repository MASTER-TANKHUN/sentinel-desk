import "server-only";
import { hmacHex, timingSafeEqualHex } from "@/server/security/hkdf";
import { generateOpaqueToken } from "./helpers";

export const DEVICE_COOKIE_MAX_AGE_SECONDS = 180 * 24 * 60 * 60;

const DEVICE_TOKEN_RE = /^([A-Za-z0-9_-]{22})\.(\d{13})\.([0-9a-f]{64})$/;

function deviceMac(uid: string, id: string, issuedMs: string, key: Buffer): string {
  return hmacHex(key, `device:v1:${uid}:${id}:${issuedMs}`);
}

/**
 * Marks a browser that completed a full sign-in (or a mailbox-proven reset) for this account. It grants
 * nothing by itself; it only gives that browser its own guess budget, so strangers failing logins for the
 * same address cannot lock the owner out.
 */
export function issueDeviceToken(uid: string, key: Buffer, nowMs: number): string {
  const id = generateOpaqueToken(16);
  const issuedMs = String(nowMs);
  return `${id}.${issuedMs}.${deviceMac(uid, id, issuedMs, key)}`;
}

export function readDeviceId(
  raw: string | undefined,
  uid: string,
  key: Buffer,
  nowMs: number,
): string | null {
  const [, id, issuedMs, mac] = DEVICE_TOKEN_RE.exec(raw ?? "") ?? [];
  if (!id || !issuedMs || !mac || !timingSafeEqualHex(mac, deviceMac(uid, id, issuedMs, key))) {
    return null;
  }
  return nowMs - Number(issuedMs) <= DEVICE_COOKIE_MAX_AGE_SECONDS * 1000 ? id : null;
}
