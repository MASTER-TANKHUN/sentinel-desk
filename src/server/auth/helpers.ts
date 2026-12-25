import "server-only";
import crypto from "node:crypto";
import type { z } from "zod";
import { getServerEnv } from "@/env";
import { HKDF_PURPOSES, hmacHex, isValidHexSecret32B } from "@/server/security/hkdf";
import {
  extractClientIp,
  hashIp,
  normalizeIpForRateLimit,
  type TrustProxyMode,
} from "@/server/security/ip";
import { deriveServerPurposeKey } from "@/server/security/runtime";

export const DEFAULT_MAX_AUTH_BODY_BYTES = 10_240;

export function normalizeEmail(raw: string): string {
  return raw.normalize("NFKC").trim().toLowerCase();
}

export function hmacEmail(email: string, emailHmacSecretHex: string): string {
  if (!isValidHexSecret32B(emailHmacSecretHex)) {
    throw new Error("EMAIL_HMAC_SECRET must be an even-length hex string (>= 64 hex chars).");
  }
  return hmacHex(Buffer.from(emailHmacSecretHex, "hex"), `email:v1:${normalizeEmail(email)}`);
}

export function hashTokenSha256(token: string): string {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

export function generateOpaqueToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

export function computeRefreshTokenMac(sid: string, secret: string, macKey: Buffer): string {
  return hmacHex(macKey, `refresh:v1:${sid}:${secret}`);
}

export function formatRefreshCookieValue(sid: string, secret: string): string {
  return `${sid}.${secret}`;
}

const SAFE_REFRESH_SID_RE = /^sid_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SAFE_REFRESH_SECRET_RE = /^[A-Za-z0-9_-]{32,128}$/;

export function parseRefreshCookieValue(
  raw: string | undefined,
): { sid: string; secret: string } | null {
  if (!raw) {
    return null;
  }
  const dotIdx = raw.indexOf(".");
  if (dotIdx <= 0 || dotIdx === raw.length - 1 || raw.indexOf(".", dotIdx + 1) !== -1) {
    return null;
  }
  const sid = raw.slice(0, dotIdx);
  const secret = raw.slice(dotIdx + 1);
  // X-02 / M10e: Strict sid & secret charset prevents Firestore documentPath traversal / 500s
  if (!SAFE_REFRESH_SID_RE.test(sid) || !SAFE_REFRESH_SECRET_RE.test(secret)) {
    return null;
  }
  return { sid, secret };
}

/**
 * F-04 / M8 (D1=C): Normalizes User-Agent to stable browser family + OS + form-factor
 * so routine browser auto-updates (e.g. Chrome 130 -> 131) never invalidate live sessions.
 */
export function normalizeUaFamily(userAgent: string): string {
  const summary = summarizeUserAgent(userAgent);
  if (summary === "Unknown Client") {
    return "unknown";
  }
  if (summary === "CLI / Automated") {
    return "cli";
  }
  const lower = userAgent.toLowerCase();
  const isMobile =
    lower.includes("mobile") ||
    lower.includes("android") ||
    lower.includes("iphone") ||
    lower.includes("ipad");
  return `${summary} / ${isMobile ? "mobile" : "desktop"}`;
}

export function computeUaHash(userAgent: string, uaKey: Buffer): string {
  const family = normalizeUaFamily(userAgent);
  return hmacHex(uaKey, `ua:v2:${family}`);
}

export function summarizeUserAgent(userAgent: string): string {
  const ua = userAgent.trim();
  if (ua.length === 0) {
    return "Unknown Client";
  }
  const lower = ua.toLowerCase();
  if (
    lower.includes("curl/") ||
    lower.includes("python") ||
    lower.includes("postman") ||
    lower.includes("httpie") ||
    lower.includes("go-http")
  ) {
    return "CLI / Automated";
  }

  let browser = "Browser";
  if (lower.includes("edg/")) browser = "Edge";
  else if (lower.includes("firefox/")) browser = "Firefox";
  else if (lower.includes("chrome/") || lower.includes("chromium/")) browser = "Chrome";
  else if (lower.includes("safari/")) browser = "Safari";

  let os = "Unknown OS";
  if (lower.includes("windows")) os = "Windows";
  else if (lower.includes("iphone") || lower.includes("ipad")) os = "iOS";
  else if (lower.includes("android")) os = "Android";
  else if (lower.includes("mac os") || lower.includes("macintosh")) os = "macOS";
  else if (lower.includes("linux")) os = "Linux";

  return `${browser} / ${os}`;
}

export interface RequestMeta {
  clientIp: string;
  ip64: string;
  ipHash: string;
  uaHash: string;
  userAgentSummary: string;
  requestId: string;
}

export function extractRequestMeta(
  headers: Headers,
  config?: {
    trustProxyMode?: TrustProxyMode;
    trustedProxies?: readonly string[];
    socketIp?: string;
    rejectFallbackToSocket?: boolean;
    ipHmacSecretHex?: string;
    uaKey?: Buffer;
  },
): RequestMeta {
  const env = config?.ipHmacSecretHex && config?.uaKey ? null : getServerEnv();
  const mode = (config?.trustProxyMode ?? env?.TRUST_PROXY_MODE ?? "none") as TrustProxyMode;
  const trustedProxies =
    config?.trustedProxies ??
    (env?.TRUST_PROXY_IPS ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

  const clientIp = extractClientIp(headers, {
    mode,
    trustedProxies,
    socketIp: config?.socketIp,
    rejectFallbackToSocket: config?.rejectFallbackToSocket,
  });
  const ip64 = normalizeIpForRateLimit(clientIp);
  const ipHmacSecret = config?.ipHmacSecretHex ?? env?.IP_HMAC_SECRET ?? "";
  // OPUS-10: Pass raw clientIp (not already-/64 ip64) so IPv6 clients preserve distinct /64 hashes
  const ipHash = hashIp(clientIp, ipHmacSecret);

  const rawUa = headers.get("user-agent") ?? "";
  const uaKey = config?.uaKey ?? deriveServerPurposeKey(HKDF_PURPOSES.UA_HMAC);
  const uaHash = computeUaHash(rawUa, uaKey);
  const userAgentSummary = summarizeUserAgent(rawUa);
  const requestId = headers.get("x-request-id") ?? crypto.randomUUID();

  return { clientIp, ip64, ipHash, uaHash, userAgentSummary, requestId };
}

export type ParseBodyResult<T> =
  | { ok: true; data: T }
  | { ok: false; status: 400 | 413; code: string };

export async function readBoundedJsonBody<T>(
  request: Request,
  schema: z.ZodType<T>,
  maxBytes = DEFAULT_MAX_AUTH_BODY_BYTES,
): Promise<ParseBodyResult<T>> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, code: "PAYLOAD_TOO_LARGE" };
    }
  }

  let rawText: string;
  if (request.body) {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      // Stryker disable next-line BooleanLiteral: stream read loop terminates on reader done
      while (true) {
        const { done, value } = await reader.read();
        // Stryker disable next-line ConditionalExpression: must exit loop when stream completes
        if (done) {
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel();
            return { ok: false, status: 413, code: "PAYLOAD_TOO_LARGE" };
          }
          chunks.push(value);
        }
      }
      rawText = Buffer.concat(chunks, totalBytes).toString("utf8");
    } catch {
      return { ok: false, status: 400, code: "INVALID_JSON" };
    } finally {
      reader.releaseLock();
    }
  } else {
    try {
      rawText = await request.text();
    } catch {
      return { ok: false, status: 400, code: "INVALID_JSON" };
    }
    if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
      return { ok: false, status: 413, code: "PAYLOAD_TOO_LARGE" };
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, status: 400, code: "INVALID_JSON" };
  }

  const validated = schema.safeParse(parsed);
  if (!validated.success) {
    return { ok: false, status: 400, code: "VALIDATION_ERROR" };
  }

  return { ok: true, data: validated.data };
}

export function isFirestoreAlreadyExistsError(err: unknown): boolean {
  if (!err || typeof err !== "object") {
    return false;
  }
  const maybe = err as { code?: unknown; message?: unknown };
  if (maybe.code === 6 || maybe.code === "already-exists" || maybe.code === "ALREADY_EXISTS") {
    return true;
  }
  if (typeof maybe.message === "string" && maybe.message.includes("ALREADY_EXISTS")) {
    return true;
  }
  return false;
}
