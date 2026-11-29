import "server-only";
import crypto from "node:crypto";
import { hmacHex, timingSafeEqualHex } from "./hkdf";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const HEX_SECRET_RE = /^[0-9a-fA-F]{64,}$/;
const NONCE_HEX_RE = /^[0-9a-f]{64}$/;

type HeaderSource = Headers | Readonly<Record<string, string | undefined>>;

function getHeader(headers: HeaderSource, name: string): string | undefined {
  if (headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return v;
    }
  }
  return undefined;
}

function getSecretBuffer(csrfSecretHex: string): Buffer {
  if (!HEX_SECRET_RE.test(csrfSecretHex)) {
    throw new Error("CSRF_SECRET must be at least 64 hex characters (32 bytes).");
  }
  return Buffer.from(csrfSecretHex, "hex");
}

export function generateCsrfToken(csrfSecretHex: string): string {
  const secretBuf = getSecretBuffer(csrfSecretHex);
  const nonce = crypto.randomBytes(32).toString("hex");
  const signature = hmacHex(secretBuf, `csrf:${nonce}`);
  return `${nonce}.${signature}`;
}

function parseCsrfParts(token: string | undefined): { nonce: string; signature: string } | null {
  if (!token) {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 2) {
    return null;
  }
  const nonce = parts.at(0);
  const signature = parts.at(1);
  if (!nonce || !signature || !NONCE_HEX_RE.test(nonce) || !NONCE_HEX_RE.test(signature)) {
    return null;
  }
  return { nonce, signature };
}

export function verifyCsrfTokenFormatAndMac(
  token: string | undefined,
  csrfSecretHex: string,
): boolean {
  const parts = parseCsrfParts(token);
  if (!parts) {
    return false;
  }
  const secretBuf = getSecretBuffer(csrfSecretHex);
  const expectedSig = hmacHex(secretBuf, `csrf:${parts.nonce}`);
  return timingSafeEqualHex(parts.signature, expectedSig);
}

export interface VerifyCsrfRequestInput {
  method: string;
  headers: HeaderSource;
  cookieToken: string | undefined;
  allowedOrigin: string;
  csrfSecretHex: string;
  requireJsonContentType?: boolean;
}

export type VerifyCsrfResult = { ok: true } | { ok: false; reason: string };

export function verifyCsrfRequest(input: VerifyCsrfRequestInput): VerifyCsrfResult {
  const method = input.method.toUpperCase();
  if (SAFE_METHODS.has(method)) {
    return { ok: true };
  }

  if (input.requireJsonContentType !== false) {
    const contentType = getHeader(input.headers, "content-type")?.trim().toLowerCase() ?? "";
    const mediaType = contentType.split(";").at(0)?.trim();
    if (mediaType !== "application/json") {
      return { ok: false, reason: "INVALID_CONTENT_TYPE" };
    }
  }

  const secFetchSite = getHeader(input.headers, "sec-fetch-site")?.trim().toLowerCase();
  if (secFetchSite !== undefined && secFetchSite !== "same-origin") {
    return { ok: false, reason: "CROSS_SITE_FETCH" };
  }

  const canonicalAllowed = new URL(input.allowedOrigin).origin;
  const originHeader = getHeader(input.headers, "origin")?.trim();
  const refererHeader = getHeader(input.headers, "referer")?.trim();

  if (originHeader) {
    try {
      if (new URL(originHeader).origin !== canonicalAllowed) {
        return { ok: false, reason: "ORIGIN_MISMATCH" };
      }
    } catch {
      return { ok: false, reason: "ORIGIN_INVALID" };
    }
  } else if (refererHeader) {
    try {
      if (new URL(refererHeader).origin !== canonicalAllowed) {
        return { ok: false, reason: "REFERER_MISMATCH" };
      }
    } catch {
      return { ok: false, reason: "REFERER_INVALID" };
    }
  } else {
    return { ok: false, reason: "MISSING_ORIGIN" };
  }

  const headerToken = getHeader(input.headers, "x-csrf-token")?.trim();
  const cookieParts = parseCsrfParts(input.cookieToken);
  const headerParts = parseCsrfParts(headerToken);
  if (!cookieParts || !headerParts) {
    return { ok: false, reason: "CSRF_TOKEN_MISSING_OR_MALFORMED" };
  }

  if (
    !verifyCsrfTokenFormatAndMac(input.cookieToken, input.csrfSecretHex) ||
    !verifyCsrfTokenFormatAndMac(headerToken, input.csrfSecretHex)
  ) {
    return { ok: false, reason: "CSRF_TOKEN_INVALID_SIGNATURE" };
  }

  const nonceMatches = timingSafeEqualHex(cookieParts.nonce, headerParts.nonce);
  const sigMatches = timingSafeEqualHex(cookieParts.signature, headerParts.signature);
  if (!nonceMatches || !sigMatches) {
    return { ok: false, reason: "CSRF_TOKEN_MISMATCH" };
  }

  return { ok: true };
}
