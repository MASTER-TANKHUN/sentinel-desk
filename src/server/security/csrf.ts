import "server-only";
import crypto from "node:crypto";
import { hmacHex, isValidHexSecret32B, timingSafeEqualHex } from "./hkdf";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const NONCE_HEX_RE = /^[0-9a-f]{64}$/;
const DEFAULT_SESSION_BINDING = "anon";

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
  if (!isValidHexSecret32B(csrfSecretHex)) {
    throw new Error("CSRF_SECRET must be an even-length hex string (>= 64 hex chars).");
  }
  return Buffer.from(csrfSecretHex, "hex");
}

function assertCanonicalAllowedOrigin(allowedOrigin: string): string {
  let parsed: URL;
  try {
    parsed = new URL(allowedOrigin);
  } catch {
    throw new Error("Invalid allowedOrigin URL for CSRF verification.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("CSRF allowedOrigin must use http:// or https://.");
  }
  return parsed.origin;
}

export function generateCsrfToken(
  csrfSecretHex: string,
  sessionBinding = DEFAULT_SESSION_BINDING,
): string {
  const secretBuf = getSecretBuffer(csrfSecretHex);
  const nonce = crypto.randomBytes(32).toString("hex");
  const signature = hmacHex(secretBuf, `csrf:v1:${sessionBinding}:${nonce}`);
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
  sessionBinding = DEFAULT_SESSION_BINDING,
): boolean {
  const parts = parseCsrfParts(token);
  if (!parts) {
    return false;
  }
  const secretBuf = getSecretBuffer(csrfSecretHex);
  const expectedSig = hmacHex(secretBuf, `csrf:v1:${sessionBinding}:${parts.nonce}`);
  return timingSafeEqualHex(parts.signature, expectedSig);
}

export interface VerifyCsrfRequestInput {
  method: string;
  headers: HeaderSource;
  cookieToken: string | undefined;
  allowedOrigin: string;
  csrfSecretHex: string;
  sessionBinding?: string;
  requireJsonContentType?: boolean;
}

export type VerifyCsrfResult = { ok: true } | { ok: false; reason: string };

export type VerifyCsrfPrerequisitesInput = Omit<
  VerifyCsrfRequestInput,
  "csrfSecretHex" | "sessionBinding"
>;

/**
 * Pure in-memory structural CSRF check (0 DB reads): Content-Type, Sec-Fetch-Site, exact Origin/Referer,
 * double-submit cookie/header presence, 64-hex format, and constant-time equality.
 */
export function verifyCsrfPrerequisites(input: VerifyCsrfPrerequisitesInput): VerifyCsrfResult {
  const method = input.method.toUpperCase();
  if (SAFE_METHODS.has(method)) {
    return { ok: true };
  }

  const canonicalAllowed = assertCanonicalAllowedOrigin(input.allowedOrigin);

  if (input.requireJsonContentType !== false) {
    const contentType = getHeader(input.headers, "content-type")?.trim().toLowerCase() ?? "";
    if (contentType.includes(",")) {
      return { ok: false, reason: "INVALID_CONTENT_TYPE" };
    }
    const mediaType = contentType.split(";").at(0)?.trim();
    if (mediaType !== "application/json") {
      return { ok: false, reason: "INVALID_CONTENT_TYPE" };
    }
  }

  const secFetchSite = getHeader(input.headers, "sec-fetch-site")?.trim().toLowerCase();
  if (secFetchSite !== undefined && secFetchSite !== "same-origin") {
    return { ok: false, reason: "CROSS_SITE_FETCH" };
  }

  const originHeader = getHeader(input.headers, "origin")?.trim();
  const refererHeader = getHeader(input.headers, "referer")?.trim();

  if (originHeader) {
    // RFC 6454 exact Origin string match (rejects userinfo, paths, trailing slashes)
    if (originHeader !== canonicalAllowed) {
      return { ok: false, reason: "ORIGIN_MISMATCH" };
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

  const nonceMatches = timingSafeEqualHex(cookieParts.nonce, headerParts.nonce);
  const sigMatches = timingSafeEqualHex(cookieParts.signature, headerParts.signature);
  if (!nonceMatches || !sigMatches) {
    return { ok: false, reason: "CSRF_TOKEN_MISMATCH" };
  }

  return { ok: true };
}

export function verifyCsrfRequest(input: VerifyCsrfRequestInput): VerifyCsrfResult {
  const method = input.method.toUpperCase();
  if (SAFE_METHODS.has(method)) {
    return { ok: true };
  }

  const prereq = verifyCsrfPrerequisites(input);
  if (!prereq.ok) {
    return prereq;
  }

  const sessionBinding = input.sessionBinding ?? DEFAULT_SESSION_BINDING;
  const headerToken = getHeader(input.headers, "x-csrf-token")?.trim();
  if (
    !verifyCsrfTokenFormatAndMac(input.cookieToken, input.csrfSecretHex, sessionBinding) ||
    !verifyCsrfTokenFormatAndMac(headerToken, input.csrfSecretHex, sessionBinding)
  ) {
    return { ok: false, reason: "CSRF_TOKEN_INVALID_SIGNATURE" };
  }

  return { ok: true };
}
