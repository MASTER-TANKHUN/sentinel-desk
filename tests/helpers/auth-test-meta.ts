import crypto from "node:crypto";
import { extractRequestMeta, type RequestMeta } from "@/server/auth/helpers";

export const TEST_DEFAULT_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36";

/**
 * Shared test RequestMeta factory backed by real `extractRequestMeta()` so unit tests
 * always exercise real IP/64 normalization, IP HMAC hashing, and UA hashing (B0.4).
 */
export function makeTestRequestMeta(options: {
  ip?: string;
  ua?: string;
  requestId?: string;
  ipHmacSecretHex: string;
  uaKey: Buffer;
}): RequestMeta {
  const ip = options.ip ?? "198.51.100.10";
  const ua = options.ua ?? TEST_DEFAULT_UA;
  const reqId = options.requestId ?? `req_${crypto.randomUUID()}`;
  return extractRequestMeta(
    new Headers({
      "user-agent": ua,
      "x-request-id": reqId,
      "x-vercel-forwarded-for": ip,
    }),
    {
      trustProxyMode: "vercel",
      ipHmacSecretHex: options.ipHmacSecretHex,
      uaKey: options.uaKey,
    },
  );
}

/**
 * OPUS-24: Captures issued verification/reset tokens via `deps.onTokenIssued` for test harnesses
 * without exposing raw secret tokens in production service return values.
 */
export function createTokenCapture() {
  let verifyToken: string | undefined;
  let resetToken: string | undefined;
  return {
    onTokenIssued: (purpose: "verify_email" | "reset_password", token: string) => {
      if (purpose === "verify_email") {
        verifyToken = token;
      } else {
        resetToken = token;
      }
    },
    consumeVerifyToken: (): string | undefined => {
      const value = verifyToken;
      verifyToken = undefined;
      return value;
    },
    consumeResetToken: (): string | undefined => {
      const value = resetToken;
      resetToken = undefined;
      return value;
    },
  };
}
