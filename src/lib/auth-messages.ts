import "server-only";
import { getTranslations } from "next-intl/server";

const AUTH_ERROR_KEYS = [
  "INVALID_CREDENTIALS",
  "RATE_LIMITED",
  "TURNSTILE_FAILED",
  "WEAK_PASSWORD",
  "PASSWORD_REUSED",
  "INVALID_OR_EXPIRED_TOKEN",
  "VERIFY_PASSWORD_MISMATCH",
  "INVALID_SETUP_TOKEN",
  "INVALID_CHALLENGE",
  "INVALID_MFA_CODE",
  "INVALID_TOTP_CODE",
  "TOTP_ALREADY_ENABLED",
  "STEP_UP_REQUIRED",
  "PASSKEY_VERIFICATION_FAILED",
  "PASSKEY_COUNTER_ANOMALY",
  "PASSKEY_ALREADY_REGISTERED",
  "PASSKEY_LIMIT_REACHED",
  "CSRF_ERROR",
  "GENERIC",
] as const;

export async function getAuthErrorMessages(locale: "en" | "th"): Promise<Record<string, string>> {
  const t = await getTranslations({ locale, namespace: "auth.errors" });
  const map: Record<string, string> = {};
  for (const key of AUTH_ERROR_KEYS) {
    map[key] = t(key);
  }
  return map;
}
