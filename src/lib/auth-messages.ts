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
  "VERIFY_PASS_INVALID",
  "INVALID_SETUP_TOKEN",
  "INVALID_CHALLENGE",
  "INVALID_MFA_CODE",
  "INVALID_TOTP_CODE",
  "TOTP_ALREADY_ENABLED",
  "TOTP_NOT_ENABLED",
  "STEP_UP_REQUIRED",
  "MFA_RECOVERY_PROBATION",
  "EMAIL_CHANGE_COOLDOWN",
  "PASSKEY_VERIFICATION_FAILED",
  "PASSKEY_COUNTER_ANOMALY",
  "PASSKEY_ALREADY_REGISTERED",
  "PASSKEY_LIMIT_REACHED",
  "NO_PASSKEYS_ENROLLED",
  "CANNOT_REMOVE_LAST_MFA_FACTOR",
  "LAST_ADMIN_PROTECTED",
  "CANNOT_SELF_SUSPEND",
  "CANNOT_SELF_DEMOTE",
  "USER_DELETING",
  "ADMIN_IP_NOT_ALLOWED",
  "FORBIDDEN",
  "UNAUTHORIZED",
  "VALIDATION_ERROR",
  "NOT_FOUND",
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
