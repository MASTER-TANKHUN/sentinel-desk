import "server-only";

export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_BYTES = 128;

export type PasswordPolicyViolation =
  | "TOO_SHORT"
  | "TOO_LONG"
  | "WHITESPACE_ONLY"
  | "CONTAINS_CONTROL_CHAR"
  | "COMMON_OR_BREACHED"
  | "CONTAINS_USER_CONTEXT";

export type PasswordPolicyResult =
  | { valid: true }
  | { valid: false; reasons: PasswordPolicyViolation[] };

// Curated subset of high-frequency breached & dictionary passwords (12+ chars & common stems)
const BREACHED_PASSWORD_STEMS = new Set([
  "password",
  "password123",
  "password1234",
  "password12345",
  "password123456",
  "123456789012",
  "1234567890123",
  "qwertyuiopas",
  "qwerty123456",
  "letmein12345",
  "welcome12345",
  "admin1234567",
  "administrator",
  "sentineldesk",
  "changeme1234",
  "iloveyou1234",
  "football1234",
  "trustno12345",
  "abc123456789",
  "aaaaaaaaaaaa",
  "000000000000",
  "111111111111",
  "p@ssw0rd1234",
  "passw0rd1234",
  "security1234",
]);

function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if ((code >= 0x00 && code <= 0x1f) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function normalizeForBreachCheck(password: string): string {
  return password
    .trim()
    .toLowerCase()
    .replace(/[\s_.-]+/g, "");
}

export function validatePasswordPolicy(
  password: string,
  context?: { email?: string; displayName?: string },
): PasswordPolicyResult {
  const reasons: PasswordPolicyViolation[] = [];
  const charCount = Array.from(password).length;
  const byteLength = Buffer.byteLength(password, "utf8");

  if (charCount < MIN_PASSWORD_LENGTH) {
    reasons.push("TOO_SHORT");
  }
  if (byteLength > MAX_PASSWORD_BYTES) {
    reasons.push("TOO_LONG");
  }
  if (password.trim().length === 0) {
    reasons.push("WHITESPACE_ONLY");
  }
  if (hasControlCharacter(password)) {
    reasons.push("CONTAINS_CONTROL_CHAR");
  }

  const normalized = normalizeForBreachCheck(password);
  const strippedTrailingDigitsAndSymbols = normalized.replace(/[0-9!@#$%^&*]+$/, "");
  if (
    BREACHED_PASSWORD_STEMS.has(normalized) ||
    BREACHED_PASSWORD_STEMS.has(strippedTrailingDigitsAndSymbols)
  ) {
    reasons.push("COMMON_OR_BREACHED");
  }

  const lowerPassword = password.toLowerCase();
  if (context?.email) {
    const emailLower = context.email.trim().toLowerCase();
    const localPart = emailLower.split("@").at(0) ?? "";
    if (
      (emailLower.length >= 4 && lowerPassword.includes(emailLower)) ||
      (localPart.length >= 4 && lowerPassword.includes(localPart))
    ) {
      reasons.push("CONTAINS_USER_CONTEXT");
    }
  }
  if (context?.displayName) {
    const nameToken = context.displayName.trim().toLowerCase();
    if (nameToken.length >= 4 && lowerPassword.includes(nameToken)) {
      reasons.push("CONTAINS_USER_CONTEXT");
    }
  }

  if (reasons.length > 0) {
    return { valid: false, reasons };
  }
  return { valid: true };
}
