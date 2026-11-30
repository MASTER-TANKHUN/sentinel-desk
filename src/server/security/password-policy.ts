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

const UNICODE_FORMAT_RE = /\p{Cf}/u;
const GRAPHEME_SEGMENTER = new Intl.Segmenter(undefined, { granularity: "grapheme" });

// Curated root stems from top breached-password corpuses (checked after NFKC + digit/punct stripping)
const BREACHED_ROOT_STEMS = new Set([
  "password",
  "passw0rd",
  "p@ssword",
  "p@ssw0rd",
  "qwerty",
  "qwertyuiop",
  "asdfgh",
  "asdfghjkl",
  "zxcvbn",
  "zxcvbnm",
  "welcome",
  "letmein",
  "admin",
  "administrator",
  "root",
  "superuser",
  "sentineldesk",
  "changeme",
  "iloveyou",
  "football",
  "baseball",
  "basketball",
  "soccer",
  "trustno",
  "dragon",
  "monkey",
  "sunshine",
  "princess",
  "shadow",
  "master",
  "superman",
  "batman",
  "pokemon",
  "starwars",
  "freedom",
  "whatever",
  "charlie",
  "michael",
  "jessica",
  "ashley",
  "daniel",
  "andrew",
  "joshua",
  "matthew",
  "nicole",
  "jennifer",
  "amanda",
  "thomas",
  "robert",
  "jordan",
  "hunter",
  "killer",
  "pepper",
  "ginger",
  "summer",
  "winter",
  "spring",
  "autumn",
  "orange",
  "purple",
  "yellow",
  "silver",
  "golden",
  "diamond",
  "secret",
  "security",
  "secure",
  "access",
  "default",
  "testing",
  "testuser",
  "guest",
  "sample",
  "demo",
  "qwertyasdf",
  "qazwsx",
  "qazwsxedc",
  "abc",
  "abcd",
  "abcdef",
  "abcdefg",
  "abcdefgh",
  "thailand",
  "bangkok",
  "sawasdee",
]);

const BREACHED_NUMERIC_SEQUENCES = new Set([
  "123456789012",
  "1234567890123",
  "012345678901",
  "987654321098",
  "123456123456",
  "123123123123",
  "111222333444",
]);

function hasControlOrFormatCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if ((code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return UNICODE_FORMAT_RE.test(value);
}

function countGraphemes(value: string): number {
  let count = 0;
  for (const _segment of GRAPHEME_SEGMENTER.segment(value)) {
    count += 1;
  }
  return count;
}

function normalizeForBreachCheck(password: string): string {
  return password
    .normalize("NFKC")
    .trim()
    .toLowerCase()
    .replace(/[\s_.-]+/g, "");
}

function extractRootStem(normalized: string): string {
  return normalized.replace(/^[0-9!@#$%^&*?+=~]+/, "").replace(/[0-9!@#$%^&*?+=~]+$/, "");
}

export function validatePasswordPolicy(
  password: string,
  context?: { email?: string; displayName?: string },
): PasswordPolicyResult {
  const reasons = new Set<PasswordPolicyViolation>();
  const graphemeCount = countGraphemes(password);
  const byteLength = Buffer.byteLength(password, "utf8");

  if (graphemeCount < MIN_PASSWORD_LENGTH) {
    reasons.add("TOO_SHORT");
  }
  if (byteLength > MAX_PASSWORD_BYTES) {
    reasons.add("TOO_LONG");
  }
  if (password.trim().length === 0) {
    reasons.add("WHITESPACE_ONLY");
  }
  if (hasControlOrFormatCharacter(password)) {
    reasons.add("CONTAINS_CONTROL_CHAR");
  }

  const nfkcTrimmedLower = password.normalize("NFKC").trim().toLowerCase();
  const normalized = normalizeForBreachCheck(password);
  const rootStem = extractRootStem(normalized);
  const uniqueChars = new Set(Array.from(normalized));
  const uniqueTrimmedChars = new Set(Array.from(nfkcTrimmedLower));

  if (
    (nfkcTrimmedLower.length > 0 &&
      (normalized.length === 0 || uniqueChars.size <= 2 || uniqueTrimmedChars.size <= 2)) ||
    BREACHED_NUMERIC_SEQUENCES.has(normalized) ||
    BREACHED_ROOT_STEMS.has(normalized) ||
    (rootStem.length > 0 && BREACHED_ROOT_STEMS.has(rootStem))
  ) {
    reasons.add("COMMON_OR_BREACHED");
  }

  const nfkcLower = password.normalize("NFKC").toLowerCase();
  if (context?.email) {
    const emailLower = context.email.normalize("NFKC").trim().toLowerCase();
    const localPart = emailLower.split("@").at(0) ?? "";
    if (
      (emailLower.length >= 4 && nfkcLower.includes(emailLower)) ||
      (localPart.length >= 4 && nfkcLower.includes(localPart))
    ) {
      reasons.add("CONTAINS_USER_CONTEXT");
    }
  }
  if (context?.displayName) {
    const nameToken = context.displayName.normalize("NFKC").trim().toLowerCase();
    if (nameToken.length >= 4 && nfkcLower.includes(nameToken)) {
      reasons.add("CONTAINS_USER_CONTEXT");
    }
  }

  if (reasons.size > 0) {
    return { valid: false, reasons: [...reasons] };
  }
  return { valid: true };
}
