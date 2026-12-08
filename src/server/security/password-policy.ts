import "server-only";
import { BREACHED_EXACT_NORMALIZED, BREACHED_ROOT_STEMS } from "./data/breached-corpus";

export const MIN_PASSWORD_LENGTH = 12;
// EX-E / D7: 512 UTF-8 bytes & 128 graphemes allows >= 64-grapheme Thai passphrases with combining marks
export const MAX_PASSWORD_BYTES = 512;
export const MAX_PASSWORD_GRAPHEMES = 128;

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

const LEET_MAP: Record<string, string> = {
  "@": "a",
  "4": "a",
  "8": "b",
  "3": "e",
  "1": "i",
  "!": "i",
  "0": "o",
  $: "s",
  "5": "s",
  "7": "t",
};

// Standard US QWERTY coordinate grid (row, col) with shifted-key folding for keyboard-walk detection
const QWERTY_ROWS = ["`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./"] as const;

const SHIFTED_TO_BASE: Record<string, string> = {
  "~": "`",
  "!": "1",
  "@": "2",
  "#": "3",
  $: "4",
  "%": "5",
  "^": "6",
  "&": "7",
  "*": "8",
  "(": "9",
  ")": "0",
  _: "-",
  "+": "=",
  "{": "[",
  "}": "]",
  "|": "\\",
  ":": ";",
  '"': "'",
  "<": ",",
  ">": ".",
  "?": "/",
};

const QWERTY_COORDS = new Map<string, readonly [number, number]>();
for (let r = 0; r < QWERTY_ROWS.length; r++) {
  const row = QWERTY_ROWS[r] ?? "";
  for (let c = 0; c < row.length; c++) {
    QWERTY_COORDS.set(row[c] as string, [r, c]);
  }
}

function toBaseQwertyChar(ch: string): string {
  const lower = ch.toLowerCase();
  return SHIFTED_TO_BASE[lower] ?? lower;
}

function isQwertyAdjacent(a: string, b: string): boolean {
  const ca = QWERTY_COORDS.get(toBaseQwertyChar(a));
  const cb = QWERTY_COORDS.get(toBaseQwertyChar(b));
  if (!ca || !cb) {
    return false;
  }
  const dr = Math.abs(ca[0] - cb[0]);
  const dc = Math.abs(ca[1] - cb[1]);
  return dr <= 1 && dc <= 1;
}

/**
 * Detects keyboard walks (rows, columns, diagonals, zigzags like `1q2w3e4r5t6y`, `zaq12wsxcde3`,
 * `1qaz2wsx3edc`, `qazwsxedcrfv`, `qwertyuiop12`), monotonic digit/alpha sequences (`098765432109`),
 * and repeated chunks (`abc123abc123`, `qwertyqwerty`).
 */
export function isKeyboardWalkOrSequentialPattern(raw: string): boolean {
  const s = raw.normalize("NFKC").trim().toLowerCase();
  if (s.length < 8) {
    return false;
  }

  // 1. Repeated chunk detection (e.g. abc123abc123, qwertyqwerty, 123412341234)
  for (let period = 1; period <= Math.floor(s.length / 2); period++) {
    if (s.length % period === 0 && s.slice(0, period).repeat(s.length / period) === s) {
      return true;
    }
  }

  // 2. Monotonic ascending/descending codepoint sequence covering >= 75% of transitions (e.g. 098765432109)
  let seqTransitions = 0;
  let qwertyAdjacentTransitions = 0;
  let longestWalkRun = 1;
  let currentWalkRun = 1;

  for (let i = 1; i < s.length; i++) {
    const prev = s[i - 1] as string;
    const curr = s[i] as string;
    const diff = curr.charCodeAt(0) - prev.charCodeAt(0);
    if (diff === 1 || diff === -1 || diff === 0) {
      seqTransitions += 1;
    }
    if (isQwertyAdjacent(prev, curr)) {
      qwertyAdjacentTransitions += 1;
      currentWalkRun += 1;
      if (currentWalkRun > longestWalkRun) {
        longestWalkRun = currentWalkRun;
      }
    } else {
      currentWalkRun = 1;
    }
  }

  const totalTransitions = s.length - 1;
  if (seqTransitions / totalTransitions >= 0.75) {
    return true;
  }
  if (qwertyAdjacentTransitions / totalTransitions >= 0.65) {
    return true;
  }
  if (longestWalkRun >= 10 && longestWalkRun / s.length >= 0.75) {
    return true;
  }
  return false;
}

function unleet(value: string): string {
  let out = "";
  for (const ch of value) {
    out += LEET_MAP[ch] ?? ch;
  }
  return out;
}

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
  context?: {
    email?: string;
    displayName?: string;
    /** Optional pluggable breach-check hook (e.g. external HIBP k-anonymity check) */
    isBreached?: (normalizedPassword: string) => boolean;
  },
): PasswordPolicyResult {
  const reasons = new Set<PasswordPolicyViolation>();
  const graphemeCount = countGraphemes(password);
  const byteLength = Buffer.byteLength(password, "utf8");

  if (graphemeCount < MIN_PASSWORD_LENGTH) {
    reasons.add("TOO_SHORT");
  }
  if (byteLength > MAX_PASSWORD_BYTES || graphemeCount > MAX_PASSWORD_GRAPHEMES) {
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
  const unleetedRoot = extractRootStem(unleet(normalized));
  const unleetedFromStem = rootStem.length > 0 ? unleet(rootStem) : "";
  const uniqueChars = new Set(Array.from(normalized));
  const uniqueTrimmedChars = new Set(Array.from(nfkcTrimmedLower));

  if (
    (nfkcTrimmedLower.length > 0 &&
      (normalized.length === 0 || uniqueChars.size <= 2 || uniqueTrimmedChars.size <= 2)) ||
    BREACHED_EXACT_NORMALIZED.has(normalized) ||
    BREACHED_ROOT_STEMS.has(normalized) ||
    (rootStem.length > 0 && BREACHED_ROOT_STEMS.has(rootStem)) ||
    (unleetedRoot.length > 0 && BREACHED_ROOT_STEMS.has(unleetedRoot)) ||
    (unleetedFromStem.length > 0 && BREACHED_ROOT_STEMS.has(unleetedFromStem)) ||
    isKeyboardWalkOrSequentialPattern(password) ||
    context?.isBreached?.(normalized) === true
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
