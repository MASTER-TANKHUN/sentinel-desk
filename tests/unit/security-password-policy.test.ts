import { describe, expect, it } from "vitest";
import {
  MAX_PASSWORD_BYTES,
  MAX_PASSWORD_GRAPHEMES,
  MIN_PASSWORD_LENGTH,
  validatePasswordPolicy,
} from "@/server/security/password-policy";

function makeNonRepeatingAscii(length: number): string {
  const alphabet = "aB3$kL9!mN2@pQ7#rS5%tU8^vW4&xY6*zC1+dE0=fG_hJ";
  let out = "";
  for (let i = 0; i < length; i++) {
    out += alphabet[(i * 7 + Math.floor(i / alphabet.length)) % alphabet.length];
  }
  return out;
}

describe("password-policy security module (NIST 800-63B / ASVS 5.0 V6.2)", () => {
  it("accepts strong 12+ grapheme passphrases at exact min/max boundaries including Unicode/Thai", () => {
    expect(validatePasswordPolicy("aB3$kL9!mN2@")).toEqual({ valid: true });
    expect(validatePasswordPolicy(`${"x".repeat(MAX_PASSWORD_GRAPHEMES - 1)}Z`)).toEqual({
      valid: false,
      reasons: ["COMMON_OR_BREACHED"], // repeated 'x' + 1 char low unique chars caught!
    });
    expect(
      validatePasswordPolicy(makeNonRepeatingAscii(MAX_PASSWORD_GRAPHEMES)), // exact 128 graphemes, non-repeating
    ).toEqual({ valid: true });
    expect(validatePasswordPolicy("amber-falcon-quartz-harbor")).toEqual({ valid: true });
    expect(validatePasswordPolicy("สวัสดีรหัสผ่านปลอดภัยสองศูนย์สองหก")).toEqual({ valid: true });
    expect(validatePasswordPolicy("SentinelDesk#2026!Safe")).toEqual({ valid: true });
    expect(MAX_PASSWORD_BYTES).toBe(512);
  });

  it("rejects zero-width/combining Unicode length bypasses, C0/C1 controls, short/long, and whitespace-only (F21a)", () => {
    expect(validatePasswordPolicy("Ab1!short11")).toEqual({
      valid: false,
      reasons: ["TOO_SHORT"],
    });
    expect(validatePasswordPolicy(makeNonRepeatingAscii(MAX_PASSWORD_GRAPHEMES + 1))).toEqual({
      valid: false,
      reasons: ["TOO_LONG"],
    });
    expect(validatePasswordPolicy(" ".repeat(MIN_PASSWORD_LENGTH))).toEqual({
      valid: false,
      reasons: ["WHITESPACE_ONLY"],
    });
    // Zero-width space U+200B format char
    const zw = validatePasswordPolicy(`a${"\u200b".repeat(11)}`);
    expect(zw.valid).toBe(false);
    if (!zw.valid) {
      expect(zw.reasons).toContain("CONTAINS_CONTROL_CHAR");
    }
    // Combining acute accent U+0301 -> only 1 grapheme cluster!
    const combining = validatePasswordPolicy(`a${"\u0301".repeat(11)}`);
    expect(combining.valid).toBe(false);
    if (!combining.valid) {
      expect(combining.reasons).toContain("TOO_SHORT");
    }
    // C0, DEL, and C1 control characters
    expect(validatePasswordPolicy("ValidPass123\x00!")).toEqual({
      valid: false,
      reasons: ["CONTAINS_CONTROL_CHAR"],
    });
    expect(validatePasswordPolicy("ValidPass123\x1f!")).toEqual({
      valid: false,
      reasons: ["CONTAINS_CONTROL_CHAR"],
    });
    expect(validatePasswordPolicy("ValidPass123\x7f!")).toEqual({
      valid: false,
      reasons: ["CONTAINS_CONTROL_CHAR"],
    });
    expect(validatePasswordPolicy("ValidPass123\u0085!")).toEqual({
      valid: false,
      reasons: ["CONTAINS_CONTROL_CHAR"],
    });
  });

  it("rejects breached stems (even with digits/punctuation), fullwidth NFKC variants, and low-entropy repeats (F21b,c,e)", () => {
    for (const weak of [
      "password123456",
      "Pass_Word-2026!!",
      "welcome12345!",
      "admin1234567!",
      "qwerty123456!",
      "letmein12345!",
      "security1234!",
      "dragon2026!!",
      "monkey9999!!",
      "SENTINELDESK999!",
      "ｐａｓｓｗｏｒｄ１２３４",
      "bbbbbbbbbbbb",
      "abababababab",
    ]) {
      const res = validatePasswordPolicy(weak);
      expect(res.valid, `Expected rejected: ${weak}`).toBe(false);
      if (!res.valid) {
        expect(res.reasons).toContain("COMMON_OR_BREACHED");
      }
    }
  });

  it("rejects user email/displayName (including NFKC fullwidth) and deduplicates reasons (F21c,d)", () => {
    expect(
      validatePasswordPolicy("alice.security2026!", {
        email: "alice.security@sentineldesk.local",
      }),
    ).toEqual({
      valid: false,
      reasons: ["CONTAINS_USER_CONTEXT"],
    });

    // Fullwidth NFKC match against email local-part
    expect(
      validatePasswordPolicy("ａｌｉｃｅ.ｓｅｃｕｒｉｔｙ2026", {
        email: "alice.security@sentineldesk.local",
      }),
    ).toEqual({
      valid: false,
      reasons: ["CONTAINS_USER_CONTEXT"],
    });

    // Matches BOTH email local-part AND displayName -> reason emitted only ONCE (no duplicates)
    expect(
      validatePasswordPolicy("MasterT_alice.sec_2026!", {
        email: "alice.sec@sentineldesk.local",
        displayName: "MasterT",
      }),
    ).toEqual({
      valid: false,
      reasons: ["CONTAINS_USER_CONTEXT"],
    });

    // Delimiter-only / separator-only passwords must NEVER bypass low-entropy check
    for (const delimiterOnly of [
      "------------",
      "____________",
      "............",
      "-._-._-._-._",
      "   ------   ",
      "a-b-a-b-a-b-a-b",
    ]) {
      expect(
        validatePasswordPolicy(delimiterOnly),
        `Delimiter-only password must be rejected: ${delimiterOnly}`,
      ).toEqual({
        valid: false,
        reasons: ["COMMON_OR_BREACHED"],
      });
    }

    // Short (<4 char) local-part or displayName must NOT trigger false positive
    expect(
      validatePasswordPolicy("al_StrongRandomPhrase99", {
        email: "al@x.co",
        displayName: "Bob",
      }),
    ).toEqual({ valid: true });
  });
});
