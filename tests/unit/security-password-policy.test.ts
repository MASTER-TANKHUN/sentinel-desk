import { describe, expect, it } from "vitest";
import {
  MAX_PASSWORD_BYTES,
  MIN_PASSWORD_LENGTH,
  validatePasswordPolicy,
} from "@/server/security/password-policy";

describe("password-policy security module (NIST 800-63B / ASVS 5.0 V6.2)", () => {
  it("accepts strong 12+ character passphrases at exact min/max boundaries including Unicode/Thai", () => {
    expect(validatePasswordPolicy("aB3$kL9!mN2@")).toEqual({ valid: true }); // exact 12 chars
    expect(validatePasswordPolicy(`${"x".repeat(MAX_PASSWORD_BYTES - 1)}Z`)).toEqual({
      valid: true,
    }); // exact 128 bytes
    expect(validatePasswordPolicy("correct horse battery staple")).toEqual({ valid: true });
    expect(validatePasswordPolicy("สวัสดีรหัสผ่านปลอดภัยสองศูนย์สองหก")).toEqual({ valid: true });
    expect(validatePasswordPolicy("SentinelDesk#2026!Safe")).toEqual({ valid: true });
  });

  it("rejects passwords shorter than 12 chars, over 128 bytes, whitespace-only, or containing control chars", () => {
    expect(validatePasswordPolicy("Ab1!short11")).toEqual({
      valid: false,
      reasons: ["TOO_SHORT"],
    });
    expect(validatePasswordPolicy("x".repeat(MAX_PASSWORD_BYTES + 1))).toEqual({
      valid: false,
      reasons: ["TOO_LONG"],
    });
    expect(validatePasswordPolicy(" ".repeat(MIN_PASSWORD_LENGTH))).toEqual({
      valid: false,
      reasons: ["WHITESPACE_ONLY"],
    });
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
  });

  it("rejects breached/common passwords (including case, separator, and trailing-digit variants)", () => {
    expect(validatePasswordPolicy("password123456")).toEqual({
      valid: false,
      reasons: ["COMMON_OR_BREACHED"],
    });
    expect(validatePasswordPolicy("Pass_Word-2026!!")).toEqual({
      valid: false,
      reasons: ["COMMON_OR_BREACHED"],
    });
    expect(validatePasswordPolicy("SENTINELDESK999!")).toEqual({
      valid: false,
      reasons: ["COMMON_OR_BREACHED"],
    });
  });

  it("rejects passwords containing user email local-part or displayName (>= 4 chars) without false-positiving on short names", () => {
    expect(
      validatePasswordPolicy("alice.security2026!", {
        email: "alice.security@sentineldesk.local",
      }),
    ).toEqual({
      valid: false,
      reasons: ["CONTAINS_USER_CONTEXT"],
    });

    expect(
      validatePasswordPolicy("MyMasterTDeskPass99", {
        displayName: "MasterT",
      }),
    ).toEqual({
      valid: false,
      reasons: ["CONTAINS_USER_CONTEXT"],
    });

    // Short (<4 char) local-part or displayName must NOT trigger false positive
    expect(
      validatePasswordPolicy("al_StrongRandomPhrase99", {
        email: "al@x.co",
        displayName: "Bob",
      }),
    ).toEqual({ valid: true });
  });
});
