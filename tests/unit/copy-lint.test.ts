import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const BANNED_THAI_PATTERNS: RegExp[] = [
  /ยกระดับ/,
  /ไร้รอยต่อ/,
  /ครบวงจร/,
  /ปลดล็อก/,
  /ปฏิวัติ/,
  /สุดล้ำ/,
  /เหนือระดับ/,
  /พลิกโฉม/,
  /ตอบโจทย์/,
  /ไม่ใช่แค่.+แต่(?:คือ|ยัง)/,
  /ทำการตรวจสอบ/,
  /ดำเนินการตรวจสอบ/,
  /สัมผัสประสบการณ์/,
];

const BANNED_ENGLISH_PATTERNS: RegExp[] = [
  /\bdelve\b/i,
  /\bseamless(?:ly)?\b/i,
  /\btransformative\b/i,
  /\bgroundbreaking\b/i,
  /\belevate\b/i,
  /\bunlock\b/i,
  /\btapestry\b/i,
  /\bnot just\b.+\bbut\b/i,
  /\bin today's rapidly evolving landscape\b/i,
];

// Global Constraint #8: no emoji icons as UI elements
const EMOJI_REGEX = /\p{Extended_Pictographic}/u;

function flattenStrings(obj: unknown, prefix = ""): Array<{ key: string; value: string }> {
  const out: Array<{ key: string; value: string }> = [];
  if (typeof obj === "string") {
    out.push({ key: prefix, value: obj });
  } else if (obj && typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      out.push(...flattenStrings(v, prefix ? `${prefix}.${k}` : k));
    }
  }
  return out;
}

describe("Automated Anti-AI-Slop Copy Lint & Bilingual Key Parity (thai-humanizer + anti-slop-writing)", () => {
  const enRaw = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "messages/en.json"), "utf8"),
  );
  const thRaw = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), "messages/th.json"), "utf8"),
  );

  it("rejects AI-slop clichés and emojis in messages/th.json", () => {
    for (const { key, value } of flattenStrings(thRaw)) {
      for (const pattern of BANNED_THAI_PATTERNS) {
        expect(value, `Banned Thai cliché in ${key}: "${value}"`).not.toMatch(pattern);
      }
      expect(value, `Emoji icon forbidden in ${key}: "${value}"`).not.toMatch(EMOJI_REGEX);
    }
  });

  it("rejects AI-slop clichés and emojis in messages/en.json", () => {
    for (const { key, value } of flattenStrings(enRaw)) {
      for (const pattern of BANNED_ENGLISH_PATTERNS) {
        expect(value, `Banned English cliché in ${key}: "${value}"`).not.toMatch(pattern);
      }
      expect(value, `Emoji icon forbidden in ${key}: "${value}"`).not.toMatch(EMOJI_REGEX);
    }
  });

  it("enforces exact recursive key parity between messages/en.json and messages/th.json", () => {
    const enKeys = flattenStrings(enRaw)
      .map((x) => x.key)
      .sort();
    const thKeys = flattenStrings(thRaw)
      .map((x) => x.key)
      .sort();
    expect(thKeys).toEqual(enKeys);
  });
});
