import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

function relativeLuminance(hex: string): number {
  const match = hex.match(/^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i);
  if (!match) {
    throw new Error(`Invalid hex color: ${hex}`);
  }
  // WCAG 2.1 / 2.2 exact sRGB linearization threshold (0.04045)
  const channels = [match[1], match[2], match[3]].map((part) => {
    const srgb = Number.parseInt(part as string, 16) / 255;
    return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * (channels[0] ?? 0) + 0.7152 * (channels[1] ?? 0) + 0.0722 * (channels[2] ?? 0);
}

function contrastRatio(fg: string, bg: string): number {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function parseCssBlock(css: string, selectorRegex: RegExp): Record<string, string> {
  const match = css.match(selectorRegex);
  if (!match?.[1]) {
    throw new Error(`Selector block not found: ${selectorRegex}`);
  }
  const tokens: Record<string, string> = {};
  for (const line of match[1].split("\n")) {
    const prop = line.match(/(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;/);
    if (prop?.[1] && prop[2]) {
      tokens[prop[1]] = prop[2];
    }
  }
  return tokens;
}

function blendOverBg(fgHex: string, alpha: number, bgHex: string): string {
  const parse = (hex: string): [number, number, number] => {
    const m = hex.match(/^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i);
    if (!m) {
      throw new Error(`Invalid hex color: ${hex}`);
    }
    return [
      Number.parseInt(m[1] as string, 16),
      Number.parseInt(m[2] as string, 16),
      Number.parseInt(m[3] as string, 16),
    ];
  };
  const [fr, fg, fb] = parse(fgHex);
  const [br, bg, bb] = parse(bgHex);
  const mix = (f: number, b: number) =>
    Math.round(f * alpha + b * (1 - alpha))
      .toString(16)
      .padStart(2, "0");
  return `#${mix(fr, br)}${mix(fg, bg)}${mix(fb, bb)}`;
}

function parseLineStrongAlpha(css: string, selectorRegex: RegExp): number {
  const match = css.match(selectorRegex);
  if (!match?.[1]) {
    throw new Error(`Selector block not found: ${selectorRegex}`);
  }
  const prop = match[1].match(/--line-strong:\s*color-mix\(\s*in srgb,\s*var\(--ink\)\s*(\d+)%,/);
  if (!prop?.[1]) {
    throw new Error("color-mix token --line-strong not found");
  }
  return Number.parseFloat(prop[1]) / 100;
}

describe("WCAG 2.2 AA Token Contrast Gate (Light & Dark Modes + Non-Text Focus & Control Borders)", () => {
  const css = fs.readFileSync(path.resolve(process.cwd(), "src/styles/tokens.css"), "utf8");
  const light = parseCssBlock(css, /:root\s*\{([\s\S]*?)\n\}/);
  const dark = parseCssBlock(css, /\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/);
  const lightLineStrongAlpha = parseLineStrongAlpha(css, /:root\s*\{([\s\S]*?)\n\}/);
  const darkLineStrongAlpha = parseLineStrongAlpha(css, /\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/);

  const textTokens = [
    "--ink",
    "--muted",
    "--accent-ink",
    "--sev-critical",
    "--sev-high",
    "--sev-medium",
    "--sev-low",
    "--status-verified",
  ] as const;

  const surfaces = ["--paper", "--surface", "--paper-2"] as const;

  it("ensures every Light Mode text token >= 4.5:1 and focus --accent >= 3.0:1 on all light surfaces", () => {
    for (const surface of surfaces) {
      const bg = light[surface] as string;
      expect(bg).toBeDefined();
      for (const token of textTokens) {
        const fg = light[token] as string;
        expect(fg).toBeDefined();
        const ratio = contrastRatio(fg, bg);
        expect(
          ratio,
          `Light ${token} (${fg}) on ${surface} (${bg}) = ${ratio.toFixed(2)}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
      const focusRatio = contrastRatio(light["--accent"] as string, bg);
      expect(
        focusRatio,
        `Light --accent focus ring on ${surface} = ${focusRatio.toFixed(2)}`,
      ).toBeGreaterThanOrEqual(3.0);

      // WCAG 1.4.11 Non-Text Contrast >= 3.0:1 for interactive borders (--line-strong)
      const borderHex = blendOverBg(light["--ink"] as string, lightLineStrongAlpha, bg);
      const borderRatio = contrastRatio(borderHex, bg);
      expect(
        borderRatio,
        `Light --line-strong (${borderHex}) on ${surface} = ${borderRatio.toFixed(2)}`,
      ).toBeGreaterThanOrEqual(3.0);
    }
    const btnRatio = contrastRatio(
      light["--accent-contrast"] as string,
      light["--accent-fill"] as string,
    );
    expect(btnRatio, `Light button contrast = ${btnRatio.toFixed(2)}`).toBeGreaterThanOrEqual(4.5);
  });

  it("ensures every Dark Mode text token >= 4.5:1 and focus --accent >= 3.0:1 on all dark surfaces", () => {
    for (const surface of surfaces) {
      const bg = dark[surface] as string;
      expect(bg).toBeDefined();
      for (const token of textTokens) {
        const fg = dark[token] as string;
        expect(fg).toBeDefined();
        const ratio = contrastRatio(fg, bg);
        expect(
          ratio,
          `Dark ${token} (${fg}) on ${surface} (${bg}) = ${ratio.toFixed(2)}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
      const focusRatio = contrastRatio(dark["--accent"] as string, bg);
      expect(
        focusRatio,
        `Dark --accent focus ring on ${surface} = ${focusRatio.toFixed(2)}`,
      ).toBeGreaterThanOrEqual(3.0);

      const borderHex = blendOverBg(dark["--ink"] as string, darkLineStrongAlpha, bg);
      const borderRatio = contrastRatio(borderHex, bg);
      expect(
        borderRatio,
        `Dark --line-strong (${borderHex}) on ${surface} = ${borderRatio.toFixed(2)}`,
      ).toBeGreaterThanOrEqual(3.0);
    }
    const btnRatio = contrastRatio(
      dark["--accent-contrast"] as string,
      dark["--accent-fill"] as string,
    );
    expect(btnRatio, `Dark button contrast = ${btnRatio.toFixed(2)}`).toBeGreaterThanOrEqual(4.5);
    expect(css).toContain("@media (prefers-color-scheme: dark)");
  });
});
