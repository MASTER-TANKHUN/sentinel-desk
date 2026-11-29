import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { computeAuditKeyVersion } from "../../scripts/generate-audit-keys";

describe("Fix #3 — Stryker/Vitest Isolation, DER Audit Key Fingerprint & Valid Root Not-Found", () => {
  it("scopes default vitest.config.ts strictly to tests/unit so Stryker never triggers Firestore Emulator", () => {
    const unitCfg = fs.readFileSync(path.resolve(process.cwd(), "vitest.config.ts"), "utf8");
    expect(unitCfg).toContain("tests/unit/**/*.test.ts");
    expect(unitCfg).not.toContain('"tests/**/*.test.ts"');
    expect(fs.existsSync(path.resolve(process.cwd(), "vitest.rules.config.ts"))).toBe(true);
  });

  it("computes canonical SPKI DER keyVersion identical across LF, CRLF, and whitespace variants", () => {
    const { publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const lfPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const crlfPem = lfPem.replace(/\n/g, "\r\n");
    const escapedPem = lfPem.trim().replace(/\n/g, "\\n");

    const expectedDerHash = crypto
      .createHash("sha256")
      .update(publicKey.export({ type: "spki", format: "der" }) as Buffer)
      .digest("hex")
      .slice(0, 16);

    const vLf = computeAuditKeyVersion(lfPem);
    const vCrlf = computeAuditKeyVersion(crlfPem);
    const vEscaped = computeAuditKeyVersion(escapedPem);

    expect(vLf).toBe(`ec-p256-${expectedDerHash}`);
    expect(vCrlf).toBe(vLf);
    expect(vEscaped).toBe(vLf);
  });

  it("provides a root not-found page with complete valid HTML document structure", () => {
    const notFoundPath = path.resolve(process.cwd(), "src/app/not-found.tsx");
    expect(fs.existsSync(notFoundPath)).toBe(true);
    const content = fs.readFileSync(notFoundPath, "utf8");
    expect(content).toContain("<html");
    expect(content).toContain("<body");
  });
});
