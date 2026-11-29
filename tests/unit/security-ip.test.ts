import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { extractClientIp, hashIp, normalizeIpForRateLimit } from "@/server/security/ip";

const TEST_SECRET = "a".repeat(64);

describe("ip security module", () => {
  describe("extractClientIp", () => {
    it("ignores spoofed proxy headers when mode is none", () => {
      const headers = new Headers({
        "x-forwarded-for": "1.2.3.4",
        "x-real-ip": "5.6.7.8",
        "x-vercel-forwarded-for": "9.10.11.12",
      });
      expect(extractClientIp(headers, { mode: "none", socketIp: "127.0.0.1" })).toBe("127.0.0.1");
      expect(extractClientIp(headers, { mode: "none" })).toBe("unknown");
    });

    it("trusts first valid entry in x-vercel-forwarded-for (Headers or plain object) and ignores forged x-forwarded-for", () => {
      const headers = new Headers({
        "x-forwarded-for": "198.51.100.99",
        "x-vercel-forwarded-for": "203.0.113.42, 10.0.0.1",
      });
      expect(extractClientIp(headers, { mode: "vercel" })).toBe("203.0.113.42");
      expect(
        extractClientIp({ "X-Vercel-Forwarded-For": "198.51.100.77" }, { mode: "vercel" }),
      ).toBe("198.51.100.77");
    });

    it("falls back to x-real-ip then socketIp then unknown in vercel mode", () => {
      expect(extractClientIp(new Headers({ "x-real-ip": "203.0.113.7" }), { mode: "vercel" })).toBe(
        "203.0.113.7",
      );
      expect(
        extractClientIp(new Headers({ "x-forwarded-for": "198.51.100.99" }), {
          mode: "vercel",
          socketIp: "10.0.0.5",
        }),
      ).toBe("10.0.0.5");
      expect(extractClientIp({}, { mode: "vercel" })).toBe("unknown");
    });

    it("canonicalizes IPv4-mapped IPv6 sockets and uppercase/uncompressed IPv6 hops in whitelist mode (F10a)", () => {
      const headers = new Headers({
        "x-forwarded-for": "1.1.1.1, 203.0.113.55, 2001:0DB8:0000:0000:0000:0000:0000:0001",
      });
      // Dual-stack Node socket reports ::ffff:10.0.0.1 while trustedProxies lists 10.0.0.1 & compressed 2001:db8::1
      expect(
        extractClientIp(headers, {
          mode: "whitelist",
          trustedProxies: ["10.0.0.1", "2001:db8::1"],
          socketIp: "::ffff:10.0.0.1",
        }),
      ).toBe("203.0.113.55");

      // Untrusted direct caller cannot spoof XFF
      expect(
        extractClientIp(headers, {
          mode: "whitelist",
          trustedProxies: ["10.0.0.1", "10.0.0.2"],
          socketIp: "198.51.100.8",
        }),
      ).toBe("198.51.100.8");

      // Missing XFF -> canonicalized socketIp
      expect(
        extractClientIp(
          {},
          { mode: "whitelist", trustedProxies: ["10.0.0.1"], socketIp: "10.0.0.1" },
        ),
      ).toBe("10.0.0.1");

      // All hops trusted -> socketIp
      expect(
        extractClientIp(
          { "X-Forwarded-For": "10.0.0.2, 10.0.0.1" },
          { mode: "whitelist", trustedProxies: ["10.0.0.1", "10.0.0.2"], socketIp: "10.0.0.1" },
        ),
      ).toBe("10.0.0.1");

      // Malformed hop in XFF -> fail closed to socketIp
      expect(
        extractClientIp(
          { "x-forwarded-for": "203.0.113.55, bogus-hop" },
          { mode: "whitelist", trustedProxies: ["10.0.0.1"], socketIp: "10.0.0.1" },
        ),
      ).toBe("10.0.0.1");

      // No socketIp -> unknown
      expect(extractClientIp(headers, { mode: "whitelist", trustedProxies: ["10.0.0.1"] })).toBe(
        "unknown",
      );
    });

    it("rejects malformed, bracketed/zoned IPv4 (F10b), oversized, or injection header values", () => {
      const headers = new Headers({
        "x-vercel-forwarded-for": "203.0.113.5; drop table",
      });
      expect(extractClientIp(headers, { mode: "vercel", socketIp: "127.0.0.1" })).toBe("127.0.0.1");
      expect(
        extractClientIp({ "x-real-ip": "a".repeat(65) }, { mode: "vercel", socketIp: "127.0.0.1" }),
      ).toBe("127.0.0.1");
      expect(extractClientIp({ "x-real-ip": "[127.0.0.1]" }, { mode: "vercel" })).toBe("unknown");
      expect(extractClientIp({ "x-real-ip": "127.0.0.1%garbage" }, { mode: "vercel" })).toBe(
        "unknown",
      );
    });
  });

  describe("normalizeIpForRateLimit", () => {
    it("unwraps IPv4-mapped IPv6 addresses (dotted-quad and hex forms) to canonical IPv4", () => {
      expect(normalizeIpForRateLimit("::ffff:203.0.113.19")).toBe("203.0.113.19");
      expect(normalizeIpForRateLimit("::FFFF:127.0.0.1")).toBe("127.0.0.1");
      expect(normalizeIpForRateLimit("0:0:0:0:0:ffff:cb00:7113")).toBe("203.0.113.19");
    });

    it("masks IPv6 addresses (compressed, full, bracketed, zone-id, loopback) to canonical /64 prefix", () => {
      expect(normalizeIpForRateLimit("2001:db8:85a3::8a2e:370:7334")).toBe(
        "2001:0db8:85a3:0000::/64",
      );
      expect(normalizeIpForRateLimit("[2001:0DB8:85A3:0000:1111:2222:3333:4444]")).toBe(
        "2001:0db8:85a3:0000::/64",
      );
      expect(normalizeIpForRateLimit("fe80::1%eth0")).toBe("fe80:0000:0000:0000::/64");
      expect(normalizeIpForRateLimit("::1")).toBe("0000:0000:0000:0000::/64");
    });

    it("returns unknown for invalid strings and bracketed/zoned IPv4 (F10b)", () => {
      expect(normalizeIpForRateLimit("")).toBe("unknown");
      expect(normalizeIpForRateLimit("   ")).toBe("unknown");
      expect(normalizeIpForRateLimit("not-an-ip")).toBe("unknown");
      expect(normalizeIpForRateLimit("999.999.999.999")).toBe("unknown");
      expect(normalizeIpForRateLimit("2001::db8::1")).toBe("unknown");
      expect(normalizeIpForRateLimit("[127.0.0.1]")).toBe("unknown");
      expect(normalizeIpForRateLimit("127.0.0.1%garbage")).toBe("unknown");
    });

    it("PBT: any two IPv6 addresses sharing the same /64 prefix normalize identically", () => {
      const hextet = fc.integer({ min: 0, max: 0xffff }).map((n) => n.toString(16));
      fc.assert(
        fc.property(
          fc.tuple(hextet, hextet, hextet, hextet),
          fc.tuple(hextet, hextet, hextet, hextet),
          fc.tuple(hextet, hextet, hextet, hextet),
          (prefix, hostA, hostB) => {
            if (prefix[0] === "0" && prefix[1] === "0" && prefix[2] === "0" && prefix[3] === "0") {
              return;
            }
            const ipA = [...prefix, ...hostA].join(":");
            const ipB = [...prefix, ...hostB].join(":");
            const normA = normalizeIpForRateLimit(ipA);
            const normB = normalizeIpForRateLimit(ipB);
            expect(normA).toBe(normB);
            expect(normA.endsWith("::/64")).toBe(true);
          },
        ),
        { numRuns: 100 },
      );
    });

    it("PBT: normalizeIpForRateLimit is idempotent for valid IPv4 addresses", () => {
      const octet = fc.integer({ min: 0, max: 255 });
      fc.assert(
        fc.property(fc.tuple(octet, octet, octet, octet), ([a, b, c, d]) => {
          const ip = `${a}.${b}.${c}.${d}`;
          const once = normalizeIpForRateLimit(ip);
          expect(once).toBe(ip);
          expect(normalizeIpForRateLimit(once)).toBe(once);
        }),
        { numRuns: 100 },
      );
    });
  });

  describe("hashIp", () => {
    it("produces deterministic 64-char hex HMAC identical across same IPv6 /64", () => {
      const h1 = hashIp("2001:db8:abcd:0001::1", TEST_SECRET);
      const h2 = hashIp("2001:db8:abcd:1::ffff:9999", TEST_SECRET);
      const h3 = hashIp("2001:db8:abcd:0002::1", TEST_SECRET);

      expect(h1).toMatch(/^[0-9a-f]{64}$/);
      expect(h1).toBe(h2);
      expect(h1).not.toBe(h3);
    });

    it("throws if secretHex is shorter than 32 bytes, odd-length (F22), or non-hex", () => {
      expect(() => hashIp("127.0.0.1", "deadbeef")).toThrow(/hex/i);
      expect(() => hashIp("127.0.0.1", `${TEST_SECRET}0`)).toThrow(/hex/i);
      expect(() => hashIp("127.0.0.1", `${TEST_SECRET}!`)).toThrow(/hex/i);
    });
  });
});
