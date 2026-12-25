import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Timestamp } from "firebase-admin/firestore";
import { NextRequest } from "next/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { getServerEnv, resetServerEnvCacheForTests } from "@/env";
import { proxy } from "@/proxy";
import { enqueueAuditOutboxInTransaction } from "@/server/audit/log";
import {
  sealWebAuthnChallengeCookie,
  shouldUseSecureCookies,
  signWebAuthnChallengeCookie,
  unsealWebAuthnChallengeCookie,
  verifyWebAuthnChallengeCookie,
} from "@/server/auth/cookies";
import {
  computeUaHash,
  extractRequestMeta,
  hashTokenSha256,
  hmacEmail,
  isFirestoreAlreadyExistsError,
  normalizeUaFamily,
  parseRefreshCookieValue,
  readBoundedJsonBody,
  summarizeUserAgent,
} from "@/server/auth/helpers";
import { drainOrScheduleAuditOutbox, resolveAuthDeps } from "@/server/auth/types";
import { handleCronJob } from "@/server/internal/cron";
import {
  dispatchOutboxEntry,
  enqueuePreparedEmailInTransaction,
  LocalOutboxMailTransport,
  prepareEncryptedEmail,
  ResendMailTransport,
  renderAuthEmailTemplate,
  sweepPendingOutbox,
} from "@/server/mail/outbox";
import {
  buildAuditVerifyKeyRing,
  canonicalJson,
  computeAuditEntryHash,
  computeAuditKeyVersion,
  selectAuditShard,
  signAuditHash,
  verifyAuditHashSignature,
  verifyAuditShardChain,
} from "@/server/security/audit-signer";
import { crc32c } from "@/server/security/crc32c";
import { deriveKeyFromHex, HKDF_PURPOSES } from "@/server/security/hkdf";
import { extractClientIp, hashIp, normalizeIpForRateLimit } from "@/server/security/ip";
import { decodeStrictBase64Url, GcpKmsProvider, LocalKmsProvider } from "@/server/security/kms";
import { createSecurityLogger, getSecurityLogger } from "@/server/security/logger";
import { validatePasswordPolicy } from "@/server/security/password-policy";
import { LocalSlidingWindowRateLimiter, UpstashRateLimiter } from "@/server/security/rate-limit";
import { sanitizeRedirectPath } from "@/server/security/redirect";
import {
  MAX_MARKDOWN_LENGTH,
  parseSafeMarkdown,
  renderSafeMarkdownToHtml,
  sanitizeMarkdownUrl,
} from "@/server/security/safe-markdown";
import { FakeFirestore } from "../helpers/fake-firestore";

const DAY_MS = 24 * 60 * 60 * 1000;

function makeAuditKeys() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const keyRing = buildAuditVerifyKeyRing(publicKeyPem);
  return { privateKeyPem, publicKeyPem, keyRing };
}

function makeLocalKms() {
  return new LocalKmsProvider({
    masterKeyHex: "a1".repeat(32),
    hkdfSaltHex: "b2".repeat(32),
    env: { NODE_ENV: "test" },
  });
}

function setValidTestEnv(keys: { privateKeyPem: string; publicKeyPem: string }) {
  Object.assign(process.env, {
    NODE_ENV: "test",
    LOCAL_PENTEST_MODE: "false",
    APP_BASE_URL: "http://localhost:3000",
    WEBAUTHN_RP_ID: "localhost",
    WEBAUTHN_RP_NAME: "SentinelDesk",
    FIREBASE_PROJECT_ID: "sentineldesk-local",
    APP_MASTER_KEY: "11".repeat(32),
    HKDF_SALT: "22".repeat(32),
    JWT_ACCESS_SECRET: "33".repeat(32),
    CSRF_SECRET: "44".repeat(32),
    IP_HMAC_SECRET: "55".repeat(32),
    EMAIL_HMAC_SECRET: "66".repeat(32),
    CRON_SECRET: "77".repeat(32),
    AUDIT_SIGNING_PRIVATE_KEY_PEM: keys.privateKeyPem,
    AUDIT_SIGNING_PUBLIC_KEY_PEM: keys.publicKeyPem,
    KMS_PROVIDER: "local",
    RATE_LIMIT_BACKEND: "local",
    MAILER_PROVIDER: "local-outbox",
    EMAIL_FROM: "security@sentineldesk.local",
    TRUST_PROXY_MODE: "none",
    TRUST_PROXY_IPS: "",
    ALLOW_INSECURE_LOCAL_COOKIES: "true",
  });
  delete process.env.VERCEL;
  delete process.env.VERCEL_ENV;
  delete process.env.RESEND_API_KEY;
  delete process.env.TURNSTILE_SECRET_KEY;
  resetServerEnvCacheForTests();
}

describe("B6.2 Widened Stryker Kill Suite — Security, Proxy, Mail, Cron, Helpers & Cookies", () => {
  const savedEnv = { ...process.env };

  afterEach(() => {
    for (const k of Object.keys(process.env)) {
      if (!(k in savedEnv)) {
        delete process.env[k];
      }
    }
    Object.assign(process.env, savedEnv);
    resetServerEnvCacheForTests();
    vi.restoreAllMocks();
  });

  describe("1. src/proxy.ts remaining mutants", () => {
    it("enforces HTTPS HSTS via APP_BASE_URL, strips/preserves forwarded headers per TRUST_PROXY_MODE, forwards intl Set-Cookie/Link/locale, and sets no-referrer across auth_token/api", () => {
      // APP_BASE_URL starting with https:// forces HSTS even when incoming request URL is http://
      (process.env as Record<string, string | undefined>).NODE_ENV = "production";
      process.env.APP_BASE_URL = "https://sentineldesk.example";
      process.env.TRUST_PROXY_MODE = "none";

      const httpWithHttpsBase = proxy(
        new NextRequest("http://localhost:3000/en", {
          method: "GET",
          headers: {
            "x-forwarded-host": "evil.example",
            "x-forwarded-for": "1.2.3.4",
            cookie: "NEXT_LOCALE=th",
          },
        }),
      );
      expect(httpWithHttpsBase.headers.get("Strict-Transport-Security")).toContain(
        "max-age=63072000",
      );
      expect(httpWithHttpsBase.headers.get("Referrer-Policy")).toBe(
        "strict-origin-when-cross-origin",
      );
      // Public route Link header uses canonicalOrigin, not spoofed host
      const linkHdr = httpWithHttpsBase.headers.get("Link");
      expect(linkHdr).toContain("https://sentineldesk.example/");
      expect(linkHdr).not.toContain("evil.example");
      // Resolved locale & CSP forwarded on middleware request headers
      expect(httpWithHttpsBase.headers.get("x-middleware-request-x-next-intl-locale")).toBe("en");
      expect(
        httpWithHttpsBase.headers.get("x-middleware-request-content-security-policy"),
      ).toContain("nonce-");
      expect(httpWithHttpsBase.headers.get("x-middleware-request-x-forwarded-host")).toBeNull();
      // Switching from cookie NEXT_LOCALE=th to /en emits a Set-Cookie from next-intl that proxy must forward
      const setCookies = httpWithHttpsBase.headers.getSetCookie();
      expect(setCookies.some((c) => c.includes("NEXT_LOCALE=en"))).toBe(true);

      // APP_BASE_URL unset falls back to request.nextUrl.origin and http omits HSTS
      delete process.env.APP_BASE_URL;
      const unsetBaseRes = proxy(
        new NextRequest("http://fallback.invalid:3000/en", { method: "GET" }),
      );
      expect(unsetBaseRes.headers.get("Strict-Transport-Security")).toBeNull();
      expect(unsetBaseRes.headers.get("Link")).toContain("http://fallback.invalid:3000/");

      // APP_BASE_URL with trailing https in path (not startsWith) must NOT trigger HSTS on http request
      process.env.APP_BASE_URL = "http://localhost:3000/https://";
      const nonHttpsStart = proxy(new NextRequest("http://localhost:3000/en", { method: "GET" }));
      expect(nonHttpsStart.headers.get("Strict-Transport-Security")).toBeNull();

      // TRUST_PROXY_MODE=none strips x-forwarded-host on /api/*; TRUST_PROXY_MODE=vercel preserves it on /api/*
      // while STILL stripping x-forwarded-host before calling next-intl on localized pages
      process.env.APP_BASE_URL = "https://sentineldesk.example";
      process.env.TRUST_PROXY_MODE = "none";
      const apiNone = proxy(
        new NextRequest("https://sentineldesk.example/api/auth/csrf", {
          method: "GET",
          headers: { "x-forwarded-host": "spoof.example" },
        }),
      );
      expect(apiNone.headers.get("x-middleware-request-x-forwarded-host")).toBeNull();
      expect(apiNone.headers.get("x-middleware-request-content-security-policy")).toContain(
        "default-src 'none'",
      );
      expect(apiNone.headers.get("x-middleware-request-x-nonce")).toBeTruthy();

      process.env.TRUST_PROXY_MODE = "vercel";
      const apiVercel = proxy(
        new NextRequest("https://sentineldesk.example/api/auth/csrf", {
          method: "GET",
          headers: { "x-forwarded-host": "vercel-proxy.example" },
        }),
      );
      expect(apiVercel.headers.get("x-middleware-request-x-forwarded-host")).toBe(
        "vercel-proxy.example",
      );

      // Even under TRUST_PROXY_MODE=vercel, spoofed x-forwarded-host must NOT poison Link header on /en
      const pubVercel = proxy(
        new NextRequest("https://sentineldesk.example/en", {
          method: "GET",
          headers: { "x-forwarded-host": "attacker.example" },
        }),
      );
      expect(pubVercel.headers.get("Link")).not.toContain("attacker.example");
      expect(pubVercel.headers.get("Link")).toContain("https://sentineldesk.example/");

      // Direct localized auth_token page sets Referrer-Policy: no-referrer & omits Link
      const verifyDirect = proxy(
        new NextRequest("https://sentineldesk.example/en/auth/verify-email", { method: "GET" }),
      );
      expect(verifyDirect.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(verifyDirect.headers.get("Link")).toBeNull();

      // Normal auth login page keeps strict-origin-when-cross-origin
      const loginDirect = proxy(
        new NextRequest("https://sentineldesk.example/en/auth/login", { method: "GET" }),
      );
      expect(loginDirect.headers.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");

      // Unlocalized multi-slash redirect anchors & collapses leading slashes cleanly
      const multiSlashRedir = proxy(
        new NextRequest("https://evil.example///app/assets?tab=1", {
          method: "GET",
          headers: { "accept-language": "en" },
        }),
      );
      const loc = multiSlashRedir.headers.get("Location");
      expect(loc).toBeTruthy();
      if (loc) {
        const parsedLoc = new URL(loc);
        expect(parsedLoc.origin).toBe("https://sentineldesk.example");
        expect(parsedLoc.pathname.startsWith("//")).toBe(false);
        expect(parsedLoc.search).toBe("?tab=1");
      }
    });
  });

  describe("2. src/server/security/password-policy.ts remaining mutants", () => {
    it("kills shifted QWERTY map, leet 8/!, exact 0.75 sequential & 0.65 walk ratios, exact 512B/128g boundaries, and user-context edges", () => {
      // Every shifted key in SHIFTED_QWERTY_MAP covered via keyboard walks
      const shiftedWalks = ["~!@#$%^&*()_+", "QWERTYUIOP{}|", 'ASDFGHJKL:"QW', "ZXCVBNM<>?ZXC"];
      for (const pw of shiftedWalks) {
        const res = validatePasswordPolicy(pw);
        expect(res.valid, `expected shifted walk rejected: ${pw}`).toBe(false);
        if (!res.valid) expect(res.reasons).toContain("COMMON_OR_BREACHED");
      }

      // Specific leet chars: "8" -> "b" (baseball), "!" -> "i" (iloveyou)
      expect(validatePasswordPolicy("845384ll9999").valid).toBe(false);
      expect(validatePasswordPolicy("!loveyou9999").valid).toBe(false);

      // Exact sequential ratio boundary: 13 chars => 12 transitions
      // 9 sequential transitions (9/12 = 0.75 -> REJECTED) vs 8/12 = 0.667 -> ALLOWED
      const exactSeq75 = validatePasswordPolicy("abcdefghijZp9"); // a->j = 9 seq transitions out of 12
      expect(exactSeq75.valid).toBe(false);
      if (!exactSeq75.valid) expect(exactSeq75.reasons).toContain("COMMON_OR_BREACHED");

      const belowSeq75 = validatePasswordPolicy("abcdefghiZp9K"); // a->i = 8 seq transitions out of 12
      expect(belowSeq75.valid).toBe(true);

      // Descending sequential diff === -1 and repeat diff === 0
      expect(validatePasswordPolicy("jihgfedcbaZp9").valid).toBe(false); // 9/12 descending
      expect(validatePasswordPolicy("aaaaZbbbbKcccc").valid).toBe(false); // 9/13? wait 14 chars: a->a(3),b->b(3),c->c(3)=9/13=0.692; test 12 chars aaaabbbbcccc = 9/11 = 0.818
      expect(validatePasswordPolicy("aaaabbbbcccc").valid).toBe(false);

      // Exact QWERTY walk ratio boundary: 21 chars => 20 transitions
      // 13 adjacent transitions / 20 = 0.65 -> REJECTED; 12 / 20 = 0.60 -> ALLOWED
      // "qwertyuiopasdf" = 14 chars, 13 adjacent transitions? No, p->a is non-adjacent (row 1 col 9 -> row 2 col 0).
      // Row 1: q-w-e-r-t-y-u-i-o-p (9 adj) + vertical/diag p->l (10) -> k (11) -> j (12) -> h (13) = 14 chars all adjacent!
      // Pad with 7 non-adjacent alternating jumps: Z 5 M 1 P 2 Z => 21 chars total, 13/20 = 0.65 exactly!
      const walk14 = "qwertyuioplkjh"; // 13 adjacent transitions, 0 sequential
      const walkExact65 = `${walk14}z5m1p2z`; // h->z? h(2,5)->z(3,0) no, z(3,0)->5(0,5) no, 5->m(3,6) no, m->1(0,1) no, 1->p(1,9) no, p->2(0,2) no, 2->z(3,0) no
      expect(walkExact65.length).toBe(21);
      const resWalk65 = validatePasswordPolicy(walkExact65);
      expect(resWalk65.valid).toBe(false);
      if (!resWalk65.valid) expect(resWalk65.reasons).toContain("COMMON_OR_BREACHED");

      // 12 adjacent / 20 = 0.60 -> ALLOWED
      const walk13 = "qwertyuioplkj"; // 12 adjacent transitions
      const walkBelow65 = `${walk13}z5m1p2z8`; // 21 chars: j(2,6)->z(3,0) no ... z->8(0,8) no
      expect(walkBelow65.length).toBe(21);
      expect(validatePasswordPolicy(walkBelow65).valid).toBe(true);

      // Trimmed length 8 vs 7 for keyboard/sequential check (spaces keep grapheme count >= 12)
      const trimmed8Walk = validatePasswordPolicy("  qwertyui  "); // trimmed len 8 -> rejected
      expect(trimmed8Walk.valid).toBe(false);
      const trimmed7NoWalk = validatePasswordPolicy("   qwert9k   "); // trimmed len 7 (<8) -> passes pattern check
      expect(trimmed7NoWalk.valid).toBe(true);

      // Unique trimmed chars === 2 with spaces making uniqueChars === 3 -> MUST be rejected (<= 2)
      const twoUniqueTrimmed = validatePasswordPolicy("  ababababab  ");
      expect(twoUniqueTrimmed.valid).toBe(false);
      if (!twoUniqueTrimmed.valid) expect(twoUniqueTrimmed.reasons).toContain("COMMON_OR_BREACHED");

      // Exact 512 UTF-8 bytes & <= 128 graphemes ACCEPTED vs 513 bytes REJECTED
      // Build 128 distinct 4-byte emoji/supplementary chars or mixed 3-byte Thai + ASCII totaling EXACTLY 512 bytes
      // 128 * 4 bytes = 512 bytes (128 graphemes) using non-repeating U+1F300..U+1F37F!
      let exact512Bytes = "";
      for (let i = 0; i < 128; i++) {
        exact512Bytes += String.fromCodePoint(0x1f300 + ((i * 7) % 128));
      }
      expect(Buffer.byteLength(exact512Bytes, "utf8")).toBe(512);
      expect(validatePasswordPolicy(exact512Bytes).valid).toBe(true);

      // Non-\p{Cf} multi-byte graphemes (Thai consonant + combining mark = 6 UTF-8 bytes, 1 grapheme)
      const thaiConsonants = "กขคฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรลวศษสหฬอฮ";
      const thaiMarks = ["\u0e31", "\u0e34", "\u0e35", "\u0e36", "\u0e37", "\u0e38", "\u0e39"];
      let thai80 = "";
      for (let i = 0; i < 80; i++) {
        thai80 +=
          thaiConsonants.charAt((i * 7 + (i >> 3)) % thaiConsonants.length) +
          thaiMarks[i % thaiMarks.length];
      }
      // 80 * 6 = 480 UTF-8 bytes (80 graphemes) + 32 distinct ASCII = 512 bytes, 112 graphemes
      const exact512Mixed = `${thai80}Ab9#Kp2!Qm7@Rz4%Tv6&Wx8*Yn3^Cd5$`;
      expect(Buffer.byteLength(exact512Mixed, "utf8")).toBe(512);
      expect(validatePasswordPolicy(exact512Mixed).valid).toBe(true);

      const over513Mixed = `${exact512Mixed}X`;
      expect(Buffer.byteLength(over513Mixed, "utf8")).toBe(513);
      const res513 = validatePasswordPolicy(over513Mixed);
      expect(res513.valid).toBe(false);
      if (!res513.valid) expect(res513.reasons).toContain("TOO_LONG");

      // Multi-codepoint grapheme counting: 11 Thai consonant+mark graphemes = 22 UTF-16 code units, 11 graphemes -> TOO_SHORT
      const elevenGraphemes = thai80.slice(0, 22);
      const resShort = validatePasswordPolicy(elevenGraphemes);
      expect(resShort.valid).toBe(false);
      if (!resShort.valid) expect(resShort.reasons).toContain("TOO_SHORT");

      // Leading/trailing multiple digits/symbols stripped by extractRootStem
      expect(validatePasswordPolicy("9999password").valid).toBe(false);
      expect(validatePasswordPolicy("!!!welcome!!!").valid).toBe(false);

      // Email full string length === 4 boundary + trimmed email/displayName context
      const fourCharEmailFail = validatePasswordPolicy("Amber-a@bc-Quartz-Harbor!", {
        email: "  A@BC  ",
      });
      expect(fourCharEmailFail.valid).toBe(false);
      if (!fourCharEmailFail.valid) {
        expect(fourCharEmailFail.reasons).toContain("CONTAINS_USER_CONTEXT");
      }
      const threeCharEmailOk = validatePasswordPolicy("Amber-a@b-Quartz-Harbor!", {
        email: "a@b",
      });
      expect(threeCharEmailOk.valid).toBe(true);

      const paddedNameFail = validatePasswordPolicy("Amber-kora-Quartz-Harbor!", {
        displayName: "   KORA   ",
      });
      expect(paddedNameFail.valid).toBe(false);
    });
  });

  describe("3. src/server/security/safe-markdown.ts mutation killers", () => {
    it("kills URL control/length/userinfo, inline parser bounds, and block parser stop/delimiter mutants", () => {
      // sanitizeMarkdownUrl edges
      expect(sanitizeMarkdownUrl("https://example.com/\x00")).toBeNull();
      expect(sanitizeMarkdownUrl("https://example.com/\x1f")).toBeNull();
      expect(sanitizeMarkdownUrl("https://example.com/\x7f")).toBeNull();
      expect(sanitizeMarkdownUrl("  https://example.com/ok  ")).toBe("https://example.com/ok");
      expect(sanitizeMarkdownUrl("   ")).toBeNull();
      expect(sanitizeMarkdownUrl("https://example.com/a b")).toBeNull();
      expect(sanitizeMarkdownUrl("https://[::1")).toBeNull();
      expect(sanitizeMarkdownUrl("https://:secret@example.com/")).toBeNull();
      expect(sanitizeMarkdownUrl("https://user@example.com/")).toBeNull();
      const base2048 = `https://example.com/${"a".repeat(2048 - "https://example.com/".length)}`;
      expect(base2048.length).toBe(2048);
      expect(sanitizeMarkdownUrl(base2048)).toBe(base2048);
      expect(sanitizeMarkdownUrl(`${base2048}b`)).toBeNull();

      // parseSafeMarkdown maxLength bounds
      expect(() => parseSafeMarkdown("hi", -1)).toThrow(RangeError);
      expect(() => parseSafeMarkdown("hi", MAX_MARKDOWN_LENGTH + 1)).toThrow(RangeError);
      expect(() => parseSafeMarkdown("hi", 1.5)).toThrow(RangeError);
      expect(parseSafeMarkdown("hello world", 0)).toEqual([]);

      // CRLF and bare CR normalization + blank lines + multi-block join with "\n"
      const crHtml = renderSafeMarkdownToHtml("  \r\n# Title  \r\n\rPara line 1\rPara line 2");
      expect(crHtml).toBe("<h1>Title</h1>\n<p>Para line 1 Para line 2</p>");

      // Indented code fence, language trimmed, multi-line code joined with "\n", unclosed fence
      const codeHtml = renderSafeMarkdownToHtml(
        "  ``` TS  \nline1\nline2\n  ```  \n\n```js\nunclosed",
      );
      expect(codeHtml).toBe(
        '<pre><code data-lang="ts">line1\nline2</code></pre>\n<pre><code data-lang="js">unclosed</code></pre>',
      );

      // Blockquote + both "-" and "*" lists with leading spaces
      const listQuoteHtml = renderSafeMarkdownToHtml(
        "  > q1\n  > q2\n  - item1  \n  * item2  \nplain",
      );
      expect(listQuoteHtml).toBe(
        "<blockquote>q1 q2</blockquote>\n<ul><li>item1</li><li>item2</li></ul>\n<p>plain</p>",
      );

      // Paragraph MUST NOT break on lines merely ENDING with special markers (kills startsWith -> endsWith)
      const endsWithHtml = renderSafeMarkdownToHtml(
        "alpha ```\nbeta > \ngamma - \ndelta * \nnot # heading",
      );
      expect(endsWithHtml).toBe(
        "<p>alpha <code></code>` beta &gt; gamma - delta * not # heading</p>",
      );

      // Inline parser: prefix text before image/link/code/strong/em + unclosed/empty delimiters + root vs subpath trailing slash
      expect(renderSafeMarkdownToHtml("before ![alt](https://evil.test/x.png) after")).toBe(
        "<p>before [Image blocked] after</p>",
      );
      expect(renderSafeMarkdownToHtml("![unclosed(https://example.com) ![a]notparen")).toBe(
        "<p>![unclosed(https://example.com) ![a]notparen</p>",
      );
      expect(renderSafeMarkdownToHtml("[unclosed(https://example.com) [a]notparen")).toBe(
        "<p>[unclosed(https://example.com) [a]notparen</p>",
      );
      expect(
        renderSafeMarkdownToHtml(
          "root [r](https://example.com/) sub [s](https://example.com/sub/)",
        ),
      ).toBe(
        '<p>root <a href="https://example.com" rel="noopener noreferrer nofollow">r</a> sub <a href="https://example.com/sub/" rel="noopener noreferrer nofollow">s</a></p>',
      );
      // Huge distance between ( and ) (> MAX_URL_LENGTH + 2) does not match as link
      const hugeLink = `[lbl](https://example.com/${"x".repeat(2060)})`;
      expect(parseSafeMarkdown(hugeLink)).toEqual([
        { type: "paragraph", tokens: [{ type: "text", text: hugeLink }] },
      ]);
      // Inline code, bold, em, and unclosed/empty edge cases (isolated per line)
      expect(renderSafeMarkdownToHtml("`a` `unclosed")).toBe("<p><code>a</code> `unclosed</p>");
      expect(renderSafeMarkdownToHtml("**b** ****")).toBe("<p><strong>b</strong> ****</p>");
      expect(renderSafeMarkdownToHtml("*c* _d_ * _")).toBe("<p><em>c</em> <em>d</em> * _</p>");
      // Exact empty `**` and `__` and `*` at end
      expect(renderSafeMarkdownToHtml("x ** y __ z `")).toBe("<p>x ** y __ z `</p>");
    });
  });

  describe("4. src/server/security/ip.ts mutation killers", () => {
    it("kills header case-match, bracket/zone/length, mapped-IPv4 hextet checks, /64 regex anchors, and proxy modes", () => {
      // Plain object case-insensitive lookup (first non-matching key before matching key!)
      expect(
        extractClientIp(
          { "X-Other": "ignored", "X-Vercel-Forwarded-For": "203.0.113.9, 10.0.0.1" },
          { mode: "vercel" },
        ),
      ).toBe("203.0.113.9");

      // mode: "none" ignores XFF and uses socketIp or "unknown"
      expect(
        extractClientIp(
          { "x-forwarded-for": "203.0.113.9" },
          { mode: "none", socketIp: "198.51.100.7" },
        ),
      ).toBe("198.51.100.7");
      expect(extractClientIp({ "x-forwarded-for": "203.0.113.9" }, { mode: "none" })).toBe(
        "unknown",
      );

      // mode: "whitelist" with undefined trustedProxies, invalid entries, and spaced XFF hops
      expect(
        extractClientIp(
          { "x-forwarded-for": "198.51.100.1, 10.0.0.2" },
          { mode: "whitelist", socketIp: "10.0.0.1" },
        ),
      ).toBe("10.0.0.1");
      expect(
        extractClientIp(
          { "x-forwarded-for": " 198.51.100.42 ,  10.0.0.2 " },
          {
            mode: "whitelist",
            socketIp: "10.0.0.1",
            trustedProxies: ["bad-ip", "10.0.0.1", "10.0.0.2"],
          },
        ),
      ).toBe("198.51.100.42");

      // parseStrictIp / normalizeIpForRateLimit edges
      expect(normalizeIpForRateLimit("   ")).toBe("unknown");
      expect(normalizeIpForRateLimit("1".repeat(65))).toBe("unknown");
      expect(normalizeIpForRateLimit("[2001:db8::1")).toBe("unknown");
      expect(normalizeIpForRateLimit("2001:db8::1]")).toBe("unknown");
      expect(normalizeIpForRateLimit("[192.0.2.1]")).toBe("unknown");
      expect(normalizeIpForRateLimit("  [2001:db8::1]  ")).toBe("2001:0db8:0000:0000::/64");
      expect(normalizeIpForRateLimit("fe80::1%eth0")).toBe("fe80:0000:0000:0000::/64");
      expect(normalizeIpForRateLimit("fe80::1%eth0!bad")).toBe("unknown");
      expect(normalizeIpForRateLimit("fe80::1%!eth0")).toBe("unknown");
      expect(normalizeIpForRateLimit("192.0.2.1%eth0")).toBe("unknown");

      // Canonical /64 idempotency and regex anchors (^ and $)
      expect(normalizeIpForRateLimit("  2001:0DB8:0000:0000::/64  ")).toBe(
        "2001:0db8:0000:0000::/64",
      );
      expect(normalizeIpForRateLimit("x2001:0db8:0000:0000::/64")).toBe("unknown");
      expect(normalizeIpForRateLimit("2001:0db8:0000:0000::/64x")).toBe("unknown");

      // Mapped IPv4 ::ffff:192.0.2.15 vs non-zero hextets 0..4 (must NOT unwrap to IPv4!)
      expect(normalizeIpForRateLimit("::ffff:192.0.2.15")).toBe("192.0.2.15");
      expect(normalizeIpForRateLimit("0001:0:0:0:0:ffff:192.0.2.15")).toBe(
        "0001:0000:0000:0000::/64",
      );
      expect(normalizeIpForRateLimit("0:0001:0:0:0:ffff:192.0.2.15")).toBe(
        "0000:0001:0000:0000::/64",
      );
      expect(normalizeIpForRateLimit("0:0:0001:0:0:ffff:192.0.2.15")).toBe(
        "0000:0000:0001:0000::/64",
      );
      expect(normalizeIpForRateLimit("0:0:0:0001:0:ffff:192.0.2.15")).toBe(
        "0000:0000:0000:0001::/64",
      );
      expect(normalizeIpForRateLimit("0:0:0:0:0001:ffff:192.0.2.15")).toBe(
        "0000:0000:0000:0000::/64",
      );
      // Full 8-hextet IPv6 preserved via canonicalizeExactIp
      expect(extractClientIp({}, { mode: "none", socketIp: "2001:db8:0:0:0:0:0:1" })).toBe(
        "2001:0db8:0000:0000:0000:0000:0000:0001",
      );

      // Exact HMAC output for hashIp
      const secret = "ab".repeat(32);
      const expectedDigest = crypto
        .createHmac("sha256", Buffer.from(secret, "hex"))
        .update("203.0.113.5", "utf8")
        .digest("hex");
      expect(hashIp("203.0.113.5", secret)).toBe(expectedDigest);
    });
  });

  describe("5. src/server/security/audit-signer.ts mutation killers", () => {
    it("kills canonicalJson depth/toJSON/-0/DAG, PEM cache eviction, keyRing validation, shard selection, and chain verifier edges", () => {
      // -0 normalized, keys sorted, DAG (shared ref not cycle), toJSON depth/cleanup
      const shared = { b: 2, a: -0, c: undefined };
      const withToJson = {
        toJSON() {
          return { z: 1, a: 2 };
        },
      };
      expect(canonicalJson({ second: shared, first: shared, custom: withToJson })).toBe(
        '{"custom":{"a":2,"z":1},"first":{"a":0,"b":2},"second":{"a":0,"b":2}}',
      );
      // Exact depth 32 allowed, 33 throws
      let depth32: unknown = "leaf";
      for (let i = 0; i < 32; i++) depth32 = [depth32];
      expect(() => canonicalJson(depth32)).not.toThrow();
      expect(() => canonicalJson([depth32])).toThrow(/depth/i);
      // Self-referential toJSON throws circular
      const cyclicToJson: Record<string, unknown> = {};
      cyclicToJson.toJSON = () => cyclicToJson;
      expect(() => canonicalJson(cyclicToJson)).toThrow(/Circular/);

      // Key validation & PEM whitespace trimming & RSA rejection
      const { privateKeyPem, publicKeyPem, keyRing } = makeAuditKeys();
      expect(computeAuditKeyVersion(`  ${publicKeyPem}  `)).toMatch(/^ec-p256-[0-9a-f]{16}$/);
      const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
      const rsaPub = rsa.publicKey.export({ type: "spki", format: "pem" }).toString();
      const rsaPriv = rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      expect(() => computeAuditKeyVersion(rsaPub)).toThrow(/P-256/);
      expect(() => signAuditHash("a".repeat(64), rsaPriv)).toThrow(/P-256/);
      expect(() => buildAuditVerifyKeyRing(rsaPub)).toThrow(/P-256/);

      // buildAuditVerifyKeyRing invalid JSON structures & whitespace-only ignored
      expect(buildAuditVerifyKeyRing(publicKeyPem, "   ").size).toBe(1);
      expect(() => buildAuditVerifyKeyRing(publicKeyPem, "[]")).toThrow(/JSON object/);
      expect(() => buildAuditVerifyKeyRing(publicKeyPem, "null")).toThrow(/JSON object/);
      expect(() => buildAuditVerifyKeyRing(publicKeyPem, '{"k":123}')).toThrow(/Invalid PEM/);

      // Regex anchors & cache overflow (>16 distinct EC keys)
      const validHash = "0123456789abcdef".repeat(4);
      expect(() => signAuditHash(`x${validHash}`, privateKeyPem)).toThrow(/64-character/);
      expect(() => signAuditHash(`${validHash}x`, privateKeyPem)).toThrow(/64-character/);
      const sigDefault = signAuditHash(validHash, privateKeyPem);
      expect(
        verifyAuditHashSignature(validHash, sigDefault.signature, sigDefault.keyVersion, keyRing),
      ).toBe(true);
      expect(
        verifyAuditHashSignature(
          validHash,
          sigDefault.signature,
          sigDefault.keyVersion,
          keyRing,
          "checkpoint",
        ),
      ).toBe(false);
      expect(
        verifyAuditHashSignature(
          `x${validHash}`,
          sigDefault.signature,
          sigDefault.keyVersion,
          keyRing,
        ),
      ).toBe(false);
      expect(
        verifyAuditHashSignature(
          validHash,
          `${sigDefault.signature}!`,
          sigDefault.keyVersion,
          keyRing,
        ),
      ).toBe(false);
      expect(
        verifyAuditHashSignature(
          validHash,
          `!${sigDefault.signature}`,
          sigDefault.keyVersion,
          keyRing,
        ),
      ).toBe(false);
      expect(
        verifyAuditHashSignature(validHash, sigDefault.signature, "unknown-ver", keyRing),
      ).toBe(false);

      // Evict parsedSigningKeyCache (> 16 unique keys)
      for (let i = 0; i < 18; i++) {
        const kp = makeAuditKeys();
        const s = signAuditHash(validHash, kp.privateKeyPem);
        expect(verifyAuditHashSignature(validHash, s.signature, s.keyVersion, kp.keyRing)).toBe(
          true,
        );
      }

      // selectAuditShard trims actorUid and hashes unauth inputs cleanly
      expect(
        selectAuditShard({ actorUid: "  usr_1  ", ipHash: "aa".repeat(32), requestId: "r1" }),
      ).toBe(selectAuditShard({ actorUid: "usr_1", ipHash: "bb".repeat(32), requestId: "r2" }));

      // verifyAuditShardChain edge cases
      const basePayload = {
        shard: 2,
        seq: 5,
        prevHash: "a".repeat(64),
        eventType: "auth.logout",
        actorUid: "usr_1",
        targetType: "session",
        targetId: "sid_1",
        outcome: "success" as const,
        ipHash: "b".repeat(64),
        userAgentSummary: "Chrome",
        requestId: "req_1",
        createdAt: "2026-12-08T12:00:00.000Z",
        metadata: {},
      };
      const entryHash = computeAuditEntryHash(basePayload);
      const validAnchoredEntry = { ...basePayload, entryHash };
      expect(
        verifyAuditShardChain([validAnchoredEntry], keyRing, {
          anchorPrevHash: "a".repeat(64),
          expectedShard: 2,
        }),
      ).toEqual({ valid: true, checked: 1 });
      // expectedShard mismatch, shard < 0, shard === 16, non-integer shard
      expect(
        verifyAuditShardChain([validAnchoredEntry], keyRing, {
          anchorPrevHash: "a".repeat(64),
          expectedShard: 3,
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "SHARD_MISMATCH" });
      expect(
        verifyAuditShardChain([{ ...validAnchoredEntry, shard: -1 }], keyRing, {
          anchorPrevHash: "a".repeat(64),
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "SHARD_MISMATCH" });
      expect(
        verifyAuditShardChain([{ ...validAnchoredEntry, shard: 16 }], keyRing, {
          anchorPrevHash: "a".repeat(64),
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "SHARD_MISMATCH" });
      expect(
        verifyAuditShardChain([{ ...validAnchoredEntry, shard: 1.5 }], keyRing, {
          anchorPrevHash: "a".repeat(64),
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "SHARD_MISMATCH" });
      // Custom anchor with invalid initial seq (0 or float)
      expect(
        verifyAuditShardChain([{ ...validAnchoredEntry, seq: 0 }], keyRing, {
          anchorPrevHash: "a".repeat(64),
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "INVALID_INITIAL_SEQ" });
      expect(
        verifyAuditShardChain([{ ...validAnchoredEntry, seq: 1.5 }], keyRing, {
          anchorPrevHash: "a".repeat(64),
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "INVALID_INITIAL_SEQ" });
      // Non-critical entry with stray signature or stray keyVersion only
      expect(
        verifyAuditShardChain([{ ...validAnchoredEntry, signature: "abc" }], keyRing, {
          anchorPrevHash: "a".repeat(64),
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "INVALID_ECDSA_SIGNATURE" });
      expect(
        verifyAuditShardChain([{ ...validAnchoredEntry, keyVersion: "ec-p256-00" }], keyRing, {
          anchorPrevHash: "a".repeat(64),
        }),
      ).toEqual({ valid: false, failedIndex: 0, reason: "INVALID_ECDSA_SIGNATURE" });
    });
  });

  describe("6. src/server/security/redirect.ts & logger.ts mutation killers", () => {
    it("kills redirect regex anchors, multi-round decoding, trimming, and disallowed prefix mutants", () => {
      // Valid paths including scheme-like substring later in path & non-disallowed prefixes
      expect(sanitizeRedirectPath("  /en/app/findings?q=1#top  ")).toBe("/en/app/findings?q=1#top");
      expect(sanitizeRedirectPath("/en/app/https:literal")).toBe("/en/app/https:literal");
      expect(sanitizeRedirectPath("/en/app/api-keys")).toBe("/en/app/api-keys");
      expect(sanitizeRedirectPath("/en/app/auth-logs")).toBe("/en/app/auth-logs");

      // Disallowed prefixes exact & subpaths
      for (const bad of [
        "/api",
        "/api/auth/login",
        "/_next",
        "/_next/static/a.js",
        "/auth",
        "/auth/login",
        "/en/auth",
        "/en/auth/login",
        "/th/auth/reset-password",
        "http://evil.example",
        "/javascript:alert(1)",
        "//evil.example",
        "/@evil",
        "/\\evil",
        "/en/app\x00",
        "/en/app\x1f",
        "/en/app\x7f",
        // 1x, 2x, 3x, 4x percent encoding obfuscation
        "/%2f%2fevil.example",
        "/%252f%252fevil.example",
        "/%25252f%25252fevil.example",
        "/%2525252fapp", // 4x encoded still changes after 3 rounds -> rejected
        "/%E0%A4%A", // malformed percent encoding
        "   ",
        `/${"a".repeat(2049)}`,
      ]) {
        expect(sanitizeRedirectPath(bad, "/th/app"), `expected rejected: ${bad}`).toBe("/th/app");
      }
      // Fallback itself invalid falls back to DEFAULT_REDIRECT_PATH
      expect(sanitizeRedirectPath("//evil.com", "//also-evil.com")).toBe("/en/app");
    });

    it("kills logger level allowlist, array/Error/cause/DAG/depth sanitization, and logMethod hooks", () => {
      const lines: string[] = [];
      const dest = {
        write(chunk: string) {
          lines.push(chunk);
        },
      };

      // Every allowed log level honored; invalid falls back to info
      for (const lvl of ["fatal", "error", "warn", "info", "debug", "trace", "silent"]) {
        const l = createSecurityLogger(dest, { level: lvl.toUpperCase() });
        expect(l.level).toBe(lvl);
      }
      const fallback = createSecurityLogger(dest, { level: "invalid_level" });
      expect(fallback.level).toBe("info");

      const logger = createSecurityLogger(dest, { level: "trace" });
      const shared = { ok: 1, access_token: "tok1", "api-key": "k1", dek: "d1" };
      const innerErr = new Error("root", { cause: { refreshToken: "secret-cause", safe: "yes" } });
      const richErr = Object.assign(new Error("outer", { cause: innerErr }), {
        password: "pw",
        code: "E_TEST",
      });
      // Build exact depth 12 object (depth 12 -> [Truncated])
      let deepObj: Record<string, unknown> = { leaf: "ok" };
      for (let i = 0; i < 13; i++) deepObj = { n: deepObj };

      logger.info(
        {
          arr: [shared, { secret: "s", val: 42 }],
          dup: shared,
          err: richErr,
          deep: deepObj,
          date: new Date("2026-12-08T00:00:00.000Z"),
        },
        "structured_event",
      );
      // Direct Error as arg[0] triggers logMethod index === 0 branch
      logger.error(richErr, "direct_error_arg0");
      // Direct Error as arg[1] (non-zero index) + primitive arg
      logger.warn("plain_msg_%s", "arg1");

      const parsed0 = JSON.parse(lines[0] ?? "{}") as Record<string, unknown>;
      expect(parsed0.service).toBe("sentineldesk");
      expect(parsed0.arr).toEqual([
        { ok: 1, access_token: "[Redacted]", "api-key": "[Redacted]", dek: "[Redacted]" },
        { secret: "[Redacted]", val: 42 },
      ]);
      // Shared object (DAG) must NOT be misclassified as [Circular] because seen.delete(value) ran
      expect(parsed0.dup).toEqual({
        ok: 1,
        access_token: "[Redacted]",
        "api-key": "[Redacted]",
        dek: "[Redacted]",
      });
      const errOut = parsed0.err as Record<string, unknown>;
      expect(errOut.password).toBe("[Redacted]");
      expect(errOut.code).toBe("E_TEST");
      const causeOut = errOut.cause as Record<string, unknown>;
      expect(causeOut.message).toBe("root");
      expect((causeOut.cause as Record<string, unknown>).refreshToken).toBe("[Redacted]");
      expect(JSON.stringify(parsed0.deep)).toContain("[Truncated]");

      const parsed1 = JSON.parse(lines[1] ?? "{}") as Record<string, unknown>;
      expect((parsed1.err as Record<string, unknown>).message).toBe("outer");
      expect((parsed1.err as Record<string, unknown>).password).toBe("[Redacted]");
      expect(getSecurityLogger()).toBe(getSecurityLogger());
    });
  });

  describe("7. src/server/mail/outbox.ts remaining mutants", () => {
    it("kills ResendMailTransport, getDefaultTransport, template fallback/exact strings, lease/attempt/delete edges, and sweep ordering", async () => {
      // Exact EN & TH template assertions (with and without displayName / URL)
      for (const locale of ["en", "th"] as const) {
        const vNoName = renderAuthEmailTemplate("verify_email", locale, {});
        expect(vNoName.text).not.toContain("Operator");
        expect(vNoName.text).not.toContain("Stryker");
        const vNamed = renderAuthEmailTemplate("verify_email", locale, {
          displayName: "Nora",
          verifyUrl: "https://sd.test/v",
        });
        // Registrant-supplied text never reaches a mailbox that has not been proven yet
        expect(vNamed.text + vNamed.html).not.toContain("Nora");
        expect(vNamed.text).toContain("https://sd.test/v");
        expect(vNamed.subject).toContain("SentinelDesk");

        const rTpl = renderAuthEmailTemplate("reset_password", locale, {
          resetUrl: "https://sd.test/r",
        });
        expect(rTpl.text).toContain("https://sd.test/r");
        expect(rTpl.subject).not.toBe(vNamed.subject);

        const pTpl = renderAuthEmailTemplate("password_changed_alert", locale, {
          displayName: "Nora",
        });
        expect(pTpl.html).toContain("Nora");
        expect(pTpl.subject).not.toBe(rTpl.subject);

        const mTpl = renderAuthEmailTemplate("mfa_changed_alert", locale, { displayName: "Nora" });
        expect(mTpl.html).toContain("Nora");
        expect(mTpl.subject).not.toBe(pTpl.subject);

        const lTpl = renderAuthEmailTemplate("mfa_locked_alert", locale, { displayName: "Nora" });
        expect(lTpl.html).toContain("Nora");
        expect(lTpl.subject).not.toBe(mTpl.subject);
      }

      // LocalOutboxMailTransport writes valid JSONL ending with "\n"
      const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sd-mail-kill-"));
      const outboxFile = path.join(tmpDir, "outbox.jsonl");
      try {
        const localTransport = new LocalOutboxMailTransport(outboxFile);
        await localTransport.send({
          outboxId: "mail_1",
          toEmail: "a@b.test",
          fromEmail: "s@b.test",
          template: "verify_email",
          locale: "en",
          subject: "Sub",
          html: "<p>Hi</p>",
          text: "Hi",
          payload: {},
          createdAt: "2026-12-08T00:00:00.000Z",
        });
        const written = await fs.readFile(outboxFile, "utf8");
        expect(written.endsWith("\n")).toBe(true);
        expect(JSON.parse(written.trim()).outboxId).toBe("mail_1");
      } finally {
        await fs.rm(tmpDir, { recursive: true, force: true });
      }

      // ResendMailTransport success & error paths (mock global fetch used by Resend SDK)
      const resendTransport = new ResendMailTransport("re_test_123");
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ id: "email_ok" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        )
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ name: "validation_error", message: "bad_to" }), {
            status: 422,
            headers: { "content-type": "application/json" },
          }),
        );
      const sampleMsg = {
        outboxId: "mail_resend_1",
        toEmail: "a@b.test",
        fromEmail: "s@b.test",
        template: "verify_email" as const,
        locale: "en" as const,
        subject: "Sub",
        html: "<p>Hi</p>",
        text: "Hi",
        payload: {},
        createdAt: "2026-12-08T00:00:00.000Z",
      };
      await expect(resendTransport.send(sampleMsg)).resolves.toBeUndefined();
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      await expect(resendTransport.send(sampleMsg)).rejects.toThrow(/Resend delivery error/);

      // getDefaultTransport via dispatchOutboxEntry with MAILER_PROVIDER=resend & missing RESEND_API_KEY
      const keys = makeAuditKeys();
      setValidTestEnv(keys);
      process.env.MAILER_PROVIDER = "resend";
      delete process.env.RESEND_API_KEY;
      resetServerEnvCacheForTests();
      const fake = new FakeFirestore();
      const db = fake.asFirestore();
      const kms = makeLocalKms();
      await expect(
        dispatchOutboxEntry("mail_any", { db, kms, fromEmail: "s@b.test" }),
      ).rejects.toThrow(/RESEND_API_KEY/);

      // payloadEnc === null on pending doc -> dead_letter (and stored as such); leaseUntil + 60_000 verified
      let nowMs = Date.UTC(2026, 11, 8, 12, 0, 0);
      const p1 = await prepareEncryptedEmail(kms, {
        toEmail: "null@b.test",
        template: "mfa_changed_alert",
        locale: "en",
        payload: { displayName: "Null" },
      });
      const idNull = await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, p1, nowMs),
      );
      await db.collection("email_outbox").doc(idNull).update({ payloadEnc: null });
      expect(
        await dispatchOutboxEntry(idNull, {
          db,
          kms,
          fromEmail: "s@b.test",
          now: () => nowMs,
          transport: { send: async () => {} },
        }),
      ).toEqual({ status: "dead_letter" });

      // Inside the 72 h window a failure stays "failed"; when the next try would miss it -> "dead_letter", ttlAt === failNowMs + 30d
      const p2 = await prepareEncryptedEmail(kms, {
        toEmail: "retry@b.test",
        template: "mfa_changed_alert",
        locale: "en",
        payload: { displayName: "Retry" },
      });
      const idRetry = await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, p2, nowMs),
      );
      await db.collection("email_outbox").doc(idRetry).update({ attempts: 3 });
      let observedLease = "";
      const res4 = await dispatchOutboxEntry(idRetry, {
        db,
        kms,
        fromEmail: "s@b.test",
        now: () => nowMs,
        transport: {
          send: async () => {
            observedLease = String(fake.store.get("email_outbox")?.get(idRetry)?.leaseUntil ?? "");
            throw new Error("temp_err");
          },
        },
      });
      expect(observedLease).toBe(new Date(nowMs + 60_000).toISOString());
      expect(res4).toEqual({ status: "failed" });
      expect(fake.store.get("email_outbox")?.get(idRetry)?.status).toBe("failed");

      nowMs += 72 * 60 * 60_000 - 1_000;
      const res5 = await dispatchOutboxEntry(idRetry, {
        db,
        kms,
        fromEmail: "s@b.test",
        now: () => nowMs,
        transport: {
          send: async () => {
            throw new Error("final_err");
          },
        },
      });
      expect(res5).toEqual({ status: "dead_letter" });
      const deadRow = fake.store.get("email_outbox")?.get(idRetry);
      expect(deadRow?.payloadEnc).toBeNull();
      expect(deadRow?.ttlAt).toBeInstanceOf(Timestamp);
      expect((deadRow?.ttlAt as Timestamp | undefined)?.toMillis()).toBe(nowMs + 30 * DAY_MS);

      // Deleted mid-dispatch before failure update returns "failed" cleanly
      const p3 = await prepareEncryptedEmail(kms, {
        toEmail: "del@b.test",
        template: "mfa_changed_alert",
        locale: "en",
        payload: { displayName: "Del" },
      });
      const idDel = await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, p3, nowMs),
      );
      const resDel = await dispatchOutboxEntry(idDel, {
        db,
        kms,
        fromEmail: "s@b.test",
        now: () => nowMs,
        transport: {
          send: async () => {
            fake.store.get("email_outbox")?.delete(idDel);
            throw new Error("gone");
          },
        },
      });
      expect(resDel).toEqual({ status: "failed" });

      // sweepPendingOutbox counts dead_letter transitions in failed & respects createdAt asc ordering
      const pOlder = await prepareEncryptedEmail(kms, {
        toEmail: "older@b.test",
        template: "mfa_changed_alert",
        locale: "en",
        payload: {},
      });
      const pNewer = await prepareEncryptedEmail(kms, {
        toEmail: "newer@b.test",
        template: "mfa_changed_alert",
        locale: "en",
        payload: {},
      });
      const idOlder = await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, pOlder, nowMs - 5_000),
      );
      const idNewer = await db.runTransaction(async (tx) =>
        enqueuePreparedEmailInTransaction(tx, db, pNewer, nowMs),
      );
      await db
        .collection("email_outbox")
        .doc(idOlder)
        .update({ createdAt: new Date(nowMs - 73 * 60 * 60_000).toISOString() });
      const sentOrder: string[] = [];
      const sweep = await sweepPendingOutbox({
        db,
        kms,
        fromEmail: "s@b.test",
        now: () => nowMs,
        transport: {
          send: async (m) => {
            sentOrder.push(m.outboxId);
          },
        },
      });
      expect(sweep).toEqual({ dispatched: 1, failed: 1 });
      expect(sentOrder).toEqual([idNewer]);
    });
  });

  describe("8. src/server/security/kms.ts, rate-limit.ts & cookies.ts remaining mutants", () => {
    it("kills KMS regex anchors, DEK length mismatch, and CRC32C boundary validation mutants", async () => {
      // Base64url regex anchors
      expect(() => decodeStrictBase64Url("!aaa", "f")).toThrow();
      expect(() => decodeStrictBase64Url("aaa!", "f")).toThrow();

      // LocalKmsProvider unwrap with valid GCM tag but 16-byte DEK -> throws DEK length mismatch
      const masterKeyHex = "a1".repeat(32);
      const hkdfSaltHex = "b2".repeat(32);
      const localKms = new LocalKmsProvider({
        masterKeyHex,
        hkdfSaltHex,
        activeKekVersion: "v1",
        env: { NODE_ENV: "test" },
      });
      const kek = deriveKeyFromHex(masterKeyHex, hkdfSaltHex, "sentineldesk:kek:v1", 32);
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", kek, iv);
      cipher.setAAD(Buffer.from("sentineldesk:dek-wrap:v1", "utf8"));
      const ct16 = Buffer.concat([cipher.update(Buffer.alloc(16, 0x33)), cipher.final()]);
      const wrapped16 = Buffer.concat([iv, cipher.getAuthTag(), ct16]).toString("base64url");
      await expect(localKms.unwrapKey(wrapped16, "v1")).rejects.toThrow(
        /Invalid wrapped DEK length/,
      );

      // GcpKmsProvider regex anchors & CRC32C edge rejections
      const keyResource = "projects/p/locations/global/keyRings/kr/cryptoKeys/k";
      expect(() => new GcpKmsProvider({ keyResource: `x${keyResource}` })).toThrow();
      const dek = Buffer.alloc(32, 0x44);
      const ct = Buffer.from("cipher-bytes-here");
      const ctCrc = crc32c(ct);
      const dekCrc = crc32c(dek);

      const badVersionKms = new GcpKmsProvider({
        keyResource,
        client: {
          encrypt: async () => [
            {
              ciphertext: ct,
              verifiedPlaintextCrc32c: false,
              verifiedAdditionalAuthenticatedDataCrc32c: true,
              ciphertextCrc32c: { value: ctCrc },
            },
          ],
          decrypt: async () => [{ plaintext: dek, plaintextCrc32c: { value: ` ${dekCrc} ` } }],
        },
      });
      await expect(badVersionKms.wrapKey(dek)).rejects.toThrow(/plaintext CRC32C/);
      await expect(
        badVersionKms.unwrapKey(ct.toString("base64url"), `${keyResource}/cryptoKeyVersions/0`),
      ).rejects.toThrow(/Invalid kekVersion/);
      await expect(
        badVersionKms.unwrapKey(ct.toString("base64url"), `${keyResource}/cryptoKeyVersions/1a`),
      ).rejects.toThrow(/Invalid kekVersion/);
      await expect(
        badVersionKms.unwrapKey(ct.toString("base64url"), `${keyResource}/cryptoKeyVersions/1/x`),
      ).rejects.toThrow(/Invalid kekVersion/);
      // Padded string CRC32C on Buffer plaintext succeeds!
      const okBuf = await badVersionKms.unwrapKey(
        ct.toString("base64url"),
        `${keyResource}/cryptoKeyVersions/12`,
      );
      expect(okBuf.equals(dek)).toBe(true);

      // Missing/null/invalid CRC32C fields rejected on both encrypt & decrypt
      for (const badCrc of [
        undefined,
        { value: null },
        { value: "abc" },
        { value: "123x" },
        { value: "x123" },
        { value: 0x100000000 },
        { value: Number.NaN },
      ]) {
        const kms = new GcpKmsProvider({
          keyResource,
          client: {
            encrypt: async () => [
              {
                ciphertext: ct,
                verifiedPlaintextCrc32c: true,
                verifiedAdditionalAuthenticatedDataCrc32c: true,
                ciphertextCrc32c: badCrc as never,
              },
            ],
            decrypt: async () => [{ plaintext: dek, plaintextCrc32c: badCrc as never }],
          },
        });
        await expect(kms.wrapKey(dek)).rejects.toThrow(/CRC32C/);
        await expect(kms.unwrapKey(ct.toString("base64url"), keyResource)).rejects.toThrow(
          /CRC32C/,
        );
      }

      // Decrypt returning wrong-length Buffer (16B) rejects
      const shortDek = Buffer.alloc(16, 0x11);
      const shortKms = new GcpKmsProvider({
        keyResource,
        client: {
          encrypt: async () => [{ ciphertext: ct }],
          decrypt: async () => [
            { plaintext: shortDek, plaintextCrc32c: { value: crc32c(shortDek) } },
          ],
        },
      });
      await expect(shortKms.unwrapKey(ct.toString("base64url"), keyResource)).rejects.toThrow(
        /DEK length mismatch/,
      );
    });

    it("kills rate-limit earliestExpiry, nextPruneAtMs, Upstash non-Error catch, and timeout predicate mutants", async () => {
      // LocalSlidingWindowRateLimiter default clock + saturation picks EARLIER of two expiries
      const defaultLocal = new LocalSlidingWindowRateLimiter();
      expect((await defaultLocal.consume("b", "k", { limit: 2, windowMs: 5_000 })).allowed).toBe(
        true,
      );

      const nowMs = 1_760_000_000_000;
      const local = new LocalSlidingWindowRateLimiter({ now: () => nowMs, maxEntriesPerBucket: 2 });
      // k1 expires at nowMs + 20_000; k2 expires EARLIER at nowMs + 5_000!
      await local.consume("b", "k1", { limit: 2, windowMs: 20_000 });
      await local.consume("b", "k2", { limit: 2, windowMs: 5_000 });
      const sat = await local.consume("b", "k3", { limit: 2, windowMs: 10_000 });
      expect(sat.allowed).toBe(false);
      expect(sat.resetAtMs).toBe(nowMs + 5_000);
      expect(sat.retryAfterSeconds).toBe(5);
      // Existing key k1 still allowed when bucket at maxEntriesPerBucket
      const k1Again = await local.consume("b", "k1", { limit: 2, windowMs: 20_000 });
      expect(k1Again.allowed).toBe(true);
      expect(k1Again.remaining).toBe(0);

      // UpstashRateLimiter: non-Error thrown -> fail-closed 429; normal deny (success:false, limit:0, reset:0) != timeout; success:true, limit:0, reset>0 != timeout
      const upNonErr = new UpstashRateLimiter({
        now: () => nowMs,
        executeLimit: async () => {
          throw "raw_string_failure";
        },
      });
      const errRes = await upNonErr.consume("b", "k", { limit: 5, windowMs: 60_000 });
      expect(errRes).toEqual({
        allowed: false,
        limit: 5,
        remaining: 0,
        resetAtMs: nowMs + 5_000,
        retryAfterSeconds: 5,
        unavailable: true,
      });

      const upNotTimeout = new UpstashRateLimiter({
        now: () => nowMs,
        executeLimit: async () => ({
          success: true,
          limit: 0,
          remaining: 0,
          reset: nowMs + 30_000,
        }),
      });
      const notTimeoutRes = await upNotTimeout.consume("b", "k", { limit: 5, windowMs: 60_000 });
      expect(notTimeoutRes.allowed).toBe(true);

      const upTimeoutReason = new UpstashRateLimiter({
        now: () => nowMs,
        executeLimit: async () => ({
          success: true,
          limit: 5,
          remaining: 4,
          reset: nowMs + 30_000,
          reason: "timeout",
        }),
      });
      const reasonRes = await upTimeoutReason.consume("b", "k", { limit: 5, windowMs: 60_000 });
      expect(reasonRes.allowed).toBe(false);
      expect(reasonRes.resetAtMs).toBe(nowMs + 5_000);

      // Default Upstash constructor path with mocked fetch failing -> hits real Ratelimit creation + fail-closed catch
      vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new Error("network_down"));
      const realUp = new UpstashRateLimiter({
        url: "https://mock.upstash.io",
        token: "tok_test",
        now: () => nowMs,
      });
      const realUpRes = await realUp.consume("b", "k", { limit: 5, windowMs: 500 });
      expect(realUpRes.allowed).toBe(false);
      expect(realUpRes.retryAfterSeconds).toBe(5);
    });

    it("kills cookies.ts sealed payload validation, exact lengths, and signed regex anchors", () => {
      expect(
        shouldUseSecureCookies({ NODE_ENV: "test", ALLOW_INSECURE_LOCAL_COOKIES: "false" }),
      ).toBe(true);
      expect(
        shouldUseSecureCookies({ NODE_ENV: "test", ALLOW_INSECURE_LOCAL_COOKIES: "true" }),
      ).toBe(false);

      const sealKey = Buffer.alloc(32, 0x77);
      const hmacKey = Buffer.alloc(32, 0x88);
      const nowMs = 1_760_000_000_000;

      // Exact challenge length 16 and 256 valid; 15 and 257 rejected; malformed JSON fields rejected
      const sealRawJson = (obj: unknown, aad = "sentineldesk:webauthn-seal:v1") => {
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv("aes-256-gcm", sealKey, iv);
        cipher.setAAD(Buffer.from(aad, "utf8"));
        const enc = Buffer.concat([
          cipher.update(Buffer.from(JSON.stringify(obj), "utf8")),
          cipher.final(),
        ]);
        return `seal.${Buffer.concat([iv, cipher.getAuthTag(), enc]).toString("base64url")}`;
      };

      expect(
        unsealWebAuthnChallengeCookie(
          sealWebAuthnChallengeCookie(
            {
              challenge: "c".repeat(16),
              uaHash: "a".repeat(64),
              expMs: nowMs + 1,
              flow: "authenticate",
            },
            sealKey,
          ),
          sealKey,
          nowMs,
        )?.challenge,
      ).toBe("c".repeat(16));
      expect(
        unsealWebAuthnChallengeCookie(
          sealWebAuthnChallengeCookie(
            {
              challenge: "c".repeat(256),
              uaHash: "a".repeat(64),
              expMs: nowMs + 1,
              flow: "authenticate",
            },
            sealKey,
          ),
          sealKey,
          nowMs,
        )?.challenge,
      ).toBe("c".repeat(256));

      for (const badPayload of [
        { c: 123, u: "a".repeat(64), e: nowMs + 1000, f: "authenticate" },
        { c: "c".repeat(15), u: "a".repeat(64), e: nowMs + 1000, f: "authenticate" },
        { c: "c".repeat(257), u: "a".repeat(64), e: nowMs + 1000, f: "authenticate" },
        { c: "c".repeat(20), u: 123, e: nowMs + 1000, f: "authenticate" },
        { c: "c".repeat(20), u: "a".repeat(63), e: nowMs + 1000, f: "authenticate" },
        { c: "c".repeat(20), u: "a".repeat(64), e: "not-num", f: "authenticate" },
        { c: "c".repeat(20), u: "a".repeat(64), e: nowMs + 1000, f: "register" },
      ]) {
        expect(unsealWebAuthnChallengeCookie(sealRawJson(badPayload), sealKey, nowMs)).toBeNull();
      }
      // Wrong AAD rejected
      expect(
        unsealWebAuthnChallengeCookie(
          sealRawJson(
            { c: "c".repeat(20), u: "a".repeat(64), e: nowMs + 1000, f: "authenticate" },
            "wrong:aad",
          ),
          sealKey,
          nowMs,
        ),
      ).toBeNull();
      expect(unsealWebAuthnChallengeCookie(undefined, sealKey, nowMs)).toBeNull();

      // Signed cookie regex anchors
      expect(() => signWebAuthnChallengeCookie("!ch_valid", hmacKey)).toThrow();
      expect(() => signWebAuthnChallengeCookie("ch_valid!", hmacKey)).toThrow();
      expect(verifyWebAuthnChallengeCookie(`!ch_valid.${"a".repeat(64)}`, hmacKey)).toBeNull();
      expect(verifyWebAuthnChallengeCookie(`ch_valid!.${"a".repeat(64)}`, hmacKey)).toBeNull();
    });
  });

  describe("9. src/server/auth/helpers.ts, types.ts & src/server/internal/cron.ts mutation killers", () => {
    it("kills helpers UA mobile/OS, refresh cookie regex anchors, extractRequestMeta env loading, readBoundedJsonBody, and AlreadyExists checks", async () => {
      const secret = "cc".repeat(32);
      expect(hmacEmail(" Alice@Example.COM ", secret)).toBe(
        crypto
          .createHmac("sha256", Buffer.from(secret, "hex"))
          .update("email:v1:alice@example.com", "utf8")
          .digest("hex"),
      );
      expect(hashTokenSha256("abc")).toBe(
        crypto.createHash("sha256").update("abc", "utf8").digest("hex"),
      );

      // parseRefreshCookieValue regex anchors & dot edges
      const validSid = "sid_12345678-1234-1234-1234-123456789abc";
      const validSec = "A".repeat(32);
      expect(parseRefreshCookieValue(`${validSid}.${validSec}`)).toEqual({
        sid: validSid,
        secret: validSec,
      });
      for (const bad of [
        "",
        "nodot",
        `.${validSec}`,
        `${validSid}.`,
        `${validSid}.${validSec}.extra`,
        `x${validSid}.${validSec}`,
        `${validSid}x.${validSec}`,
        `${validSid}.!${validSec}`,
        `${validSid}.${validSec}!`,
      ]) {
        expect(parseRefreshCookieValue(bad), `expected null for ${bad}`).toBeNull();
      }

      // normalizeUaFamily & summarizeUserAgent branches
      expect(normalizeUaFamily("   ")).toBe("unknown");
      expect(normalizeUaFamily("curl/8.5.0")).toBe("cli");
      expect(normalizeUaFamily("Mozilla/5.0 (Linux; Android 14) Chrome/130.0")).toBe(
        "Chrome / Android / mobile",
      );
      expect(normalizeUaFamily("Mozilla/5.0 (iPhone; CPU iPhone OS 18) Safari/604")).toBe(
        "Safari / iOS / mobile",
      );
      expect(normalizeUaFamily("Mozilla/5.0 (iPad; CPU OS 18) Safari/604")).toBe(
        "Safari / iOS / mobile",
      );
      expect(normalizeUaFamily("Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0")).toBe(
        "Firefox / Linux / desktop",
      );
      expect(normalizeUaFamily("Mozilla/5.0 (X11; Linux x86_64) Mobile Firefox/131.0")).toBe(
        "Firefox / Linux / mobile",
      );
      expect(summarizeUserAgent("CustomApp/1.0")).toBe("Browser / Unknown OS");
      expect(normalizeUaFamily("CustomApp/1.0")).toBe("Browser / Unknown OS / desktop");
      const uaKey = Buffer.alloc(32, 0x12);
      expect(computeUaHash("Mozilla/5.0 (iPhone) Safari/604", uaKey)).not.toBe(
        computeUaHash("Mozilla/5.0 (Macintosh; Mac OS X) Safari/604", uaKey),
      );

      // extractRequestMeta loading env defaults including TRUST_PROXY_IPS trimming/filtering
      const keys = makeAuditKeys();
      setValidTestEnv(keys);
      process.env.TRUST_PROXY_MODE = "whitelist";
      process.env.TRUST_PROXY_IPS = " , 10.0.0.1 , ";
      resetServerEnvCacheForTests();
      const meta = extractRequestMeta(
        new Headers({ "x-forwarded-for": "203.0.113.55, 10.0.0.1" }),
        { socketIp: "10.0.0.1" },
      );
      expect(meta.clientIp).toBe("203.0.113.55");
      expect(meta.userAgentSummary).toBe("Unknown Client");

      // readBoundedJsonBody: missing Content-Length, stream error, UTF-8 multi-byte exact maxBytes, Zod error
      const schema = z.object({ v: z.string() });
      const thaiBody = JSON.stringify({ v: "กข" }); // > char length in UTF-8 bytes
      const thaiBytes = Buffer.byteLength(thaiBody, "utf8");
      const nullBodyReq = {
        headers: new Headers(),
        body: null,
        text: async () => thaiBody,
      } as unknown as Request;
      expect(await readBoundedJsonBody(nullBodyReq, schema, thaiBytes)).toEqual({
        ok: true,
        data: { v: "กข" },
      });
      expect(await readBoundedJsonBody(nullBodyReq, schema, thaiBytes - 1)).toEqual({
        ok: false,
        status: 413,
        code: "PAYLOAD_TOO_LARGE",
      });
      const badJsonReq = new Request("http://localhost/x", { method: "POST", body: "{not-json" });
      expect(await readBoundedJsonBody(badJsonReq, schema)).toEqual({
        ok: false,
        status: 400,
        code: "INVALID_JSON",
      });
      const badSchemaReq = new Request("http://localhost/x", {
        method: "POST",
        body: JSON.stringify({ v: 123 }),
      });
      expect(await readBoundedJsonBody(badSchemaReq, schema)).toEqual({
        ok: false,
        status: 400,
        code: "VALIDATION_ERROR",
      });

      // isFirestoreAlreadyExistsError
      expect(isFirestoreAlreadyExistsError(null)).toBe(false);
      expect(isFirestoreAlreadyExistsError("ALREADY_EXISTS")).toBe(false);
      expect(isFirestoreAlreadyExistsError({ code: 6 })).toBe(true);
      expect(isFirestoreAlreadyExistsError({ code: "already-exists" })).toBe(true);
      expect(isFirestoreAlreadyExistsError({ code: "ALREADY_EXISTS" })).toBe(true);
      expect(isFirestoreAlreadyExistsError({ message: "6 ALREADY_EXISTS: doc" })).toBe(true);
      expect(isFirestoreAlreadyExistsError({ code: 7, message: "PERMISSION_DENIED" })).toBe(false);
    });

    it("kills resolveAuthDeps env fallbacks, drainOrScheduleAuditOutbox inline catch, and handleCronJob audit-outbox/auth edges", async () => {
      const keys = makeAuditKeys();
      setValidTestEnv(keys);
      process.env.TURNSTILE_SECRET_KEY = "ts_from_env";
      resetServerEnvCacheForTests();

      const fake = new FakeFirestore();
      const db = fake.asFirestore();
      const kms = makeLocalKms();
      const rateLimiter = new LocalSlidingWindowRateLimiter();

      // resolveAuthDeps pulls every omitted secret/config from getServerEnv()
      const resolved = resolveAuthDeps({ db, kms, rateLimiter });
      expect(resolved.signingPrivateKeyPem).toBe(keys.privateKeyPem);
      expect(resolved.jwtSecretHex).toBe("33".repeat(32));
      expect(resolved.csrfSecretHex).toBe("44".repeat(32));
      expect(resolved.emailHmacSecretHex).toBe("66".repeat(32));
      expect(resolved.ipHmacSecretHex).toBe("55".repeat(32));
      expect(resolved.appBaseUrl).toBe("http://localhost:3000");
      expect(resolved.webauthnRpId).toBe("localhost");
      expect(resolved.webauthnRpName).toBe("SentinelDesk");
      expect(resolved.turnstileSecretKey).toBe("ts_from_env");
      expect(resolved.allowLocalTurnstileBypass).toBe(true);
      expect(resolved.constantTimeFloorMs).toBe(120);
      expect(resolved.getWebauthnSealKey().length).toBe(32);

      // With cookieKey provided, sealKey derives deterministically from cookieKey
      const cookieKey = Buffer.alloc(32, 0x33);
      const rWithCookie = resolveAuthDeps({
        db,
        kms,
        rateLimiter,
        signingPrivateKeyPem: keys.privateKeyPem,
        jwtSecretHex: "33".repeat(32),
        csrfSecretHex: "44".repeat(32),
        emailHmacSecretHex: "66".repeat(32),
        ipHmacSecretHex: "55".repeat(32),
        uaKey: Buffer.alloc(32, 1),
        refreshMacKey: Buffer.alloc(32, 2),
        webauthnCookieKey: cookieKey,
        appBaseUrl: "https://sd.example/",
      });
      expect(rWithCookie.appBaseUrl).toBe("https://sd.example");
      expect(
        rWithCookie
          .getWebauthnSealKey()
          .equals(
            crypto
              .createHmac("sha256", cookieKey)
              .update(HKDF_PURPOSES.WEBAUTHN_CHALLENGE_SEAL, "utf8")
              .digest(),
          ),
      ).toBe(true);

      // drainOrScheduleAuditOutbox inline catch swallows drain error cleanly (does not throw)
      const outboxId = await db.runTransaction(async (tx) =>
        enqueueAuditOutboxInTransaction(
          tx,
          db,
          {
            eventType: "auth.mfa.locked",
            actorUid: "usr_cron",
            targetType: "user",
            targetId: "usr_cron",
            outcome: "denied",
            ipHash: "aa".repeat(32),
            userAgentSummary: "Chrome",
            requestId: "req_cron_1",
          },
          Date.UTC(2026, 11, 8, 12, 0, 0),
        ),
      );
      await expect(
        drainOrScheduleAuditOutbox(outboxId, {
          ...rWithCookie,
          signingPrivateKeyPem: "invalid-pem",
        }),
      ).resolves.toBeUndefined();

      // handleCronJob auth checks: missing header, whitespace secret, non-Bearer, empty token, padded valid secret, default env secret, and job === "audit-outbox"
      expect(await handleCronJob("audit-outbox", null, { cronSecret: "sec" })).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });
      expect(await handleCronJob("audit-outbox", "Bearer sec", { cronSecret: "   " })).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });
      expect(await handleCronJob("audit-outbox", "Basic sec", { cronSecret: "sec" })).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });
      expect(await handleCronJob("audit-outbox", "Bearer   ", { cronSecret: "sec" })).toEqual({
        ok: false,
        status: 401,
        code: "UNAUTHORIZED",
      });

      // Default cronSecret from getServerEnv() ("77".repeat(32)) + job === "audit-outbox" drains pending outbox!
      const envSecret = getServerEnv().CRON_SECRET ?? "";
      const auditJobRes = await handleCronJob("audit-outbox", `Bearer  ${envSecret}  `, {
        db,
        signingPrivateKeyPem: keys.privateKeyPem,
      });
      expect(auditJobRes).toEqual({
        ok: true,
        status: 200,
        job: "audit-outbox",
        audit: { committed: 1, failed: 0 },
      });

      // outbox-sweep with padded expectedSecret & default now
      const sweepJobRes = await handleCronJob("outbox-sweep", `Bearer ${envSecret}`, {
        cronSecret: `  ${envSecret}  `,
        db,
        kms,
        signingPrivateKeyPem: keys.privateKeyPem,
        fromEmail: "s@b.test",
        transport: { send: async () => {} },
      });
      expect(sweepJobRes).toEqual({
        ok: true,
        status: 200,
        job: "outbox-sweep",
        email: { dispatched: 0, failed: 0 },
        audit: { committed: 0, failed: 0 },
      });
    });
  });
});
