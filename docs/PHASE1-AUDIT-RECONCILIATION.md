# SentinelDesk Phase 1 — Doubt Gate 1 Audit Reconciliation & TDD Remediation Blueprint

> **Date:** 2026-11-29  
> **Scope:** Phase 1 Perimeter & Security/Crypto Core (`src/proxy.ts`, `src/app/[locale]/layout.tsx`, `src/env.ts`, `src/server/security/*.ts`, and Phase 1 Unit/PBT/E2E suites)  
> **Contract:** `Plan.md` (v2.1 Locked Baseline — ADRs 01–04, Global Constraints 1–9, OWASP ASVS 5.0 L2 Full + L3 Application Controls)  
> **Method:** Independent source inspection + read-only runtime reproduction against installed packages (`next@16.4.6`, `next-intl@4.16.2`, `jose@6.2.18`, `@google-cloud/kms@6.3.0`, `pino@10.4.0`, `fast-check@4.11.0`, `Node v26.13.1 LTS`).  
> **Note on Count:** Reconciles all **24 merged candidate findings (`F01`–`F24`)** produced by the two prior adversarial reviewers.

---

## Executive Summary

| Classification | Count | Findings |
|---|---:|---|
| **`CONFIRMED`** | **18** | `F01`, `F02`, `F03`, `F05`, `F06`, `F09` *(+ ADR-01 mutation)*, `F10`, `F11`, `F13`, `F14`, `F16`, `F17` *(+ ASVS V6.4.2 mutation)*, `F18`, `F20`, `F21`, `F22`, `F23`, `F24` |
| **`PARTIAL`** | **6** | `F04`, `F07`, `F08`, `F12`, `F15`, `F19` *(each has real confirmed defects plus 1 specific refuted/overstated or non-exploitable sub-claim)* |
| **`VALID TRADE-OFF` (top-level)** | **0** | *(2 sub-claims classified as trade-offs inside `F07(f)` and `F17(c)`)* |
| **`FALSE POSITIVE` (top-level)** | **0** | *(4 sub-claims explicitly refuted inside `F04`, `F08`, `F12(a)`, `F15(b)`)* |
| **`CONTRACT MISREAD` (top-level)** | **0** | *(1 ADR ambiguity surfaced at `F09` ADR-01; 1 spec omission at `F07(d)` `Plan.md` §6; 1 spec upgrade at `F17(c)` ASVS V6.4.2)* |

**Calibrated Severity Distribution** *(per `security-audit` skill — zero inflation; only demonstrated impact counts)*:
- **Critical (0):** None (no unauthenticated RCE, full DB compromise, or arbitrary account takeover).
- **High (3):** `F01` (2-byte Markdown infinite loop / Node OOM crash), `F02` (Proxy vs `next-intl` path canonicalization desync downgrading `/app`/`/admin` to `Cache-Control: public` and dropping `Referrer-Policy: no-referrer`), `F06` (Audit chain ECDSA signature stripping + genesis truncation + cross-shard mixing).
- **Medium (16):** `F03`, `F04`, `F05`, `F07`, `F08`, `F09`, `F10`, `F11`, `F12`, `F13`, `F14`, `F15`, `F16`, `F19`, `F21`, `F24` *(test integrity)*.
- **Low (5):** `F17`, `F18`, `F20`, `F22`, `F23`.

**Key Refutations Caught During Independent Verification (Do NOT Blindly Implement Wrong Fixes):**
1. **`F12(a)` (`GcpKmsProvider.unwrapKey`):** Per `@google-cloud/kms@6.3.0` (`key_management_service_client.d.ts:966-969`), Cloud KMS symmetric `decrypt()` **requires the `CryptoKey` resource (`this.keyResource`)** and rejects `/cryptoKeyVersions/N` — the KMS server selects the key version from the ciphertext itself. Passing `kekVersion` into `client.decrypt({ name })` would **break production decryption**. Correct fix: validate `kekVersion` belongs to `this.keyResource` while still passing `name: this.keyResource` to `decrypt()`.
2. **`F04` (`Location` redirect poisoning):** Live test + `next-intl@4.16.2` `middleware.js` (`function z`) proves `next-intl` only reads `X-Forwarded-Host` into `Location` when `routing.domains` is configured (SentinelDesk has none), and `sanitizePathname` collapses `//` before redirect creation. `Link` header poisoning IS 100% confirmed (both `X-Forwarded-Host` and `GET /en//evil.example`), while `Location` poisoning via `next-intl` is refuted under current config.
3. **`F15(b)` (opaque `"null"` `Origin` header):** Live test proves `new URL("null")` throws `TypeError` (returns `ORIGIN_INVALID`), and against any `http(s)` `allowedOrigin`, `canonicalAllowed` is never `"null"`. Only an invalid non-HTTP `allowedOrigin` (e.g., `data:`/`file:`) could match `"null"`. However, `Origin: http://user:pass@localhost:3000/path` IS genuinely accepted and must be fixed via exact string comparison.
4. **`F07(f)` (ECDSA High-S malleability):** Live-confirmed in Node 26 `crypto.verify`, **but non-exploitable trade-off** here because `signature` is never hashed into `entryHash`, `prevHash`, or document IDs and is not used as a deduplication key. Optional low-S canonicalization is cheap (~25 lines) but low priority.
5. **`F19` (`Error` object properties):** Live Pino `10.4.0` test proves top-level wildcarded properties on `Error` (`err.password`, `err.token`) **are** redacted by `*.password`, whereas un-wildcarded keys (`err.privateKey`, `err.wrappedDek`) and nested `err.cause.password` leak.

---

## Section 1: Verification Verdict Table (F01–F24)

| ID | Target | Verdict | Severity | Concrete Verification Proof (Exact Lines / Live Runtime Evidence) | Rationale & Sub-Claim Breakdown |
|---|---|---|---|---|---|
| **F01** | `src/server/security/safe-markdown.ts:208-271` | **`CONFIRMED`** | **High** | Heading check (`:209-212`) requires `line.charAt(hashes) === " "` (ASCII 0x20), while paragraph loop (`:264`) breaks on `/^#{1,6}\s/.test(cur)`. For `"#\t"` or `"#\u00a0"`: `trimmed` is `"#"` (len 1), heading check is `false`, paragraph loop matches `/^#{1,6}\s/` and `break`s on iteration 0 with `idx` unchanged -> infinite loop pushing empty paragraphs until Node OOM. | Any self-registered user or PAT submitting 2-byte `pocMarkdown` (`"#\t"`) causes deterministic single-request Node.js OOM crash (stored DoS if saved on a Finding). |
| **F02** | `src/proxy.ts:33-84`, `src/server/security/headers.ts:12-44` | **`CONFIRMED`** | **High** | Live test on `next@16.4.6` + `next-intl@4.16.2`: `/en//admin` & `/en/%61pp` classify as `"public"` (`Cache-Control: public, max-age=0, must-revalidate`) while `next-intl` returns HTTP 200 with `x-middleware-rewrite: http://localhost:3000/en/admin` & `/en/app`. `/en/auth/%72eset-password` & `/en/auth/reset-%09password` classify as `"auth"` (dropping `Referrer-Policy: no-referrer`) while `next-intl` rewrites to `/en/auth/reset-password`. `/EN/auth/reset-password` classifies as `"public"` on 307 redirect. | `proxy.ts:34` classifies raw `request.nextUrl.pathname` *before* `intlMiddleware` (`:56`) runs `decodePathname` + `sanitizePathname` + case-insensitive locale matching (`next-intl/utils.js`), and never re-classifies the rewritten/redirected target. Defeats explicit `no-store, private` and `no-referrer` controls. |
| **F03** | `src/proxy.ts:87-91` | **`CONFIRMED`** | **Medium** | Live regex test of `:89` (`"/((?!_next/static|_next/image|favicon\\.ico|robots\\.txt|sitemap\\.xml|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico|woff2?)$).*)"`): returns `false` (skips `proxy.ts`) for `/api/v1/assets/foo.png`, `/en/app/x.svg`, `/en/app/report.ico`, `/robots.txt/anything`, `/sitemap.xml/evil`, `/favicon.ico/evil`. Confirmed `public/` directory is currently empty. | Overbroad extension exclusion and unanchored root filenames bypass all perimeter security headers (CSP, `X-Frame-Options`, `nosniff`, `Cache-Control: no-store`, HSTS) and `stripUntrustedRequestHeaders` on matching API/app routes. Authz stays in DAL (ASVS V8), calibrating severity at Medium. |
| **F04** | `src/proxy.ts:43,56,75-78`, `src/server/security/headers.ts:3-10,46-56` | **`PARTIAL`** | **Medium** | Live test on `next-intl@4.16.2`: (1) `GET /en` + `X-Forwarded-Host: evil.example` + `X-Forwarded-Proto: https` emits `Link: <https://evil.example/en>; rel="alternate"...`; (2) `GET /en//evil.example` emits `Link: ... <http://evil.example/>; rel="alternate"; hreflang="x-default"` (`getAlternateLinksHeaderValue.js` skips `sanitizePathname`, resolving `new URL("//evil.example", f)`); (3) `GET /` + `X-Forwarded-Host: evil.example` returned `Location: http://localhost:3000/en` (**not** poisoned — `middleware.js` `z()` only uses `x-forwarded-host` when `routing.domains` is set); (4) `headers.ts:3-10` omits `x-next-intl-locale`, `x-forwarded-proto`, `x-forwarded-port`, `x-nextjs-*`, `x-invoke-*` (and on malformed `%ZZ`, `next-intl` catches `URIError` and skips overwriting `x-next-intl-locale`). | Confirmed: `Link` header poisoning (both vectors) and incomplete internal header stripping. Refuted sub-claim: `next-intl` `Location` redirect poisoning does not fire without `routing.domains`. Still sanitize `NextRequest` passed to `intlMiddleware` and anchor/restrict `Link` to canonical `public` routes with `APP_BASE_URL`. |
| **F05** | `src/server/security/rate-limit.ts:41-101,151-186` | **`CONFIRMED`** | **Medium** | (a) Shared `store` (`:41`) + `evictIfNeeded(nowMs, opts.windowMs)` (`:50-63`) deletes entries from 15m/1h buckets (`loginEmailIp`/`signupIp`) when `patApi` (60s) hits `maxEntries`; (b) `:65-68` drops oldest active Map key (fail-open, codified in `security-ratelimit.test.ts:107-110`) + O(N) full scan on every new key while full; (c) `:72` `opts.limit < 1` evaluates `false` for `NaN`/`Infinity` -> `active.length >= NaN` is `false` (fail-open forever); (d) `:78,171` `${bucket}:${key}` collides (`"a"+"b:c"` === `"a:b"+"c"`); (e) `UpstashRateLimiter` (`:151-186`) skips `opts` validation and has unbounded `this.limiters` Map. | High impact in Local Pentest mode (cross-bucket/flood lockout wipe breaks brute-force defense); Medium overall because Production mandates `RATE_LIMIT_BACKEND=upstash` (which still shares (d) and (e)). All 5 sub-claims confirmed in source. |
| **F06** | `src/server/security/audit-signer.ts:182-229` | **`CONFIRMED`** | **High** | (a) `:214-222` only checks ECDSA if `signature !== undefined \|\| keyVersion !== undefined` — deleting both on a critical event (`admin.role.change`, `finding.evidence.reveal`) returns `{ valid: true }`; (b) `:196-200` accepts `seq: 42` with `anchorPrevHash = AUDIT_GENESIS_HASH`; (c) `entry.shard` is never checked across entries or against `0..15`; (d) `:192-194` `if (!entry) continue;` skips sparse holes while returning `checked: entries.length`; (e) `:205,210` uses case-insensitive `timingSafeEqualHex`, accepting uppercase hex hashes while `computeAuditEntryHash` emits lowercase. | Directly defeats ADR-03's core tamper-evidence contract: an attacker with Firestore write access can strip ECDSA signatures from critical events, truncate the prefix of a shard chain, or splice entries across shards while the Admin Audit Verifier reports `valid: true`. |
| **F07** | `src/server/security/audit-signer.ts:26-66,92-175` | **`PARTIAL`** | **Medium** | (a) Live: `Object.entries(new Date(...))` is `[]`, so `canonicalizeValue` (`:33`) collapses `Date` / `toJSON()` objects to `{}`; (b) Live: `NaN` & `Infinity` pass `:27-28` into `JSON.stringify` -> `null`; (c) `:26-47` has no cycle/depth guard -> `RangeError` stack overflow; (d) `AuditHashPayload` (`:53-66`) omits `userAgentSummary`, which `Plan.md` §6 (`:187`) mandates in `audit_logs`; (e) `:102` signs raw `entryHashHex` UTF-8 with no entry-vs-checkpoint domain prefix; (f) Live: Node `crypto.verify` accepts flipped `s' = n - s` ECDSA High-S signature; (g) `:172` checks case-sensitive `uid !== "anonymous" && uid !== "unauthenticated"`. | 6 of 7 sub-claims are concrete integrity/spec/correctness defects. **`(f)` ECDSA High-S is classified as a `VALID TRADE-OFF` (Informational)** because `signature` is never hashed into `entryHash`/`prevHash` or used as a dedup key (cannot forge entries or break chain). Low-S normalization is optional (~25 lines). |
| **F08** | `src/server/security/jwt.ts:38-162` | **`PARTIAL`** | **Medium** | Live test on `jose@6.2.18`: (1) JWT without `exp` & `iat` PASSED `jwtVerify` (`:76-80,136-140` omit `requiredClaims`); (2) `aud: ["sentineldesk-web", "evil"]` PASSED `jwtVerify`; (3) `Number.isInteger(1e21)` is `true` vs `Number.isSafeInteger(1e21)` `false` (`:43`); (4) No `maxTokenAge`, no `typ` check, no `token.length` cap, no `ttlSeconds` bounds (`:67,127` allow negative/`NaN`/`Infinity`/huge TTL); (5) `access` and `mfa_setup` share the same raw key and `typ: "JWT"`. **Nuance:** missing `sub` IS already rejected at `:87,147` (`payload.sub !== payload.uid`), and `payload.type` (`:82,142`) already blocks `mfa_setup`→`access` misuse. | Confirmed hardening/token-hygiene & length-DoS gaps (`requiredClaims: ["exp", "iat", "sub"]`, `maxTokenAge`, single-string `aud`, `token.length <= 4096`, `ttlSeconds` bounds, `isSafeInteger`, distinct RFC 8725 `typ` + HKDF/HMAC subkeys). Not High because HS256 forging requires `JWT_ACCESS_SECRET` and `payload.type` already enforces separation. |
| **F09** | `src/server/security/headers.ts:81,129-131`, `src/app/[locale]/layout.tsx:78-80` | **`CONFIRMED`** *(+ ADR-01 Plan Mutation)* | **Medium** | `layout.tsx:79-80` calls `await headers()` on all locale routes (opting `/en`, `/th`, `/en/credits` into dynamic per-request nonces), `headers.ts:81` emits `'nonce-${options.nonce}'` on `zone === "public"`, `proxy.ts:79-81` forwards `Set-Cookie: NEXT_LOCALE=en`, **and** `headers.ts:130` emits `Cache-Control: public, max-age=0, must-revalidate`. | Real defect rooted in ADR-01 ambiguity: serving `Cache-Control: public` (plus `Set-Cookie`) on a nonced dynamic HTML response causes nonce reuse across visitors on shared caches and breaks browser hydration on `304 Not Modified` revalidation (new CSP nonce header vs cached HTML nonce). Fix: `Cache-Control: private, no-store` for nonced responses + update ADR-01 (see Section 2). |
| **F10** | `src/server/security/ip.ts:28-50,156-200` | **`CONFIRMED`** | **Medium** | (a) `:173-199` compares raw `parseStrictIp` strings in `trustedSet`: on Node dual-stack sockets (`::ffff:10.0.0.1`) with `trustedProxies: ["10.0.0.1"]`, `trustedSet.has("::ffff:10.0.0.1")` is `false` -> all traffic collapses to proxy IP -> global rate-limit lockout DoS; same for uppercase/uncompressed IPv6 hops; (b) `:28-38` strips `[...]` and `%...` unconditionally before `net.isIP`, accepting `[127.0.0.1]` and `127.0.0.1%garbage` as valid IPv4. | Confirmed dual-stack `whitelist` outage hazard and malformed-IPv4 acceptance. Calibrated Medium because Vercel production uses `mode: "vercel"`, limiting blast radius to `whitelist` deployments. |
| **F11** | `src/env.ts:170-241` | **`CONFIRMED`** | **Medium** | (a) `:170` computes `isVercel`, but `:195-198` checks only `values.NODE_ENV === "production"` — so `VERCEL=1` / `VERCEL_ENV=preview` with `NODE_ENV !== "production"` skips ALL fail-closed guards (`KMS_PROVIDER=local`, `RATE_LIMIT_BACKEND=local`, `ALLOW_INSECURE_LOCAL_COOKIES=true`, missing Turnstile, `TRUST_PROXY_MODE=none`, etc.); (b) `ProductionGuardInput` (`:137-157`) omits `TRUST_PROXY_IPS`; `:238-240` allows `TRUST_PROXY_MODE=vercel` off-Vercel (enabling `X-Vercel-Forwarded-For` spoofing) and `TRUST_PROXY_MODE=whitelist` with empty `TRUST_PROXY_IPS`. | Direct gap in Global Constraint #3 & ADR-04 fail-closed boot guard. Straightforward fix: treat `isVercel \|\| NODE_ENV === "production"` as hosted/prod and enforce proxy-mode invariants. |
| **F12** | `src/server/security/kms.ts:27-161`, `src/server/security/envelope.ts:53,91-93,114-133` | **`PARTIAL`** | **Medium** | (a) `GcpKmsProvider`: `:106` `.includes("/cryptoKeys/")` accepts `/cryptoKeyVersions/N` (breaks Cloud KMS `decrypt()`); `:121` ignores optional `kekVersion` on `wrapKey`; `:125-128,145-148` omit `additionalAuthenticatedData`; `:156-158` throws without `dek.fill(0)`. **Refuted sub-claim:** per `@google-cloud/kms@6.3.0` (`key_management_service_client.d.ts:966-969`), `decrypt()` MUST pass the `CryptoKey` name (`this.keyResource`), NOT `/cryptoKeyVersions/N`. (b) `LocalKmsProvider` (`:27-38`) lacks runtime guard blocking `VERCEL`/real prod (mandated by ADR-04). (c) `envelope.ts:53,87` accept bare `"v1:"` AAD; `:91-93` & `kms.ts:60,144` use lenient `Buffer.from(..., "base64url")` (live: `Buffer.from("!!!AAAA", "base64url").length === 3`). | Important refutation prevents introducing a production Cloud KMS decryption outage. All other 5 sub-claims are real and surgically fixable (strict CryptoKey regex, KMS AAD bound to `this.keyResource`, `kekVersion` ownership validation on unwrap, `dek.fill(0)`, `LocalKmsProvider` runtime guard, strict AAD & base64url). |
| **F13** | `src/server/security/redirect.ts:18-49,86-95` | **`CONFIRMED`** | **Medium** | Live test: (a) `/%25256aavascript:alert(1)` decodes over 3 rounds to `/javascript:alert(1)` after loop exit, and post-loop `:42-48` omits `SCHEME_PREFIX_RE` -> returns `true`; (b) `/%2525252Fevil.com` stops after 3 rounds at `/%2Fevil.com` without rejecting still-encoded string -> returns `true`; (c) `/api/v1/assets`, `/en/auth/login`, `/en//evil.com` all pass (`en//evil.com` also feeds F04's double-slash `Link` bug). | Clear loop-termination defect in explicit multi-decode defense plus missing rejection of consecutive slashes `//`, `/api/*`, and auth login loops. Calibrated Medium because single-decode browsers keep `/%25...` same-origin unless double-decoded downstream. |
| **F14** | `src/server/security/safe-markdown.ts:42-77,91-175` | **`CONFIRMED`** | **Medium** | Live benchmark: (a) `"![]((".repeat(6553)` (32,765 chars) blocks event loop **364 ms** (`13,106` scans in `findMatchingCloseParen`), `"[](".repeat(10922)` takes **300 ms** ($O(N^2)$); (b) `:43` `stripControlChars` repairs `"ht\x00tps://evil.com"` and `"ht\ttps://evil.com"` into `"https://evil.com"` instead of rejecting, and `:53-60` accepts userinfo phishing URL `https://sentineldesk.app@evil.example`; (c) `:174` `input.slice(0, -1)` accepts negative `maxLength` (returns `len - 1` chars!). | Algorithmic CPU DoS on Node single thread (10 concurrent 32KB payloads stall event loop >3s) plus URL phishing/control-char-repair flaws. Linear-time paren matching + strict URL/bound rejection fixes all three cleanly. |
| **F15** | `src/server/security/csrf.ts:31-65,84-141` | **`PARTIAL`** | **Medium** | (a) `:34,63` HMAC is `csrf:${nonce}` with no `sessionBinding` (`sid`/`anon`); (b) Live: `new URL("http://user:pass@localhost:3000/path").origin` === `"http://localhost:3000"` (**accepted**); **Refuted sub-claim:** live `new URL("null")` throws `Invalid URL` (`ORIGIN_INVALID`), and against HTTP(S) `allowedOrigin`, opaque `"null"` (`data:`/`file:`) never equals `canonicalAllowed`; (c) Live: `Headers` joins duplicate `Content-Type` into `"application/json; charset=utf-8, text/plain"`, and `:86` `.split(";").at(0)?.trim()` returns `"application/json"` (**passes**). | Confirmed: missing session binding (ASVS V3.5.1 defense-in-depth), overly permissive `Origin` URL parsing (userinfo/path accepted), and comma-joined duplicate `Content-Type` bypass. Refuted: `Origin: null` is already rejected; still guard `allowedOrigin` protocol so opaque origins cannot be configured. |
| **F16** | `src/server/security/totp.ts:75-118` | **`CONFIRMED`** | **Medium** | `:93-117` checks `usedHashes` for exact `(uid, code, matchedStep)` but accepts `delta = -1` (step `T-1`) *after* step `T` has already been authenticated (violating RFC 6238 §5.2 monotonic step rule). Also `:116` returns `prunedUsedHashes: activeUsed` *without* appending `{ hash: replayHash, expiresAtMs }` — any caller persisting `result.prunedUsedHashes` silently drops replay protection for the just-used code. | Real RFC 6238 §5.2 replay window weakness (observed older code accepted within 30s after newer code) plus severe Phase 2 caller footgun. Fix: accept `lastAcceptedStep`, reject `matchedStep <= lastAcceptedStep`, return `matchedStep` & `nextUsedHashes` (including the newly consumed entry). |
| **F17** | `src/server/security/backup-codes.ts:8-58` | **`CONFIRMED`** *(+ ASVS V6.4.2 Plan Mutation)* | **Low** | (a) `:35-37` hashes `backup-code:${normalizedCode}` without `uid` (allows cross-account hash transplant if DB write compromised); (b) `:39-58` has no validation on `count` (`<= 0` returns empty arrays; `Infinity`/huge integer causes OOM/hang; floats generate `ceil(count)`); (c) `:21-33` generates 8 × 5 = **40 bits** entropy vs OWASP ASVS 5.0 V6.4.2 64-bit recovery secret guidance. | Low severity because `mfaVerify` rate limit (10/15m) makes online brute-force of 40-bit codes infeasible (`~3.2e-6/yr`, making `(c)` a **`VALID TRADE-OFF`** online). However, upgrading to `XXXX-XXXX-XXXX-XXXX` (**80 bits / 10 random bytes, zero modulo bias**) + `uid` binding + `count` bounds achieves strict ASVS 5.0 V6.4.2 offline resistance and compliance (see Section 2). |
| **F18** | `src/server/security/turnstile.ts:30-90` | **`CONFIRMED`** | **Low** | (a) `:31-33` `allowBypassInLocalMode: true` has no runtime `VERCEL`/prod check; (b) `:30` `if (!input.secretKey)` allows `"   "` whitespace-only keys; (c) `:68-75` HTTP 200 with JSON `"null"` parses to `null`, throwing unhandled `TypeError` on `body.success`; (d) `:54-59` omits `redirect: "error"`; (e) `:87` compares `body.hostname !== input.expectedHostname` case-sensitively. | Defense-in-depth runtime bypass guard, crash resilience on malformed upstream JSON, redirect hardening, and RFC 4343 case-insensitive hostname check. |
| **F19** | `src/server/security/logger.ts:4-51` | **`PARTIAL`** | **Medium** | Live Pino `10.4.0` test proved plaintext leakage for: (1) 7 un-wildcarded keys (`newPassword`, `currentPassword`, `wrappedDek`, `dek`, `privateKey`, `apiKey`, `set-cookie`); (2) depth ≥ 2 (`a.b.password`); (3) capitalized headers (`req.headers.Authorization`, `req.headers.Cookie`); (4) array items (`arr[0].password`); (5) SentinelDesk domain fields absent (`secretBase32`, `otpauthUri`, `plaintextCodes`, `restrictedEvidence`); (6) `:39` dead ternary `test ? "info" : "info"` + unvalidated `LOG_LEVEL` (invalid value throws). **Nuance:** top-level wildcarded `Error` properties (`err.password`, `err.token`) *were* redacted by Pino, while un-wildcarded (`err.privateKey`) and nested `err.cause.password` leaked. | Concrete ASVS 5.0 V16.4 secret-logging risk across nested objects, arrays, mixed-case headers, `Error.cause`, and SentinelDesk domain objects. Fix with expanded `REDACTED_LOG_PATHS` + cycle-safe recursive case-insensitive redaction in Pino `hooks.logMethod`. |
| **F20** | `src/server/security/argon2.ts:18-45` | **`CONFIRMED`** | **Low** | (a) `:29-33` caches `cachedDummyHashPromise` without `.catch` reset — one transient rejection permanently poisons dummy verification; (b) First unknown-user login on cold start runs `hash()` + `verify()` = **2× Argon2id cost** vs 1× for existing users (serverless cold-start timing oracle); (c) `:38` `candidate.slice(0, 128)` truncates UTF-16 code units (allowing 384 UTF-8 bytes for Thai / splitting surrogate pairs) rather than UTF-8 bytes. | Static precomputed valid Argon2id PHC dummy hash (exact `m=19456,t=2,p=1` params) eliminates both (a) and (b) simultaneously; UTF-8 byte-safe truncation closes (c). |
| **F21** | `src/server/security/password-policy.ts:19-111` | **`CONFIRMED`** | **Medium** | Live test: (a) `"a" + "\u200b".repeat(11)` and `"a" + "\u0301".repeat(11)` have `Array.from().length === 12` and pass (`Intl.Segmenter` counts Thai `"สวัสดีรหัสผ่านปลอดภัยสองศูนย์สองหก"` as 27 graphemes vs `a + \u0301 * 11` as **1**!); (b) `"welcome12345!"` strips to `"welcome"` (`:86`), which is NOT in `BREACHED_PASSWORD_STEMS` (`:30` stores `"welcome12345"`!) — broken across 10+ entries; (c) `"ｐａｓｓｗｏｒｄ１２３４"` bypasses check (no NFKC); (d) `:102,108` push duplicate `"CONTAINS_USER_CONTEXT"`; (e) `:19-45` has only 25 entries. | Direct bypass of both NIST 12-char minimum (invisible/combining chars) and breached-password blocklist (`welcome12345!`, `admin1234567!`, fullwidth Unicode). |
| **F22** | `src/env.ts:8`, `hkdf.ts:4`, `jwt.ts:29`, `csrf.ts:6`, `ip.ts:202` | **`CONFIRMED`** | **Low** | All 5 files match `/^[0-9a-fA-F]{64,}$/`. Live Node 26 test: `Buffer.from("a".repeat(65), "hex")` silently drops the 65th nibble -> identical 32-byte Buffer to `"a".repeat(64)`. In `env.ts:39-52`, `"a".repeat(64)` and `"a".repeat(65)` pass the 6-key distinctness check while decoding to the **same key bytes**! | Trivial shared regex fix (`/^(?:[0-9a-fA-F]{2}){32,}$/`) across all 5 files eliminates silent truncation and closes the `env.ts` key-reuse distinctness edge case. |
| **F23** | `src/server/security/hkdf.ts:8-13` | **`CONFIRMED`** | **Low** | `HKDF_PURPOSES` defines only `BACKUP_CODE_HMAC`, `REFRESH_MAC`, `UA_HMAC`, `WEBAUTHN_CHALLENGE_COOKIE`. `tests/unit/security-mfa.test.ts:18` reuses `BACKUP_CODE_HMAC` for `totp.ts`. | While string prefixes (`totp-replay:` vs `backup-code:`) prevent direct collision, ADR-04 / ASVS V11.2 requires explicit HKDF purpose separation (`TOTP_REPLAY_HMAC`). |
| **F24** | `tests/unit/security-{ratelimit,markdown,redirect,turnstile-logger}.test.ts`, `tests/e2e/headers-csp.spec.ts` | **`CONFIRMED`** | **Medium** *(Test Integrity)* | (1) `security-ratelimit.test.ts:72-89` backs `UpstashRateLimiter` with `LocalSlidingWindowRateLimiter` (tautology) and `:107-110` codifies fail-open eviction as expected; (2) Live test proves `fast-check@4.11.0` `fc.string()` generates ONLY ASCII `32..126` (`0x20..0x7e`), explaining why 150 PBT runs missed `"#\t"` (`F01`); (3) `security-turnstile-logger.test.ts:177-178` checks array membership instead of logging nested `wrappedDek`/`privateKey`; (4) `headers-csp.spec.ts` omits canonicalization bypasses, `X-Forwarded-Host`/`//` `Link` checks, matcher edge paths, and `Cache-Control` assertions. | Test weaknesses directly enabled High/Medium bugs (`F01`, `F02`, `F04`, `F05`, `F19`) to pass CI and Stryker. Must be remediated as RED tests before production fixes. |

---

## Section 2: Plan Mutation Notes (`Plan.md` Updates Required Before Code Changes)

Per the **Plan Mutation Protocol (`Plan.md` §7)**, record these 3 explicit clarifications/mutations in `Plan.md` **before** executing the corresponding remediation batches:

### Mutation M1 — ADR-01 (`F09`): Nonce-Gated Dynamic Public Routes & `Cache-Control`
- **Issue:** ADR-01 permits public SEO routes (`/[locale]`, `/[locale]/credits`) to use *"nonce-gated dynamic หาก Next.js hydration inline script ต้องการ"*, which `src/app/[locale]/layout.tsx:79` adopted via `await headers()`. However, `headers.ts:130` still emitted `Cache-Control: public, max-age=0, must-revalidate` (plus `Set-Cookie: NEXT_LOCALE=...`), risking nonce reuse on shared caches and `304 Not Modified` hydration breakage.
- **Locked Decision Update in `Plan.md` ADR-01:**
  - Any HTML route rendered dynamically with a per-request CSP nonce (including `/[locale]` and `/[locale]/credits` when sharing the nonced `LocaleLayout`) **MUST** emit `Cache-Control: private, no-store` (never `public`).
  - Immutable caching remains strictly on content-hashed static bundles under `/_next/static/*`.
  - *(Future Phase 5 option if edge HTML caching is ever desired: split Public SEO into an isolated `(public)` route group without `headers()` or `Set-Cookie` and switch that group to hash-based/SRI static CSP — never mix per-request nonces with `Cache-Control: public`.)*

### Mutation M2 — ASVS 5.0 V6.4.2 (`F17(c)`): Backup Code Entropy Upgrade (40-bit → 80-bit)
- **Issue:** `backup-codes.ts` generates `XXXX-XXXX` (8 × 5 = 40 bits), which is safe against online rate-limited attacks (`10 / 15m`) but below OWASP ASVS 5.0 V6.4.2's ≥ 64-bit recovery secret baseline (and vulnerable to offline GPU guessing if both Firestore hashes and HKDF key were exposed).
- **Locked Decision Update in `Plan.md` §1 (ASVS V6) & §6 (`users.backupCodeHashes`):**
  - Upgrade recovery backup code format to **`XXXX-XXXX-XXXX-XXXX`** (16 chars from 32-char unambiguous Base32 alphabet, derived from `crypto.randomBytes(10)` = **80 bits** exact entropy, zero modulo bias) and bind each HMAC hash to `uid` (`backup-code:v1:${uid}:${normalizedCode}`).
  - Backup codes are generated once, offered for copy/download, and rarely manually typed — minimal UX impact for full ASVS 5.0 V6.4.2 L2+L3 compliance.

### Mutation M3 — ADR-03 & §6 (`F06`, `F07(d)`): Audit Log Signed-Field & Critical-Event Policy
- **Issue:** `Plan.md` §6 lists `userAgentSummary` on `audit_logs`, but `AuditHashPayload` omitted it; ADR-03 states critical events are ECDSA-signed, but `verifyAuditShardChain` lacked a mandatory critical-event signature policy and entry-vs-checkpoint signature domain separation.
- **Locked Decision Update in `Plan.md` ADR-03 / §6:**
  - `computeAuditEntryHash` explicitly covers `userAgentSummary` alongside all §6 integrity fields.
  - ECDSA P-256 signatures use explicit domain separation (`sentineldesk:audit-entry:v1:<hex>` vs `sentineldesk:audit-checkpoint:v1:<hex>`).
  - `verifyAuditShardChain` enforces mandatory ECDSA signatures for all critical event types (default policy covering `admin.*`, `auth.refresh.replay_detected`, `auth.mfa.*`, `auth.password.*`, `finding.evidence.reveal`, `user.delete*`, `api_token.*`), rejecting signature-stripped critical entries.

---

## Section 3: Ordered TDD Remediation Plan (5 Executable Batches)

> **Iron Law (`test-driven-development`):** For every batch below, **write and run the RED tests FIRST**, confirm each new test fails for the exact defect (not a syntax/import error), apply the minimal surgical code fix, confirm GREEN across the **entire** test suite, then run the batch verification commands before starting the next batch.

---

### Batch 1 — Perimeter, Proxy Canonicalization, Headers & Fail-Closed Env (`F02, F03, F04, F09, F11, F22[env]`)

**Pre-step:** Apply Plan Mutation **M1** to `Plan.md`.

**Target Files:**
- `src/server/security/headers.ts`
- `src/proxy.ts`
- `src/env.ts`
- `tests/unit/security-headers.test.ts`
- `tests/unit/phase0-smoke.test.ts`
- `tests/e2e/headers-csp.spec.ts`

**RED Tests to Write First:**
1. `tests/unit/security-headers.test.ts`:
   - `classifyRouteZone` canonicalization: `/en//admin` -> `"private"`, `/en/%61pp` -> `"private"`, `/en/auth/%72eset-password` -> `"auth_token"`, `/en/auth/reset-%09password` -> `"auth_token"`, `/EN/auth/reset-password` -> `"auth_token"`, `/%61pi/v1/assets` -> `"api"`, malformed percent-encoding `/en/%ZZ` -> fail-closed `"private"`.
   - `mostRestrictiveZone` ordering: `auth_token` > `api` > `private` > `auth` > `public`.
   - `stripUntrustedRequestHeaders`: verifies stripping of `x-next-intl-locale`, `x-forwarded-host`, `x-forwarded-proto`, `x-forwarded-port`, `x-nextjs-rewrite`, `x-nextjs-matched-path`, `x-invoke-status`, `x-invoke-output`, `x-invoke-error`, `x-middleware-subrequest`.
   - `buildSecurityHeaders` for `zone: "public"` with nonce: asserts `Cache-Control` is `"private, no-store"` (NEVER contains `"public"`).
   - `proxy` matcher regex test (or exported matcher helper): asserts `/api/v1/assets/foo.png`, `/en/app/x.svg`, `/robots.txt/anything`, `/sitemap.xml/evil`, `/favicon.ico/evil` ARE matched by `proxy.ts`, while `/_next/static/chunks/a.js`, `/_next/image`, `/robots.txt`, `/sitemap.xml`, `/favicon.ico` are excluded.
   - `proxy()` direct unit test (using `NextRequest`):
     - `GET /en` with `X-Forwarded-Host: evil.example` & `X-Forwarded-Proto: https` -> `Link` header NEVER contains `evil.example`.
     - `GET /en//evil.example` -> `Link` header NEVER contains `evil.example` (either redirected/canonicalized or `Link` omitted/anchored to `APP_BASE_URL`).
     - `GET /en//admin` & `GET /en/%61pp` -> `Cache-Control: no-store, private` (never `public`).
     - `GET /en/auth/%72eset-password` & `GET /en/auth/reset-%09password` -> `Referrer-Policy: no-referrer`.
2. `tests/unit/phase0-smoke.test.ts`:
   - `VERCEL: "1", VERCEL_ENV: "preview", NODE_ENV: "development"` with `KMS_PROVIDER: "local"` -> throws `FATAL` (F11a).
   - `!VERCEL && NODE_ENV: "production"` with `TRUST_PROXY_MODE: "vercel"` -> throws `FATAL` (F11b).
   - `TRUST_PROXY_MODE: "whitelist"` with `TRUST_PROXY_IPS: ""` or `"not-an-ip"` -> throws `FATAL` (F11b); valid `"10.0.0.1, 10.0.0.2"` succeeds.
   - Odd-length hex secret (`"a".repeat(65)`) fails `hexSecret64` schema validation / `validateServerCryptoMaterials` (F22).
3. `tests/e2e/headers-csp.spec.ts`:
   - Add E2E checks on `next start` for:
     - `GET /en` has `Cache-Control: private, no-store` (or `no-store, private`) and NO `evil.example` in `Link` when sending `X-Forwarded-Host: evil.example` + `X-Forwarded-Proto: https`.
     - `GET /en//evil.example` has NO `evil.example` in `Link`.
     - `GET /en/auth/%72eset-password` returns `Referrer-Policy: no-referrer` and `Cache-Control` containing `no-store`.
     - `GET /api/v1/assets/foo.png` & `GET /robots.txt/anything` still return `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.

**Minimal Surgical Code Changes:**
- `src/server/security/headers.ts`:
  - Add `canonicalizeRoutePath(pathname)`: iteratively `decodeURIComponent` up to 2 rounds (failing closed to `null` on `URIError` or if still decodable after 2 rounds), strip `[\t\n\r]`, collapse `/+` to `/`, lowercase for classification. On `null`, `classifyRouteZone` returns `"private"` (fail-closed).
  - Export `mostRestrictiveZone(a: RouteZone, b: RouteZone): RouteZone`.
  - Expand `UNTRUSTED_EXACT_HEADERS` (`x-next-intl-locale`, `x-forwarded-host`, `x-forwarded-proto`, `x-forwarded-port`) and untrusted prefixes (`x-middleware-`, `x-invoke-`, `x-nextjs-`).
  - Set `Cache-Control` to `"no-store, private"` for all nonced HTML zones (`public`, `auth`, `auth_token`, `private`, `api`) per Mutation M1.
- `src/proxy.ts`:
  - Tighten `config.matcher` to `["/((?!_next/static/|_next/image/|(?:favicon\\.ico|robots\\.txt|sitemap\\.xml)$).*)"]`.
  - Construct a sanitized `NextRequest` (cloned URL + `sanitizedRequestHeaders` without `x-forwarded-host`/`x-forwarded-proto`/`x-forwarded-port`/`x-next-intl-locale`) before calling `intlMiddleware(sanitizedRequest)`.
  - Compute final `zone = mostRestrictiveZone(classifyRouteZone(pathname), classifyRouteZone(targetPathname))` where `targetPathname` comes from `rewriteUrl` or `location` (if present), then call `buildSecurityHeaders({ zone, nonce, isDev, isHttps })` and set `content-security-policy` on `sanitizedRequestHeaders` before building `finalResponse`.
  - Sanitize `Link` header: only forward on canonical `zone === "public"` (no `//` in raw pathname) AND verify every `<url>` in `Link` matches the trusted `APP_BASE_URL` origin (rewrite or drop if off-origin).
- `src/env.ts`:
  - Change `hexSecret64` regex to `/^(?:[0-9a-fA-F]{2}){32,}$/`.
  - Add `TRUST_PROXY_IPS?: string` to `ProductionGuardInput`.
  - Replace `const isRealProd = values.NODE_ENV === "production";` with `const isHostedOrProd = isVercel || values.NODE_ENV === "production";`.
  - Reject `!isVercel && values.TRUST_PROXY_MODE === "vercel"` under `isHostedOrProd`, and whenever `values.TRUST_PROXY_MODE === "whitelist"` verify `TRUST_PROXY_IPS` splits into ≥ 1 valid IP (`net.isIP(entry) !== 0`) with zero invalid tokens.

**Batch 1 Verification Commands:**
```bash
pnpm test:unit tests/unit/security-headers.test.ts tests/unit/phase0-smoke.test.ts
pnpm test:unit && pnpm typecheck && pnpm lint
```

---

### Batch 2 — Safe Markdown DoS/URL Fixes, Redirect Hardening & Full-Domain PBT (`F01, F13, F14, F24[PBT]`)

**Target Files:**
- `src/server/security/safe-markdown.ts`
- `src/server/security/redirect.ts`
- `tests/unit/security-markdown.test.ts`
- `tests/unit/security-redirect.test.ts`

**RED Tests to Write First:**
1. `tests/unit/security-markdown.test.ts`:
   - `F01` non-hang regression: `parseSafeMarkdown("#\t")`, `parseSafeMarkdown("#\u00a0")`, `parseSafeMarkdown("##\vtitle")`, `parseSafeMarkdown("###\f")` all complete in `< 20ms` and emit valid blocks.
   - `F14a` linear-time DoS regression: `renderSafeMarkdownToHtml("![]((".repeat(6553))` and `renderSafeMarkdownToHtml("[](".repeat(10922))` complete in `< 50ms` (currently 300–364 ms!).
   - `F14b` URL hardening: `sanitizeMarkdownUrl("ht\x00tps://evil.com")` -> `null`; `sanitizeMarkdownUrl("ht\ttps://evil.com")` -> `null`; `sanitizeMarkdownUrl("https://sentineldesk.app@evil.example")` -> `null`; `sanitizeMarkdownUrl("https://u:p@example.com")` -> `null`.
   - `F14c` `maxLength` guard: `parseSafeMarkdown("hello", -1)` throws `RangeError`; `parseSafeMarkdown("hello", Number.NaN)` throws `RangeError`; `parseSafeMarkdown("hello", 0)` returns `[]`.
   - `F24` upgraded `fast-check` PBT: replace ASCII-only `fc.string()` with `fc.oneof(fc.string({ unit: "binary", maxLength: 80 }), fc.array(fc.constantFrom("#", "\t", "\u00a0", "\r", "\n", "!", "[", "]", "(", ")", "`", "*", "_", ">", "-", "\x00", "<", ">"), { maxLength: 60 }).map(a => a.join("")))` asserting termination, allowlisted tags only, and no `javascript:`/`data:`/`vbscript:`.
2. `tests/unit/security-redirect.test.ts`:
   - `F13a`: `sanitizeRedirectPath("/%25256aavascript:alert(1)")` -> `DEFAULT_REDIRECT_PATH`; `sanitizeRedirectPath("/%25256aavascript%25253aalert(1)")` -> `DEFAULT_REDIRECT_PATH`.
   - `F13b`: `sanitizeRedirectPath("/%2525252Fevil.com")` -> `DEFAULT_REDIRECT_PATH` (4x-encoded rejected).
   - `F13c`: `sanitizeRedirectPath("/api/v1/assets")`, `sanitizeRedirectPath("/api/auth/logout")`, `sanitizeRedirectPath("/_next/static/x")`, `sanitizeRedirectPath("/en/auth/login")`, `sanitizeRedirectPath("/th/auth/reset-password")`, `sanitizeRedirectPath("/en//evil.com")` all return `DEFAULT_REDIRECT_PATH`.
   - `F24` upgraded `fast-check` PBT: include `fc.string({ unit: "binary", maxLength: 150 })` and percent-encoded adversarial fragments (`%2f`, `%25`, `%5c`, `%00`, `//`, `/en/auth/`), asserting single-slash relative, no `//`, no `/api`/`/auth`, no control chars, and idempotence.

**Minimal Surgical Code Changes:**
- `src/server/security/safe-markdown.ts`:
  - Extract `const HEADING_LINE_RE = /^(#{1,6})[ \t]+(.*)$/;` (or single ASCII space `/^(#{1,6}) (.*)$/`) and use the **exact same check** in both heading branch (`:208-221`) and paragraph break (`:264`). Add defensive progress guard inside paragraph loop so `idx` always advances by ≥ 1 per outer iteration.
  - Precompute matching closing parentheses per line in a single $O(N)$ stack pass (`Map<number, number>` mapping each `(` index to its matching `)` index, rejecting spans `> MAX_URL_LENGTH + 2`), and precompute/cache failure for unmatched `]` so `parseInlineTokens` runs in strict $O(N)$ time.
  - In `sanitizeMarkdownUrl`: reject (`return null`) if raw input contains any ASCII control char (`<= 0x1f` or `0x7f`) BEFORE trimming/parsing; reject `parsed.username !== "" || parsed.password !== ""`.
  - In `parseSafeMarkdown`: validate `if (!Number.isSafeInteger(maxLength) || maxLength < 0 || maxLength > MAX_MARKDOWN_LENGTH) throw new RangeError(...)`; return `[]` if `maxLength === 0`.
- `src/server/security/redirect.ts`:
  - Extract `isValidSinglePathState(p)` checking control chars, `\\`, `startsWith("/")`, `!startsWith("//")`, `!p.includes("//")`, `!startsWith("/@")`, `!SCHEME_PREFIX_RE.test(p)`, `!SCHEME_PREFIX_RE.test(p.slice(1))`.
  - In `isSafeDecodedPath`: run `isValidSinglePathState` on every round AND after the final decode; if after 3 rounds `decodeURIComponent(current) !== current` (still encoded!), return `false`!
  - Block disallowed redirect destinations on the final decoded lowercase path: `/api`, `/api/*`, `/_next`, `/_next/*`, and `^\/(?:(?:en|th)\/)?auth(?:\/|$)`.

**Batch 2 Verification Commands:**
```bash
pnpm test:unit tests/unit/security-markdown.test.ts tests/unit/security-redirect.test.ts
pnpm test:unit && pnpm typecheck && pnpm lint
```

---

### Batch 3 — Crypto Core, HKDF, KMS/Envelope, JWT & Audit Chain (`F06, F07, F08, F12, F22, F23`)

**Pre-step:** Apply Plan Mutation **M3** to `Plan.md`.

**Target Files:**
- `src/server/security/hkdf.ts`
- `src/server/security/kms.ts`
- `src/server/security/envelope.ts`
- `src/server/security/jwt.ts`
- `src/server/security/audit-signer.ts`
- `tests/unit/security-hkdf.test.ts`
- `tests/unit/security-envelope.test.ts`
- `tests/unit/security-jwt.test.ts`
- `tests/unit/security-audit-signer.test.ts`

**RED Tests to Write First:**
1. `tests/unit/security-hkdf.test.ts`:
   - `F22`: `deriveKeyFromHex("a".repeat(65), SALT_HEX, "info")` and `deriveKeyFromHex(MASTER_HEX, "b".repeat(65), "info")` both throw.
   - `F23`: `HKDF_PURPOSES.TOTP_REPLAY_HMAC` exists and derives a key distinct from `BACKUP_CODE_HMAC`, `REFRESH_MAC`, `UA_HMAC`, `WEBAUTHN_CHALLENGE_COOKIE`.
2. `tests/unit/security-envelope.test.ts`:
   - `F12a`: `new GcpKmsProvider({ keyResource: "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1" })` throws (must reject `/cryptoKeyVersions/`); `encrypt` and `decrypt` both receive `additionalAuthenticatedData` bound to `keyResource`; `wrapKey(dek, validVersion)` passes `validVersion` to `encrypt({ name })` while `wrapKey(dek, "projects/other/...")` throws; `unwrapKey(wrapped, "projects/other/...")` throws, while `unwrapKey(wrapped, `${keyResource}/cryptoKeyVersions/3`)` passes `name: keyResource` (NOT version!) to `client.decrypt`; length-mismatch error zeroizes the returned `dek` buffer before throwing.
   - `F12b`: `new LocalKmsProvider(...)` throws when `VERCEL="1"` or `VERCEL_ENV="preview"` or (`NODE_ENV="production"` & `LOCAL_PENTEST_MODE !== "true"`), and succeeds when `NODE_ENV="production"` & `LOCAL_PENTEST_MODE="true"` (with `VERCEL` unset).
   - `F12c`: `encryptEnvelope("x", "v1:", kms)` and `decryptEnvelope(enc, "v1:", kms)` throw; `decryptEnvelope({ ...enc, iv: "!!!AAAA..." }, aad, kms)` and `kms.unwrapKey("!!!AAAA...", "v1")` reject non-base64url characters.
3. `tests/unit/security-jwt.test.ts`:
   - `F08`: JWT without `exp` rejected; JWT without `iat` rejected; JWT with `aud: ["sentineldesk-web", "evil"]` rejected; JWT older than `maxTokenAge` rejected; `token.length > 4096` rejected before verify; `signAccessToken(..., -5)` / `signAccessToken(..., Number.NaN)` / `signAccessToken(..., 86_400)` throw; `sessionVersion: 1e21` rejected; JWT signed with wrong `typ` (`"JWT"` instead of `"sd+access+jwt"`) or using access key for `mfa_setup` rejected. *(Migrate existing expired-token tests to construct expired JWTs via `vi.useFakeTimers()` or `SignJWT` with matching `typ` and derived key.)*
   - `F22`: odd-length 65-char `secretHex` throws.
4. `tests/unit/security-audit-signer.test.ts`:
   - `F06`:
     - Stripping both `signature` & `keyVersion` from a critical event (`finding.evidence.reveal`, `admin.role.change`, `auth.refresh.replay_detected`) fails with `MISSING_REQUIRED_SIGNATURE` (while non-critical event without signature remains valid).
     - Genesis truncation (`seq: 42` with `AUDIT_GENESIS_HASH`) fails with `INVALID_INITIAL_SEQ`; checkpoint resumption with `anchorPrevHash !== AUDIT_GENESIS_HASH` and `expectedStartSeq: 42` succeeds for `seq: 42` and fails for `seq: 43`.
     - Cross-shard mixing (`e1.shard = 5`, `e2.shard = 9`) fails with `SHARD_MISMATCH`.
     - Sparse array `[e1, undefined as any]` fails with `MISSING_ENTRY` (never silently skipped).
     - Uppercase hex `entryHash` / `prevHash` fails with `INVALID_HASH_FORMAT`.
   - `F07`:
     - `canonicalJson({ d: new Date("2026-11-29T00:00:00.000Z") })` === `'{"d":"2026-11-29T00:00:00.000Z"}'` (distinct Dates produce distinct canonical JSON).
     - `canonicalJson({ x: Number.NaN })` & `canonicalJson({ x: Number.POSITIVE_INFINITY })` throw.
     - Circular object and >32-level nested object throw cleanly (not `RangeError` stack overflow).
     - Mutating `userAgentSummary` changes `computeAuditEntryHash(...)` (Plan.md §6 compliance).
     - Entry signature signed with `"entry"` domain fails verification under `"checkpoint"` domain (and vice versa).
     - `selectAuditShard({ actorUid: "Anonymous", ... })` and `"UNAUTHENTICATED"` spread across shards (case-insensitive).

**Minimal Surgical Code Changes:**
- `src/server/security/hkdf.ts`: export `HEX_SECRET_32B_RE = /^(?:[0-9a-fA-F]{2}){32,}$/` and add `TOTP_REPLAY_HMAC: "sentineldesk:v1:totp-replay-hmac"`.
- `src/server/security/kms.ts`: add `assertLocalKmsAllowed(env = process.env)` in `LocalKmsProvider` constructor; enforce strict `CryptoKey` regex, KMS `additionalAuthenticatedData`, `kekVersion` validation (supporting versioned `wrapKey` while keeping `name: this.keyResource` on `decrypt()`), strict base64url decode, and `dek.fill(0)` on error in `GcpKmsProvider`.
- `src/server/security/envelope.ts`: enforce `^v1:[A-Za-z0-9._-]+(?::[A-Za-z0-9._-]+)+$` AAD validation + strict base64url helper (`allowEmpty: true` only for `ciphertext` when plaintext is `""`).
- `src/server/security/jwt.ts`: use `HEX_SECRET_32B_RE`; derive distinct HMAC-SHA256 subkeys (`access` vs `mfa_setup`); set & verify distinct `typ` (`sd+access+jwt` / `sd+mfa-setup+jwt`); enforce `token.length <= 4096`, `requiredClaims: ["exp", "iat", "sub"]`, `maxTokenAge`, `typeof payload.aud === "string" && payload.aud === JWT_AUDIENCE`, `Number.isSafeInteger(sessionVersion)`, and `1 <= ttlSeconds <= MAX_TTL`.
- `src/server/security/audit-signer.ts`: update `canonicalizeValue` (`toJSON()`, reject non-finite numbers, `WeakSet` cycle + depth ≤ 32 guard); add `userAgentSummary: string` to `AuditHashPayload`; add signature domain parameter (`"entry" | "checkpoint"`); lowercase `actorUid` check in `selectAuditShard`; harden `verifyAuditShardChain` (critical-event signature policy, genesis `seq === 1` + checkpoint `expectedStartSeq`, shard consistency, fail-closed sparse entries, strict lowercase 64-hex format).

**Batch 3 Verification Commands:**
```bash
pnpm test:unit tests/unit/security-hkdf.test.ts tests/unit/security-envelope.test.ts tests/unit/security-jwt.test.ts tests/unit/security-audit-signer.test.ts
pnpm test:unit && pnpm typecheck && pnpm lint
```

---

### Batch 4 — Auth Primitives: Argon2, Password Policy, TOTP, Backup Codes & CSRF (`F15, F16, F17, F20, F21, F22[csrf]`)

**Pre-step:** Apply Plan Mutation **M2** to `Plan.md`.

**Target Files:**
- `src/server/security/argon2.ts`
- `src/server/security/password-policy.ts`
- `src/server/security/totp.ts`
- `src/server/security/backup-codes.ts`
- `src/server/security/csrf.ts`
- `tests/unit/security-argon2.test.ts`
- `tests/unit/security-password-policy.test.ts`
- `tests/unit/security-mfa.test.ts`
- `tests/unit/security-csrf.test.ts`

**RED Tests to Write First:**
1. `tests/unit/security-argon2.test.ts`:
   - `F20a/b`: `getDummyPasswordHash()` resolves instantaneously (precomputed valid `$argon2id$v=19$m=19456,t=2,p=1$...`, zero cold-start hash spike) and cannot be poisoned by rejection.
   - `F20c`: export/test `truncateUtf8Bytes("ก".repeat(128), 128)` -> `Buffer.byteLength(res, "utf8") <= 128` without invalid surrogate halves, and `verifyDummyPassword("ก".repeat(200))` returns `false`.
2. `tests/unit/security-password-policy.test.ts`:
   - `F21a`: `"a" + "\u200b".repeat(11)` fails (`CONTAINS_CONTROL_CHAR` / `TOO_SHORT`); `"a" + "\u0301".repeat(11)` fails (`TOO_SHORT`); Thai `"สวัสดีรหัสผ่านปลอดภัยสองศูนย์สองหก"` still passes!
   - `F21b`: `"welcome12345!"`, `"admin1234567!"`, `"qwerty123456!"`, `"letmein12345!"`, `"security1234!"` ALL fail with `COMMON_OR_BREACHED`.
   - `F21c`: `"ｐａｓｓｗｏｒｄ１２３４"` (fullwidth NFKC) fails with `COMMON_OR_BREACHED`.
   - `F21d`: password matching BOTH `email` local-part AND `displayName` returns `CONTAINS_USER_CONTEXT` exactly **once** (no duplicates).
   - `F21e`: repeated-char (`"bbbbbbbbbbbb"`) and common keyboard/breached stems (`"dragon2026!!"`, `"monkey9999!!"`) fail.
3. `tests/unit/security-mfa.test.ts`:
   - `F23`: TOTP tests derive dedicated `HKDF_PURPOSES.TOTP_REPLAY_HMAC` key (distinct from `BACKUP_CODE_HMAC`).
   - `F16`: accepting step `T` returns `matchedStep === T` and `nextUsedHashes` containing the newly consumed `{ hash, expiresAtMs }`; subsequently submitting step `T - 1` (`prevStepCode`) with `lastAcceptedStep: T` is **rejected** (`valid: false`)!
   - `F17`: backup codes match `/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/` (80-bit); `generateBackupCodes(uid, key, 0)`, `-1`, `100`, `2.5` throw; backup code generated for `uid-alice` fails verification against `uid-bob` (`uid` domain binding!).
4. `tests/unit/security-csrf.test.ts`:
   - `F15a`: token generated for `sid-1` fails verification under `sid-2` and `"anon"` (session binding).
   - `F15b`: `origin: "http://user:pass@localhost:3000/path"` -> `ORIGIN_MISMATCH`/`ORIGIN_INVALID`; `origin: "http://localhost:3000/"` -> rejected; `allowedOrigin: "data:text/html,x"` throws.
   - `F15c`: `content-type: "application/json; charset=utf-8, text/plain"` (and duplicate `Headers.append`) -> `INVALID_CONTENT_TYPE`.
   - `F22`: odd-length 65-char `csrfSecretHex` throws.

**Minimal Surgical Code Changes:**
- `src/server/security/argon2.ts`: use a static precomputed valid Argon2id PHC string matching `ARGON2_OWASP_OPTIONS` (`m=19456,t=2,p=1`) for `getDummyPasswordHash()` (zero cold-start spike, zero promise poisoning); add UTF-8 byte-safe `truncateUtf8Bytes(input, ARGON2_MAX_PASSWORD_BYTES)` in `verifyDummyPassword`.
- `src/server/security/password-policy.ts`: count graphemes via `Intl.Segmenter`; reject C0/C1 controls (`\u0000-\u001f`, `\u007f-\u009f`) and Unicode format chars (`/\p{Cf}/u`); NFKC-normalize in breach/context checks; replace digit-baked entries with clean root stems (expanded curated 150+ stem set + repeated-char guard); deduplicate `reasons` with `Set`.
- `src/server/security/totp.ts`: add `lastAcceptedStep?: number` to `VerifyTotpInput`; reject if `lastAcceptedStep !== undefined && matchedStep <= lastAcceptedStep`; return `matchedStep` and `nextUsedHashes` (with new entry appended when `valid: true`, keeping `prunedUsedHashes` clearly typed or migrated cleanly).
- `src/server/security/backup-codes.ts`: upgrade to 10 random bytes -> 16 Base32 chars (`XXXX-XXXX-XXXX-XXXX`, 80-bit); require `uid` in `hashBackupCode`, `generateBackupCodes`, and `verifyAndConsumeBackupCode`; validate `Number.isSafeInteger(count) && count >= 1 && count <= 20`.
- `src/server/security/csrf.ts`: use `HEX_SECRET_32B_RE`; bind `sessionBinding` (default `"anon"`) into HMAC `csrf:v1:${sessionBinding}:${nonce}`; validate `allowedOrigin` protocol (`http:`/`https:`); use exact `originHeader === canonicalAllowed` comparison; reject `contentType.includes(",")`.

**Batch 4 Verification Commands:**
```bash
pnpm test:unit tests/unit/security-argon2.test.ts tests/unit/security-password-policy.test.ts tests/unit/security-mfa.test.ts tests/unit/security-csrf.test.ts
pnpm test:unit && pnpm typecheck && pnpm lint
```

---

### Batch 5 — IP Canonicalization, Rate-Limiter Hardening, Turnstile, Logger & Full Phase 1 Exit Gates (`F05, F10, F18, F19, F22[ip], F24`)

**Target Files:**
- `src/server/security/ip.ts`
- `src/server/security/rate-limit.ts`
- `src/server/security/turnstile.ts`
- `src/server/security/logger.ts`
- `tests/unit/security-ip.test.ts`
- `tests/unit/security-ratelimit.test.ts`
- `tests/unit/security-turnstile-logger.test.ts`

**RED Tests to Write First:**
1. `tests/unit/security-ip.test.ts`:
   - `F10a`: `whitelist` mode with `trustedProxies: ["10.0.0.1", "2001:db8::1"]`, `socketIp: "::ffff:10.0.0.1"`, `x-forwarded-for: "203.0.113.55, 2001:0DB8:0000:0000:0000:0000:0000:0001"` extracts `"203.0.113.55"` (NOT `"::ffff:10.0.0.1"`!).
   - `F10b`: `normalizeIpForRateLimit("[127.0.0.1]")` -> `"unknown"`; `normalizeIpForRateLimit("127.0.0.1%garbage")` -> `"unknown"`; `extractClientIp` rejects `[127.0.0.1]` and `127.0.0.1%foo` in all modes; `fe80::1%eth0` and `[2001:db8::1]` remain valid IPv6.
   - `F22`: `hashIp("127.0.0.1", "a".repeat(65))` throws.
2. `tests/unit/security-ratelimit.test.ts`:
   - `F05a`: lock out `loginEmailIp` (15m window), advance clock 2 minutes, fill `patApi` (60s window) beyond `maxEntries` -> `loginEmailIp` lockout MUST STILL BE BLOCKED (`allowed: false`)!
   - `F05b` (replaces old fail-open test!): fill `maxEntries` with actively blocked keys (`k1`, `k2`), send unseen flood key `k3` -> `k1` MUST STILL BE BLOCKED (fail-closed, never evicted to reset lockout!).
   - `F05c`: `consume("b", "k", { limit: Number.NaN, windowMs: 1000 })`, `{ limit: Number.POSITIVE_INFINITY, windowMs: 1000 }`, `{ limit: 1.5, windowMs: 1000 }`, `{ limit: 1, windowMs: Number.NaN }` ALL reject in BOTH `LocalSlidingWindowRateLimiter` AND `UpstashRateLimiter`.
   - `F05d`: `consume("a", "b:c", opts)` does NOT collide with `consume("a:b", "c", opts)` in BOTH limiters.
   - `F05e` & `F24`: replace the `LocalSlidingWindowRateLimiter` tautology for `UpstashRateLimiter` with genuine adapter contract tests asserting encoded `identifier`, `opts` validation, `retryAfterSeconds` calculation, and bounded `limiters` cache eviction/cap.
3. `tests/unit/security-turnstile-logger.test.ts`:
   - `F18`: `allowBypassInLocalMode: true` returns `{ ok: false, reason: "TURNSTILE_BYPASS_FORBIDDEN" }` when `VERCEL="1"` or (`NODE_ENV="production"` & `LOCAL_PENTEST_MODE !== "true"`); `secretKey: "   "` returns `TURNSTILE_NOT_CONFIGURED`; HTTP 200 JSON `"null"` returns `TURNSTILE_INVALID_JSON` (never throws `TypeError`); `fetch` init has `redirect: "error"`; `expectedHostname: "SentinelDesk.APP"` matches `hostname: "sentineldesk.app"`.
   - `F19` & `F24`: actually log and assert `[Redacted]` on:
     - All 7 previously un-wildcarded nested keys (`nested.newPassword`, `nested.currentPassword`, `nested.wrappedDek`, `nested.dek`, `nested.privateKey`, `nested.apiKey`, `nested["set-cookie"]`)
     - Depth ≥ 3 (`{ a: { b: { c: { password: "x", token: "y" } } } }`)
     - Capitalized headers (`{ req: { headers: { Authorization: "Bearer x", Cookie: "c=1" } } }`)
     - Array items (`{ items: [{ password: "x", secretBase32: "JBSW..." }] }`)
     - `Error` with custom `privateKey` and nested `cause: Object.assign(new Error("inner"), { password: "p" })`
     - SentinelDesk domain fields (`secretBase32`, `otpauthUri`, `plaintextCodes`, `restrictedEvidence`)
     - Invalid `LOG_LEVEL="bogus"` falls back safely to `"info"` without throwing.

**Minimal Surgical Code Changes:**
- `src/server/security/ip.ts`: import `HEX_SECRET_32B_RE`; only allow `[...]` and validated `%zone` on IPv6 in `parseStrictIp`; add `canonicalizeIpExact(raw)` (unwraps `::ffff:0:0/96`, expands IPv6 to lowercase 8-hextet form) and use it in `whitelist` mode for `trustedSet`, `safeSocketIp`, and every XFF hop.
- `src/server/security/rate-limit.ts`: shared `validateRateLimitInputs(bucket, key, opts)` called in both classes; isolate `LocalSlidingWindowRateLimiter` into per-bucket maps `Map<bucket, Map<key, { timestamps, expiresAtMs, limit }>>` with `nextPruneAtMs` tracking and fail-closed capacity saturation (never evicting actively blocked entries); encode Upstash identifier via `encodeURIComponent` and cap `limiters` map (`MAX_CACHED_LIMITERS = 64`).
- `src/server/security/turnstile.ts`: trim `secretKey`; guard `allowBypassInLocalMode` against `VERCEL`/real prod; pass `redirect: "error"`; guard `body` is non-null non-array object; case-insensitive hostname comparison.
- `src/server/security/logger.ts`: validate `LOG_LEVEL` against allowlist (remove dead ternary); expand `REDACTED_LOG_PATHS`; add cycle-safe, depth-bounded (`maxDepth = 12`), case-insensitive recursive sanitizer in Pino `hooks.logMethod` covering objects, arrays, and `Error` (`+ cause`) properties.

**Batch 5 & Full Phase 1 Exit Gate Commands (ALL MUST EXIT 0):**
```bash
pnpm test:unit
pnpm typecheck
pnpm lint
pnpm test:mutation
pnpm build
pnpm scan:bundle
pnpm test:e2e
```

---

## Post-Fix Regression & Bug Audit (Round 2 — Post-`e4e6c08`, 2026-11-30)

An independent read-only regression & bug-hunt subagent audited commit `e4e6c08` (`git diff cfe278c..e4e6c08`) against actual source and `node_modules` SDKs, identifying 11 concrete regressions/new-bugs/partial-fixes (+ 1 minor `NaN` step edge). All 12 items were resolved via strict TDD (`RED → GREEN`) and re-verified across all Phase 1 gates:

| # | Area | Finding Verified Live | Resolution Applied |
|---|---|---|---|
| R1 | `logger.ts` | `logger.child(bindings)` bypassed `hooks.logMethod` after wildcard paths were dropped (`F19` regression) | Installed prototype-safe `installChildSanitizer` sanitizing `child()` and chained `child().child()` bindings + restored `*.password`/`*.token`/`*.secret` wildcards in `REDACTED_LOG_PATHS` |
| R2 | `logger.ts` | `log.error(err, "msg")` flattened `Error` onto root JSON instead of Pino's `err: {...}` schema | Mapped `index === 0 && arg instanceof Error` to `{ err: sanitizeLogValue(...) }` + custom `serializers.err` preserving `type: "Error"` |
| R3 | `proxy.ts` + `headers.ts` | Stripping `x-forwarded-host/proto/port` on App Router headers would break Next.js 16 Server Actions behind trusted proxies (`TRUST_PROXY_MODE=whitelist`/`vercel`) | Added `{ stripForwardedHost?: boolean }` to `stripUntrustedRequestHeaders`; strip `x-forwarded-*` unconditionally on `intlHeaders` and only on App Router headers when `TRUST_PROXY_MODE === "none"` |
| R4 | `proxy.ts` | Raw `request.url` passed to `intlMiddleware` enabled `Host: evil.example` `307 Location` open redirect on `next start` | Rebased `intlRequest` URL & `host` header to `APP_BASE_URL` (`canonicalOrigin`) + added `anchorRedirectLocation` on redirect responses |
| R5 | `password-policy.ts` | Delimiter-only passwords (`"------------"`, `"-._-._-._-._"`) normalized to `""`, bypassing low-entropy check | Checked `uniqueTrimmedChars` + rejected `normalized.length === 0` whenever `password.trim().length > 0` |
| R6 | `audit-signer.ts` | `verifyAuditShardChain` crashed uncaught on tampered Firestore metadata containing `NaN`/`Infinity`/cycles | Wrapped `computeAuditEntryHash(entry)` in `try/catch`, returning `{ valid: false, failedIndex, reason: "INVALID_ENTRY_PAYLOAD" }` |
| R7 | `safe-markdown.ts` | `line.indexOf("]", i + 1)` remained $O(N^2)$ on `"ก" + "[".repeat(32764) + "]"` (~30ms) | Replaced with single-pass $O(N)$ `buildNextCloseBracketTable` (`Int32Array`) built only when `parenMap.size > 0` |
| R8 | `rate-limit.ts` | Saturated 10k bucket ran full $O(N)$ `sweepExpired` on every flood key + `UpstashRateLimiter` cache eviction had 0% test execution | Tracked per-bucket `nextPruneAtMs` ($O(1)$ flood reject until earliest expiry) + added injectable `createRatelimit`/`maxCachedLimiters` and real FIFO eviction unit test |
| R9 | `env.ts` | Whitespace-only prod secrets (`"   "`) passed boot guard + `LOCAL_PENTEST_MODE` skipped `whitelist` IP check | Added `hasNonEmptyValue` + `GCP_KMS_CRYPTO_KEY_RE` checks and moved `TRUST_PROXY_MODE=whitelist` validation before `if (isLocalPentest)` |
| R10 | `kms.ts` | `decodeStrictBase64Url` accepted `length % 4 === 1` (`"A"`) and non-zero trailing pad bits (`"AB"`) | Rejected `encoded.length % 4 === 1` and enforced exact canonical round-trip `decoded.toString("base64url") === encoded` |
| R11 | `headers.ts` + `proxy.ts` | `mostRestrictiveZone("api"|"private", "auth_token")` returned `"auth_token"` (widening CSP with Turnstile) | Ranked `api (4) > private (3) > auth_token (2) > auth (1) > public (0)` + added orthogonal `forceNoReferrer` option in `buildSecurityHeaders` |
| R12 | `totp.ts` | `lastAcceptedStep: Number.NaN` bypassed `matchedStep <= input.lastAcceptedStep` | Added `!Number.isSafeInteger(input.lastAcceptedStep)` fail-closed guard |

**Re-Verified Exit Gates (2026-11-30 — All Exit 0):**
- `pnpm typecheck` (`tsc --noEmit`, TS `7.0.2`): **Exit 0**
- `pnpm lint` (Biome 71 files + ESLint Security): **Exit 0** (0 errors, 0 warnings)
- `pnpm test:unit`: **Exit 0** — **21/21 files, 113/113 tests passed**
- `pnpm test:mutation` (Stryker `10.1.1`): **Exit 0** — **`80.67%` total (`82.61%` covered)** across 17 files / 3,380 mutants (`2,657 killed`, `69 timeout`)
- `pnpm build && pnpm scan:bundle && pnpm test:e2e`: **Exit 0** — `104.17 KB` gzipped modern JS, 0 leaks, **3/3 Playwright Chromium E2E tests passed**
