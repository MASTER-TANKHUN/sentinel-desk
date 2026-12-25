# Master Architecture, Security & Design Plan — SentinelDesk (v2.1 Locked Baseline)

> **เป้าหมาย:** สร้าง **SentinelDesk** — เว็บแอปพลิเคชันจัดการช่องโหว่ หลักฐาน และงานแก้ไขด้านความปลอดภัย (**Vulnerability, Findings & Remediation Triage Platform**) ครบทั้ง **12 โมดูล** ด้วยเทคโนโลยีเวอร์ชันล่าสุด (**Node `26.13.1 LTS`**, **Next.js `16.4.6`**, **React `19.3.1`**, **TypeScript `7.0.2`**, **Firebase Admin `14.5.1`**, **Firestore**, **Tailwind `4.3.5`**) ภายใต้สถาปัตยกรรม **Zero-Client-DB Strict BFF + `SecureAuth`-Grade Argon2id Auth Engine + Defense-in-Depth** ที่รัน ทดสอบอัตโนมัติ และเปิดให้ AI Pentester เจาะบน Local ได้สมบูรณ์ 100% ก่อน Deploy ขึ้น Vercel

> [!IMPORTANT]
> **ข้อเท็จจริงด้านความปลอดภัย & ระดับ OWASP ASVS 5.0 (พ.ค. 2025):**
> - แผนนี้ตั้งเป้าที่ **OWASP ASVS 5.0 Level 2 (100% Strict Application Baseline) + Level 3 Application Controls** (เพิ่ม **FIDO2/WebAuthn Passkeys** ผ่าน `@simplewebauthn/server@14.1.0` เป็นปัจจัยกัน Phishing ระดับ L3 ตาม `V6.3.3`, กำหนด Session Idle/Absolute Timeout เข้มสำหรับ Admin, แยก `KmsProvider` รองรับ Cloud KMS HSM, และแยก `AuditAnchorSink` รองรับ GCS WORM Bucket Lock)
> - **ความซื่อสัตย์เชิงวิศวกรรม:** การรับรอง ASVS Level 3 เต็มระดับองค์กรยังรวมมาตรการนอกซอร์สโค้ดด้วย (เช่น Independent Third-Party Pentest, Hardware HSM, 24/7 SOC/SIEM) ซึ่งถูกแยกไว้อย่างตรงไปตรงมาใน `docs/VERCEL-PROD-CHECKLIST.md` ไม่เคลมเกินสิ่งที่โค้ดพิสูจน์ได้จริง

---

## 0. Architectural Decision Records (ADRs) — ล็อกก่อนเริ่ม Phase 0

| ADR | ประเด็นที่ตัดสินใจ | แนวทางที่เลือก (Locked Decision) | เหตุผล & ผลกระทบ |
|---|---|---|---|
| **ADR-01** | **Split CSP Policy & Rendering Strategy** | • **Public SEO (`/[locale]`, `/[locale]/credits`):** Nonce-Gated Dynamic Rendering (เลือกใช้ตามข้อกำหนด Next.js 16 hydration inline scripts) + **Per-Request Cryptographic CSP Nonce (`strict-dynamic`, ไร้ `'unsafe-inline'` ใน `script-src`, ไร้ `'unsafe-eval'`, `object-src 'none'`, `frame-ancestors 'none'`, `img-src 'self' data:`, ไร้ Turnstile)** + **`Cache-Control: no-store, private`** (ห้ามส่ง `public` คู่ per-request nonce เพื่อกัน nonce reuse / `304` hydration break; เก็บ immutable caching เฉพาะ content-hashed bundles `/_next/static/*`) — แสดงเฉพาะ **Static Demo Fixture** ห้ามแตะข้อมูลผู้ใช้จริงใน DB<br>• **Auth / App / Admin (`/[locale]/auth/*`, `/app/*`, `/admin/*`):** Dynamic Rendering (`Cache-Control: no-store, private`) + **Per-Request Cryptographic CSP Nonce (`strict-dynamic`)** + Turnstile allowlist (`https://challenges.cloudflare.com` เฉพาะ `/auth/*`), `Permissions-Policy` เต็มชุด, `Referrer-Policy: no-referrer` บน `/auth/reset-password` & `/auth/verify-email`<br>• **Cross-Boundary Navigation:** ใช้ Full Document Navigation (`<a>`) ข้ามขอบ Public SEO ↔ Auth/App เพื่อให้เบราว์เซอร์รับ HTTP `Content-Security-Policy` ใหม่เสมอ (ไม่ใช้ soft `<Link>` คง CSP เก่า) | ปิดความขัดแย้งระหว่าง CSP Nonce กับ Next.js 16 hydration, กัน nonce reuse บน shared cache, และกัน soft navigation คง CSP ข้ามโซน |
| **ADR-02** | **Single-Truth `SecureAuth` Engine + Per-Device Token Family + Zero App Check** | • **Argon2id (`@node-rs/argon2@2.2.2`)** + Cached Dummy Hash (รับสูงสุด **`512 bytes`** UTF-8 / 128 graphemes เพื่อรองรับรหัสผ่านภาษาไทยตาม NIST 64+ ตัวอักษร — **M10**)<br>• **JWT Access Token (`jose@6.2.18`, 15m; User abs 30d; Admin idle 15m / abs 8h — M8)** มี `sid`, `fid` (`familyId`), `uid`, `role`, `sessionVersion`, `uaHash` *(ผูก normalized UA family `browser/os/mobile` กัน false alarm จาก browser auto-update — **M8**)*, `type: 'access'` (แยกขาดจาก **`type: 'mfa_setup'`** ที่ใช้ได้เฉพาะ `/auth/mfa-setup` เท่านั้น ห้ามผ่าน `requireSession()`)<br>• **Cookies (`M8`):** ใช้ prefix `__Host-` (`__Host-sd_access`, `__Host-sd_csrf`, `__Host-sd_mfa_setup`) และ `__Secure-` (`__Secure-sd_refresh`, `__Secure-sd_webauthn_ch`) ใน secure mode (fallback `sd_*` เฉพาะ local HTTP dev)<br>• **Opaque Rotating Refresh Token (256-bit) แยก `familyId` รายอุปกรณ์/การล็อกอิน:**<br>&nbsp;&nbsp;1. ฝั่ง Browser ประสานการ Refresh ข้ามแท็บด้วย `navigator.locks` + `BroadcastChannel` พร้อมหน้า **`/[locale]/auth/resume?next=`** สำหรับ auto-refresh เมื่อ `sd_access` หมดอายุ 15 นาที (**M8**)<br>&nbsp;&nbsp;2. ฝั่ง Server มี **Concurrency Grace Window `-2000ms ≤ elapsed ≤ 5000ms` (`graceHitCount < 2`)** โดยวัดเวลาใน Transaction รองรับ clock skew ข้าม instance (**M8**) เฉพาะเมื่อ `uaHash + sessionId` ตรงกัน (คืน `409 REFRESH_IN_PROGRESS` ไม่ออก token ใหม่)<br>&nbsp;&nbsp;3. หากพบ Replay หลังพ้น Grace Window หรือจาก `uaHash` อื่นบน rotated token → **เพิกถอนเฉพาะ `familyId` ของเครื่องนั้นทันที** + ECDSA Alert; หาก active-token `uaHash` เปลี่ยน → soft-fail เฉพาะ `sid` + non-critical audit `auth.session.ua_changed`; หาก session ถูกเพิกถอนด้วย `revokedReason: "logout"|"password_reset"|"admin"` → คืน `401` โดยไม่ยิง `replay_detected` (**M8**)<br>• **MFA Policy (`V6.3.3` L2+L3):** บังคับตั้ง **TOTP MFA หรือ WebAuthn Passkey** (รองรับ synced passkeys `counter === 0`, discoverable passkey challenge แบบ stateless sealed cookie + single-use consumption doc หลัง verify ลายเซ็นผ่าน — **M7**, แจก backup codes เฉพาะเมื่อยังไม่มี — **M10**, และตรวจ `sessionVersion` ซ้ำใน enrollment tx — **M10**) + **Per-Account MFA Failure Budget (`mfaFailedCount`/`mfaLockedUntil`: ล็อก 15→30→60 นาทีเมื่อผิดครบ 10 ครั้ง + Alert + `auth.mfa.locked` — M7)**<br>• **ตัด Firebase App Check ออก** ใช้ Cloudflare Turnstile (`expectedAction` + `expectedHostname`, ตรวจ **ก่อน** consume per-email buckets — **M7**) + Route Limiters ที่ **fail-closed เมื่อ Upstash timeout** และ key `refresh` ตาม `sid` + high IP ceiling / `mfaVerify` ตาม `challengeHash` + high IP ceiling (**M7**) | ปิด targeted lockout ก่อน Turnstile, ปิด Upstash fail-open, ปิด TOTP brute-force ข้าม challenge, ปิด passkey write amplification, ปิด false-alarm จาก clock skew/browser auto-update/logout race, และทำให้ auto-refresh 7d ใช้งานได้จริง |
| **ADR-03** | **16-Shard ECDSA P-256 Audit Log, Atomic `audit_outbox` & Honest Scope** | • แบ่ง `audit_heads/shard_{0..15}`: เหตุการณ์ที่มีผู้ใช้ shard ตาม `actorUid` hash; **เหตุการณ์ unauthenticated** shard ตาม `hash(ipHash + ":" + requestId)` โดย `ipHash` แฮชจาก raw `clientIp` ที่ normalize IPv6 `/64` อย่างถูกต้อง (ไม่ collapse IPv6 เป็น `unknown`)<br>• **Atomic Durability (`M9` — Option B'):** Business tx เขียน `audit_outbox/{id}` ใน Transaction เดียวกับ state change (ไม่ถือ pessimistic lock บน `audit_heads/shard_{k}` และไม่ทำให้ backup codes หาย) แล้ว drain ทันทีผ่าน `after()` + Vercel Cron `/api/internal/cron/audit-outbox` ด้วย **Atomic 3-Doc Drain Transaction** (`audit_logs` + `audit_heads` + `audit_outbox.status = "committed"` — การันตี 0 duplicate / 0 loss)<br>• `computeAuditEntryHash` ครอบคลุมทุกฟิลด์ integrity รวมถึง `userAgentSummary`; เซ็นเหตุการณ์วิกฤตด้วย **ECDSA P-256 (`prime256v1`)** แยก domain signature พร้อม cache key parsing และตรวจลายเซ็นใน `verifyAuditShardChain`<br>• **PDPA-Accurate & Real Firestore TTL (`M9`):** เก็บ `ttlAt: Timestamp` คู่ `expiresAt` พร้อมประกาศ `fieldOverrides` `"ttl": true` ใน `firestore.indexes.json` ครบทุก expiring collection; `verifyAllAuditShards` ยึดโยงจาก newest verified checkpoint (`lastSeq ≤ headSeq`) และตรวจ `headSeq ≥ latestCp.lastSeq` กัน false alarm เมื่อ TTL ลบต้นสายไม่ตรงขอบ checkpoint; รัน checkpoint อัตโนมัติผ่าน Vercel Cron `/api/internal/cron/audit-checkpoint` (`CRON_SECRET`) | ปิด audit loss/500 post-commit โดยไม่เกิด hot-shard contention, เปิดใช้งาน Firestore TTL 180d จริง, และปิด false alarm จาก TTL pruning |
| **ADR-04** | **Pluggable `KmsProvider` (CRC32C + Pre-Tx Encrypt), `workspaceId` Isolation & Separate `aadSchemaVersion`/`kekVersion`** | • **Local (`KMS_PROVIDER=local`):** HKDF-SHA256 แยกตาม `kekVersion` (`HKDF(APP_MASTER_KEY, HKDF_SALT, "kek:" + kekVersion)`) บล็อกเมื่อ `VERCEL` หรือ Real Prod (รวมศูนย์ผ่าน `isRealProductionRuntime`)<br>• **Prod (`KMS_PROVIDER=gcp-kms`):** **Google Cloud KMS (`@google-cloud/kms@6.3.0`)** ผ่าน **Vercel OIDC** พร้อม **CRC32C Castagnoli (`0x82F63B78`) end-to-end verification** (`verifiedPlaintextCrc32c`, `verifiedAdditionalAuthenticatedDataCrc32c`, `ciphertextCrc32c`, decrypt `plaintextCrc32c`) และ **pre-encrypt outbox payload นอก Firestore transaction** กัน KMS call ซ้ำเมื่อ tx retry (**M9**)<br>• **แยก Version & ระบุ AAD ครบทุกฟิลด์:** `findings.restrictedEvidenceEnc` ใช้ `v1:${workspaceId}:${assetId}:${findingId}`, `users.totpSecretEnc` ใช้ `v1:totp:${uid}`, `email_outbox.payloadEnc` ใช้ `v1:outbox:${outboxId}`; เก็บ `kekVersion` นอก AAD คู่ `wrappedDek`<br>• DAL บังคับตรวจ **Cross-Workspace Referential Integrity** ครบทั้ง `findings.assetId`, `remediations.findingId` และ `checklists.assetId?` | ป้องกัน KEK รั่ว, ยืนยันความถูกต้องข้อมูลปลายทางระดับ CRC32C, ไม่ยิง KMS ซ้ำตอน tx retry, และปิดช่องเชื่อมข้อมูลข้าม Workspace |

---

## 1. Global Constraints, OWASP ASVS 5.0 Verification Matrix & Review Focus

### Global Constraints (ข้อกำหนดบังคับทุกเฟส — ห้ามละเมิด)
1. **Zero Client Firebase Exposure:** ห้ามติดตั้ง/import `firebase/auth`, `firebase/firestore` ใน Client Bundle และห้ามมีตัวแปร `NEXT_PUBLIC_FIREBASE_*`
2. **100% Locked Client Rules:** `firestore.rules` และ `storage.rules` = `allow read, write: if false;` ทั้งหมด ทุกการเข้าถึงข้อมูลผ่าน `src/server/**` (`import 'server-only'`)
3. **Fail-Closed Environment & Production Guard:** ตรวจ env ตอนบูตด้วย `@t3-oss/env-nextjs` + Zod — ห้ามรันโหมด Local เมื่อ `NODE_ENV === 'production'` เว้นแต่มีธง `LOCAL_PENTEST_MODE=true` (ซึ่งถูกบล็อกทันทีหากตรวจพบ `VERCEL === '1'`)
4. **Atomic Email Uniqueness & Durable Outbox:** จอง normalized email ผ่าน `email_index/{hmacEmail}` (`tx.create`) ใน Transaction เดียวกับการสร้าง/เปลี่ยนอีเมล และเขียนงานส่งเมลลง `email_outbox` ใน Transaction เดียวกับ `auth_tokens` แล้วค่อยส่งแบบ best-effort ผ่าน `after()` + idempotent sweep script/endpoint (งานส่งเมลไม่หายเมื่อ process รีสตาร์ต)
5. **TDD & Evidence Iron Laws:** ห้ามเขียนโค้ดจริงในชั้น Security/Crypto/Auth/FSM/DAL ก่อนมี Failing Test และห้ามเคลมว่าผ่านโดยไม่มีผลรันคำสั่งจริงล่าสุด (exit code 0)
6. **Zero Local HTTP Backdoor:** โหมด Local เขียนเมลลง `.local-mail/outbox.jsonl` (อยู่ใน `.gitignore` นอก webroot) ห้ามมี HTTP endpoint เปิดดูโทเค็น
7. **Measurable Performance, Accessibility & UI Gates:** วัด JS baseline ตั้งแต่ Phase 0 + CI size check; `INP ≤ 200ms`, 0 LoAF `> 50ms`, `@axe-core/playwright` 0 critical/serious, automated WCAG contrast unit test (ทุกคู่สี ≥ 4.5:1 ทั้ง Light และ Dark!), automated TH/EN banned-word copy-lint test, Human-signed Screenshot Rubric
8. **Bilingual Human Copy:** รองรับ `th`/`en` ครบ 12 โมดูล, `line-height ≥ 1.65` สำหรับไทย, ห้าม `letter-spacing`/`uppercase` บนข้อความไทย
9. **Creator Privacy Hard Rule:** ห้ามใส่ชื่อจริงหรือ PII ของผู้สร้างลงในโค้ด, หน้าเว็บ, SEO Metadata, JSON-LD, เอกสาร หรือ Git Commit โดยเด็ดขาด — ใช้เฉพาะ **`Master T`** และ **`https://github.com/MASTER-TANKHUN`** เท่านั้น (และเก็บไฟล์แผน/เอกสารทั้งหมดไว้ในโฟลเดอร์โปรเจกต์นี้)

### OWASP ASVS 5.0.0 Verification Matrix (`Requirement ID → Behavior → Test Evidence`)

| ASVS 5.0 Chapter & ID | เป้าหมายระดับ | พฤติกรรมที่บังคับใน SentinelDesk | หลักฐานทดสอบอัตโนมัติ |
|---|---|---|---|
| **V1** Encoding & Sanitization (`V1.2`, `V1.5`) | L2 | Safe Markdown (zero raw HTML, allowlist `https:`/`http:`, external images blocked), `escapeHtml()` ในอีเมล, JSON-LD escape `<`→`\u003c`, Anti-Formula Export | `tests/unit/security.pbt.test.ts` + `tests/e2e/xss.spec.ts` |
| **V2** Validation & Business Logic (`V2.1`, `V2.2`) | L2 | Zod `.strict()` ทุก boundary, `10KB`/`128KB` body cap (M13), Strict Server Finding FSM (`open→triaged→in_remediation→mitigated→verified`), Cross-Workspace referential check | `tests/unit/schemas.test.ts` + `tests/e2e/crud-integrity.spec.ts` |
| **V3** Web Frontend Security (`V3.4`, `V3.5`) | L2 | Split Strict CSP, `Permissions-Policy`, `X-Frame-Options: DENY`, `HSTS preload`, `Referrer-Policy: no-referrer` on token pages, Double-Submit HMAC CSRF + `SameSite=Strict` + Origin check | `tests/e2e/headers-csrf.spec.ts` |
| **V4** API & Web Service (`V4.1`, `V4.2`) | L2 | `Content-Type: application/json` enforcement, PAT Bearer-only (no query string), PAT blocked on `/api/auth|settings|admin/*`, Cursor pagination `limit ≤ 50`, Route + Per-Email Rate Limiters (IPv6 `/64`, **M5**) + streaming body byte cap | `tests/e2e/pat-ratelimit.spec.ts` |
| **V6** Authentication (`V6.2`, `V6.3.3`, `V6.4.2`, `V6.5`) | **L2 + L3** | Argon2id + static precomputed dummy hash, NIST password ≥12 graphemes + NFKC/breached list + 5-password history, **Mandatory MFA before `/app` (TOTP monotonic step + 90s replay + 80-bit `XXXX-XXXX-XXXX-XXXX` `uid`-bound HKDF HMAC backup codes [L2/V6.4.2] และ WebAuthn Passkeys FIDO2 [L3])**, Source-Based Throttling + Email Limiter, Anti-Enumeration (`login`/`signup`/`forgot`/`change-email`) | `tests/unit/auth-crypto.test.ts` + `tests/e2e/auth-mfa-passkey.spec.ts` |
| **V7** Session Management (`V7.2`, `V7.3`, `V7.4`) | **L2 + L3** | Short-lived 15m JWT + Per-Device `familyId` Rotating Refresh Token, Cross-tab lock + ≤5s grace window, Stolen-Token Family Revocation (ไม่เตะอุปกรณ์อื่น), `sessionVersion` global wipe on password reset/change, `uaHash` binding, Step-Up Re-auth (5m), Admin strict timeouts (15m idle / 8h abs) | `tests/e2e/session-concurrency.spec.ts` |
| **V8** Authorization (`V8.1`, `V8.2`, `V8.3`) | L2 | DAL authz every RSC/Action/Route (Zero reliance on `proxy.ts`), `workspaceId` owner & parent-child integrity check (`404` on foreign ID), Dual-verified Admin RBAC + no self-demote + last-admin guard | `tests/e2e/idor-bfla.spec.ts` + `tests/rules/firestore.rules.test.ts` |
| **V9** Self-Contained Tokens (`V9.1`, `V9.2`) | L2 | Explicit JWT `type: 'access'` (reject refresh-as-access), strict alg allowlist (`HS256`/`ES256`), `iss`/`aud`/`exp`/`sid`/`fid`/`sessionVersion` verified every request | `tests/unit/jwt.test.ts` |
| **V11** Cryptography (`V11.2`, `V11.3`, `V11.4`) | **L2 + L3** | AES-256-GCM Envelope Encryption with immutable `aadSchemaVersion` (`v1:ws:asset:finding`) separated from `kekVersion`, HKDF-SHA256 key separation + per-deployment `HKDF_SALT`, Pluggable Cloud KMS/HSM (`KmsProvider`), ECDSA P-256 audit signing, `timingSafeEqual` | `tests/unit/envelope-rotation.test.ts` + Stryker Mutation |
| **V13** Configuration (`V13.1`, `V13.4`) | L2 | Fail-closed boot env guard, `poweredByHeader: false`, `productionBrowserSourceMaps: false`, Zero secrets in `.next/static/`, Dependabot Patch SLA (`Critical ≤ 48h`, `High ≤ 7d`), Staging gate before Prod | `scripts/scan-client-bundle.ts` + `.github/workflows/ci.yml` |
| **V14** Data Protection (`V14.2`, `V14.3`) | L2 | `Cache-Control: no-store, private` on dynamic/auth routes, Restricted Evidence masked by default + reveal logged, PDPA Tombstone + Idempotent Batch Delete + Pseudonymized audit retention policy | `tests/e2e/pdpa-evidence.spec.ts` |
| **V16** Security Logging & Error Handling (`V16.2`, `V16.4`) | L2 | 16-Shard ECDSA P-256 Hash-Chained Audit Log + Signed Root Checkpoint + `AuditAnchorSink` interface, Pino redacted JSON logs, Unified error codes (zero stack trace leak) | `tests/unit/audit-chain.test.ts` + Phase 4 Single/Multi-Actor Benchmark |

---

## 2. Skill Governance Matrix (21 Core Skills + `ui-ux-award` จาก `C:\Users\OS\.claude\skills\`)

- **กลุ่ม A — Workflow ความปลอดภัย, เว็บโหลดเร็ว, TDD & Quality Gates (11 Skills — ≥ 10):**
  1. [security-audit](file:///C:/Users/OS/.claude/skills/security-audit/SKILL.md) · 2. [stride-threat-modeling](file:///C:/Users/OS/.claude/skills/stride-threat-modeling/SKILL.md) · 3. [react-best-practices](file:///C:/Users/OS/.claude/skills/react-best-practices/SKILL.md) · 4. [animation-performance](file:///C:/Users/OS/.claude/skills/animation-performance/SKILL.md) · 5. [test-driven-development](file:///C:/Users/OS/.claude/skills/test-driven-development/SKILL.md) · 6. [property-based-testing](file:///C:/Users/OS/.claude/skills/property-based-testing/SKILL.md) · 7. [webapp-testing](file:///C:/Users/OS/.claude/skills/webapp-testing/SKILL.md) · 8. [verification-before-completion](file:///C:/Users/OS/.claude/skills/verification-before-completion/SKILL.md) · 9. [systematic-debugging](file:///C:/Users/OS/.claude/skills/systematic-debugging/SKILL.md) · 10. [engineering-code-review](file:///C:/Users/OS/.claude/skills/engineering-code-review/SKILL.md) · 11. [spec-to-code-compliance](file:///C:/Users/OS/.claude/skills/spec-to-code-compliance/SKILL.md)
- **กลุ่ม B — UI Craft & Anti-AI-Slop (6 Skills — ≤ 6 + แยก `ui-ux-award` เฉพาะ Landing Page):**
  - ★ [ui-ux-award](file:///C:/Users/OS/.claude/skills/ui-ux-award/SKILL.md) *(Dedicated Module 12 Landing Page — ไม่นับในโควต้า 6)*
  - 12. [anti-ai-slop-ui](file:///C:/Users/OS/.claude/skills/anti-ai-slop-ui/SKILL.md) · 13. [taste-skill](file:///C:/Users/OS/.claude/skills/taste-skill/SKILL.md) · 14. [impeccable](file:///C:/Users/OS/.claude/skills/impeccable/SKILL.md) · 15. [refactoring-ui](file:///C:/Users/OS/.claude/skills/refactoring-ui/SKILL.md) · 16. [emil-design-eng](file:///C:/Users/OS/.claude/skills/emil-design-eng/SKILL.md) · 17. [break-ui](file:///C:/Users/OS/.claude/skills/break-ui/SKILL.md)
- **กลุ่ม C — การวางแผน, Adversarial Review & ภาษาคนไม่ AI Slop (4 Skills):**
  18. [blueprint](file:///C:/Users/OS/.claude/skills/blueprint/SKILL.md) *(ผสาน [writing-plans](file:///C:/Users/OS/.claude/skills/writing-plans/SKILL.md))* · 19. [doubt-driven-development](file:///C:/Users/OS/.claude/skills/doubt-driven-development/SKILL.md) · 20. [strategy-red-team](file:///C:/Users/OS/.claude/skills/strategy-red-team/SKILL.md) · 21. [thai-humanizer](file:///C:/Users/OS/.claude/skills/thai-humanizer/SKILL.md) *(คู่กับ [anti-slop-writing](file:///C:/Users/OS/.claude/skills/anti-slop-writing/SKILL.md))*

---

## 3. Tech Stack เวอร์ชันล่าสุด (ตรวจสอบจริงจากเครื่องและ npm ณ 29 พ.ย. 2026)

| หมวดหมู่ | แพ็กเกจ / เครื่องมือ | เวอร์ชันล่าสุด | บทบาทหลัก |
|---|---|---|---|
| **Runtime (Verified Local)** | `node` / `npm` / `pnpm` / `Temurin JDK` | `v26.13.1 LTS` / `11.20.0` / `11.5.0` / `21.0.13.1 LTS` | Node 26 Active LTS (ปิด `CVE-2026-56848`, ตรง Vercel default) + JDK 21 LTS สำหรับ Firestore Emulator |
| **Framework & UI** | `next` / `react` / `react-dom` / `typescript` | `16.4.6` / `19.3.1` / `19.3.1` / `7.0.2` | App Router, `proxy.ts`, `after()`, `React.cache()`, TS 7 CLI |
| **Styling & Components** | `tailwindcss` / `shadcn` / `lucide-react` | `4.3.5` / `4.23.1` / `1.84.0` | CSS-first Zero-runtime styling, Accessible Radix primitives |
| **Database & KMS** | `firebase-admin` / `@google-cloud/kms` / `firebase-tools` / `@firebase/rules-unit-testing` | `14.5.1` / `6.3.0` / `15.37.0` / `6.0.0` | Firestore Admin SDK (`deny all` rules), Pluggable Cloud KMS/HSM, Firestore Emulator + Rules Tests |
| **Auth, MFA & Passkeys** | `@node-rs/argon2` / `jose` / `otpauth` / `qrcode` / `@simplewebauthn/server` / `@simplewebauthn/browser` | `2.2.2` / `6.2.18` / `9.6.0` / `1.5.4` / `14.1.0` / `14.0.0` | Rust Argon2id, JWT, RFC 6238 TOTP + Local SVG QR, **FIDO2/WebAuthn Passkeys (ASVS 5.0 L3 V6.3.3)** |
| **Validation & Env** | `zod` / `@t3-oss/env-nextjs` / `server-only` | `4.6.7` / `0.13.11` / `0.0.1` | `.strict()` validation, Fail-closed env guard, Client-leak tripwire |
| **Rate Limit & Bot** | `@upstash/ratelimit` / `@upstash/redis` / `@marsidev/react-turnstile` | `2.2.3` / `1.41.1` / `1.6.3` | `RateLimiter` Interface + Contract Tests (Local Atomic / Upstash Prod) + Turnstile |
| **i18n, Mail & Logs** | `next-intl` / `resend` / `pino` | `4.16.2` / `6.41.0` / `10.4.0` | Bilingual `th`/`en` + `hreflang`, Prod Resend + Local `.local-mail/outbox.jsonl`, Redacted JSON logs |
| **Lint, Security & Test** | `@biomejs/biome` / `eslint` / `eslint-plugin-security` / `vitest` / `fast-check` / `@stryker-mutator/vitest-runner` / `@playwright/test` / `@axe-core/playwright` | `2.6.9` / `10.16.0` / `4.2.1` / `5.1.2` / `4.11.0` / `10.1.1` / `1.65.1` / `4.14.1` | TS 7-native lint/format, Security static rules, TDD + PBT + Mutation Testing, Red-Team E2E + Accessibility |

---

## 4. สถาปัตยกรรม, Token Family Refresh & WCAG-Verified Design Tokens

### 4.1 Per-Device Refresh Rotation & Multi-Tab Concurrency
- ทุกการล็อกอินสร้าง `familyId` (`fid`) แยกเฉพาะอุปกรณ์นั้น (`sessions/{sid}` ผูกกับ `fid`, fail-closed หากไม่พบ `session_families/{fid}` — **M8/EX-B**)
- ฝั่ง Client ใช้ `navigator.locks.request('sd-auth-refresh', ...)` + `BroadcastChannel` ให้มีเพียง 1 แท็บที่ยิง `/api/auth/refresh` และหน้า `/[locale]/auth/resume?next=` สำหรับ silent refresh เมื่อ `sd_access` หมดอายุ 15 นาที (**M8**)
- ฝั่ง Server หากมีคำขอที่ 2 ยิงโทเค็นเดิมเข้ามาภายใน **Grace Window `-2000ms ≤ elapsed ≤ 5000ms` (`graceHitCount < 2`)** โดยวัดเวลาใน Transaction รองรับ clock skew พร้อม `uaHash` (normalized UA family) + `sessionId` ตรงกัน → คืน `409 REFRESH_IN_PROGRESS` (ไม่เพิกถอน session แท็บ 1 และไม่เตะอุปกรณ์อื่น)
- หาก active session มี `uaHash` เปลี่ยน → soft-fail เพิกถอนเฉพาะ `sid` นั้น (`401`) + non-critical audit `auth.session.ua_changed`; หาก session ถูกเพิกถอนโดย `logout`/`password_reset`/`admin` (`revokedReason`) → คืน `401` โดยไม่ยิง `replay_detected`; หากมีการใช้ **Rotated** Refresh Token หลังพ้น Grace Window หรือจาก `uaHash` อื่น → **เพิกถอน `session_families/{familyId}` แบบ Atomic + กวาดเฉพาะ active sessions (`!revokedAt && !rotatedAt`) เป็น Batch ย่อย `≤ 400`** + ECDSA Critical Alert (**M4/M8/SD-08**)
- Non-Admin มี **Absolute Session Lifetime 30 วัน** (Admin 15m idle / 8h abs); การเปลี่ยน/รีเซ็ตรหัสผ่าน, เปลี่ยนอีเมล, หรือปุ่ม "Revoke All Devices" จะเพิ่ม `users/{uid}.sessionVersion` เพื่อตัดทุกอุปกรณ์พร้อมกัน (**M8**)

### 4.2 WCAG 2.2 AA-Verified Design Tokens (คำนวณจริง ≥ 4.5:1 ทุกพื้นผิวทั้ง Light & Dark)

```css
:root {
  /* Light — Archival Paper (F8 Data Instrument / Lab + F10 Clean Utility) */
  --paper: #f3f1ea;
  --surface: #faf9f5;
  --paper-2: #e8e5dc;
  --ink: #121311;
  --muted: #5a5952;          /* 6.22:1 on --paper | 5.58:1 on --paper-2 */
  --line: color-mix(in srgb, var(--ink) 16%, transparent);
  --line-strong: color-mix(in srgb, var(--ink) 36%, transparent);

  /* Domain Signal: Security Seal Vermilion */
  --accent: #c93b1f;         /* display marks & rules */
  --accent-fill: #b33017;    /* solid button with --accent-contrast (#faf9f5) text (5.95:1) */
  --accent-ink: #962610;     /* 7.20:1 on --paper | 6.46:1 on --paper-2 */
  --accent-contrast: #faf9f5;

  /* Semantic Severity (Light — ALL >= 5.0:1 on BOTH --paper and --paper-2, paired with text+icon per WCAG 1.4.1) */
  --sev-critical: #a61d24;   /* 6.58 / 5.91 */
  --sev-high: #a33f0e;       /* 5.65 / 5.07 */
  --sev-medium: #7d5406;     /* 5.91 / 5.30 */
  --sev-low: #234d8c;        /* 7.40 / 6.64 */
  --status-verified: #176644;/* 6.15 / 5.52 */

  /* Motion (emil-design-eng + animation-performance) */
  --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
  --ease-in-out: cubic-bezier(0.77, 0, 0.175, 1);
  --dur-press: 140ms;
  --dur-popover: 180ms;
  --dur-modal: 220ms;
}

[data-theme="dark"] {
  --paper: #0d0e0d;
  --surface: #151715;
  --paper-2: #1d201d;
  --ink: #efede5;
  --muted: #9f9d94;          /* 7.11:1 on --paper | 6.05:1 on --paper-2 */
  --accent: #e85a3c;
  --accent-fill: #c93b1f;
  --accent-ink: #f28068;     /* 7.43:1 on --paper | 6.32:1 on --paper-2 */

  /* Semantic Severity (Dark — ALL >= 5.9:1 on BOTH --paper and --paper-2) */
  --sev-critical: #f0757c;   /* 6.95 / 5.91 */
  --sev-high: #f0945e;       /* 8.38 / 7.13 */
  --sev-medium: #e0b24c;     /* 9.80 / 8.34 */
  --sev-low: #7cb2f5;        /* 8.79 / 7.48 */
  --status-verified: #56c993;/* 9.37 / 7.97 */
}
```

- **Typography:** Display `Archivo` + `Instrument Serif` (EN italic only) / `IBM Plex Sans Thai` 700 (TH); Body `IBM Plex Sans Thai` + `Manrope` (`line-height: 1.65`); Mono `IBM Plex Mono` (`tabular-nums`, data-only)
- **Measurable Anti-Slop & Quality Gates:** Automated WCAG Contrast Test (`tests/unit/tokens-contrast.test.ts`), Automated TH/EN Banned-Word Copy Lint (`tests/unit/copy-lint.test.ts`), `@axe-core/playwright` (0 critical/serious), `INP ≤ 200ms` & 0 LoAF `> 50ms`, `break-ui` Worst-Case Stress Test (`320/390/780/1100/1440px`, Zoom 200%, Dark Mode), Human-Signed Screenshot Checklist

---

## 5. แผนผังทั้ง 12 โมดูลของ SentinelDesk (Bilingual `th` / `en`)

| # | โมดูลตามโจทย์ | Route (`/[locale]/...`) | ฟีเจอร์หลัก & มาตรการความปลอดภัยเฉพาะจุด |
|---|---|---|---|
| **1** | **Login** | `/auth/login`, `/auth/mfa`, `/auth/mfa-setup` | Argon2id + Dummy Hash, **Mandatory MFA Gate (TOTP 90s replay / O(1) HMAC Backup Codes / WebAuthn Passkeys FIDO2 L3)**, Turnstile, Source-Based Throttling (`email+ip/64`), Cross-Tab Refresh Lock + Per-Device `familyId`, Zero Enumeration, Safe `?next=` |
| **2** | **Signup** | `/auth/signup`, `/auth/verify-email` | NIST Password ≥12 chars + Breached list, **Atomic `email_index` Reservation**, Transactional `email_outbox` + `after()` dispatch, `Referrer-Policy: no-referrer`, Zero Enumeration (`200 CHECK_YOUR_EMAIL`), Verify Email → Mandatory MFA Setup → `/app` |
| **3** | **Reset Password** | `/auth/forgot-password`, `/auth/reset-password` | 256-bit single-use token + Stale Token Rotation + Transactional `email_outbox`, 5-Password History, รีเซ็ตแล้วล้าง token ค้างทั้งหมด + bump `sessionVersion` + Revoke ทุกเครื่อง + Alert Email, `Referrer-Policy: no-referrer` |
| **4** | **Main App** | `/app` | **Vulnerability & Triage Command Dashboard:** Open Findings by Severity (WCAG 1.4.1 text+icon+color), SLA countdown, Assets summary, Security Posture Card (Passkey/TOTP/Sessions/UA Alerts), Recent Audit Events (`Promise.all` + `<Suspense>`) |
| **5** | **Feature App 1** | `/app/assets`, `/app/assets/[id]` | **Assets & Targets CRUD:** `workspaceId`-scoped, target/env/criticality/exposure — **Anti-SSRF (no network probing)**, IDOR returns `404` |
| **6** | **Feature App 2** | `/app/findings`, `/app/findings/[id]` | **Vulnerability Findings CRUD:** STRIDE Category, CVSS `0.0–10.0`, **Cross-Workspace `assetId` Referential Guard**, Strict Server FSM (`open→triaged→in_remediation→mitigated→verified`), Safe Markdown PoC (no raw HTML, **no external images**), **Envelope-Encrypted Restricted Evidence** (`aadSchemaVersion` immutable in AAD; `kekVersion` outside AAD for lossless KEK rotation; Mask default, Reveal logged), Signed Report Snapshot & Safe Export |
| **7** | **Feature App 3** | `/app/remediations`, `/app/checklists`, `/app/tokens` | **Remediation Tasks** (Cross-Workspace `findingId` guard) + **OWASP ASVS 5.0 / `report.md` Checklists** + **Scoped PATs (`sd_live_...`)** (shown once, SHA-256 hash, Bearer-only, no query string, blocked from `/api/auth|settings|admin/*`, Scope Gate + Rate Limit) |
| **8** | **User (Profile)** | `/app/profile` | แก้ชื่อ, ตำแหน่ง, Bio, ภาษา (`th`/`en`), Avatar Preset/Initials (`Intl.Segmenter`), เปลี่ยนอีเมลด้วย **Step-Up Re-auth + Atomic `email_index` + Zero Enumeration** |
| **9** | **Settings** | `/app/settings` | เปลี่ยนรหัสผ่าน (Step-Up + 5-Password History + Revoke เครื่องอื่น + Alert Email), **Passkeys (WebAuthn FIDO2) & TOTP 2FA Management** (Local SVG QR + HMAC Backup Codes + Email-Confirm Disable), Active Sessions Manager (อุปกรณ์/UA + Revoke รายเครื่อง/ทุกเครื่อง), Personal Audit Log, **PDPA Account Deletion** (Step-Up → Tombstone + Instant Revoke → Idempotent Batch Delete) |
| **10** | **Credits / About** | `/credits` | หน้าสาธารณะ SEO (TH/EN) — **Creator:** **`Master T`** (`https://github.com/MASTER-TANKHUN`, *ห้ามระบุชื่อจริงเด็ดขาด*) พร้อมผลงานเด่น (`SecureAuth`, `PQode 555M`, `Champion — AI Hackathon: Route Optimization 2026`, `2nd Runner-Up — Thailand Young Satellite Challenge`, `2nd Runner-Up — Web Applications & Robotics Competitions`, Open-Source บน GitHub), Tech Stack & Licenses, สถาปัตยกรรม ASVS 5.0 L2+L3, และ `/.well-known/security.txt` |
| **11** | **Super-Admin & Audit Console** | `/admin`, `/admin/audit` | Dual-verified RBAC (`users/{uid}.role && status && sessionVersion`), Admin L3 Session Timeouts (15m idle / 8h abs), **Optional `ADMIN_ALLOWED_CIDRS` Allowlist**, **Mandatory Fresh Step-Up (`Passkey`/`TOTP` ≤5m)** on sensitive exports & ops actions, User Management (Suspend, Force Revoke, Role Change + No Self-Demote + Last-Admin Guard), **Read-Only 16-Shard ECDSA Audit Log Viewer + Live Chain/Signature Integrity Verifier (`verifyAllAuditShards`) + Outbox/Queue Health Inspector (`audit_outbox`/`email_outbox` lag, safe drain/checkpoint triggers)**, **Audit-the-Auditor** (every admin view/export writes signed `admin.audit.*`), Source-Throttle & MFA Lockout Inspector, Zero raw secrets rendered, `no-store` + `noindex` (**M11**) |
| **12** | **SEO Landing Page** | `/` (`/[locale]`) + `sitemap.ts`, `robots.ts`, `opengraph-image.tsx`, `security.txt` | **Award-Grade Static-Cached Landing (`ui-ux-award` F8+F10 + `taste-skill`):** Interactive Attack Trace Inspector ("One live thing"), **Demo Findings Fragment** (Component ตารางจริงที่ใช้ **Static Demo Fixture** เท่านั้น ไม่แตะ DB ผู้ใช้), Bilingual `th`/`en` + `hreflang`, `generateMetadata`, JSON-LD (`<`→`\u003c`), `robots.ts` บล็อก `/app`, `/admin`, `/api`, `/auth` |

---

## 6. โครงสร้าง Firestore Data Model (100% Server-Only Collections)

| Collection | Document ID | ฟิลด์สำคัญ & ข้อกำหนดความปลอดภัย |
|---|---|---|
| `email_index` | `{hmacNormalizedEmail}` | `{ uid, status: 'active'\|'pending', pendingExpiresAt?, updatedAt }` — จองอีเมลไม่ซ้ำแบบ Atomic (`tx.create`) ใน Transaction เดียวกับ signup/change-email และคืนสิทธิ์ได้เมื่อ `pending` หมดอายุ 24 ชม. กัน Email Squatting (**M6**) |
| `users` | `{uid}` | `email`, `passwordHash` *(Argon2id, max 512B UTF-8 / 128 graphemes)*, `passwordHistory` *(last 5)*, `defaultWorkspaceId`, `displayName`, `jobTitle`, `bio`, `avatarPreset`, `locale`, `role`, `status` (`active`/`suspended`/`deleting`), `sessionVersion`, `emailVerified`, `mfaEnabled`, `mfaFailedCount?`, `mfaLockedUntil?` *(Per-Account MFA Lockout — **M7**)*, `totpSecretEnc` *(AES-GCM + `kekVersion`)*, `totpLastAcceptedStep?`, `totpUsedHashes` *(90s)*, `backupCodeHashes` *(HKDF HMAC-SHA256 — ไม่เขียนทับเมื่อเพิ่ม TOTP — **M10**)*, `activeResetTokenHash?`, `createdAt`, `updatedAt` |
| `passkeys` | `{credentialIdHash}` | `uid`, `credentialId`, `publicKey`, `counter`, `transports`, `deviceType`, `backedUp`, `name` *(stripped `\p{Cc}`+`\p{Cf}`)*, `createdAt`, `lastUsedAt` *(WebAuthn FIDO2 ASVS 5.0 L3, max 10/user — **M5**)* |
| `workspaces` | `{workspaceId}` | `ownerId`, `name`, `createdAt`, `updatedAt` |
| `session_families` | `{familyId}` | `{ familyId, uid, revokedAt?, revokedReason?, currentSid, updatedAt, ttlAt: Timestamp }` — แหล่งความจริงระดับอุปกรณ์สำหรับการเพิกถอน Family แบบ Atomic (fail-closed เมื่อไม่พบ doc + ยืด `ttlAt` ทุกครั้งที่ rotate / revoke — **M4/M8/M9**) |
| `sessions` | `{sessionId}` | `uid`, `familyId`, `sessionVersion`, `refreshTokenHash`, `refreshTokenMac`, `uaHash` *(normalized UA family)*, `ipHash` *(HMAC IP/64)*, `mfaVerified`, `mfaMethod` (`totp`/`passkey`/`backup`), `stepUpAt`, `userAgentSummary`, `createdAt`, `lastSeenAt` *(throttled >5m)*, `expiresAt`, `ttlAt: Timestamp`, `revokedAt?`, `revokedReason?`, `rotatedAt?`, `replacedBySessionId?` |
| `auth_tokens` | `{tokenHash}` | `uid`, `purpose` (`verify_email`/`reset_password`/`change_email`/`mfa_disable`/`totp_setup`/`webauthn_challenge`/`webauthn_used`), `attempts?` *(cap 5 on `totp_setup`/`reset_password` — **M5**)*, `targetEmail?`, `challenge?`, `expiresAt`, `ttlAt: Timestamp`, `usedAt?`, `invalidatedAt?` *(discoverable passkey consumption uses `sha256("webauthn-used:v1:" + challenge)` — **M7**)* |
| `email_outbox` | `{outboxId}` | `toEmail`, `template`, `payloadEnc` *(pre-encrypted นอก tx — ล้างเป็น `null` หลังส่งสำเร็จหรือ `dead_letter`)*, `status` (`pending`/`sending`/`sent`/`failed`/`dead_letter`), `leaseUntil?`, `attempts`, `createdAt`, `sentAt?`, `ttlAt: Timestamp` — sweep รวม expired-lease `sending` + Vercel Cron `/api/internal/cron/outbox-sweep` (**M6/M9**) |
| `audit_outbox` | `{outboxId}` | `status` (`pending`/`committed`), `event` (`AppendAuditLogInput`), `createdAt`, `committedAt?`, `committedShard?`, `committedSeq?`, `ttlAt: Timestamp` — เขียนใน business tx + drain ทันทีผ่าน `after()` + Cron ด้วย Atomic 3-Doc Transaction (**M9 Option B'**) |
| `mfa_challenges` | `{challengeHash}` | `uid`, `uaHash`, `sessionVersion` *(กันรอดหลัง Password Reset — **M6**)*, `attempts`, `expiresAt`, `ttlAt: Timestamp`, `consumedAt?` |
| `login_throttle` | `{sourceKeyHash}` | Keyed by `HMAC(normalizedEmail + ip64)` — `failedCount`, `lockedUntil?`, `lastFailedAt`, `totalHistoricalFailures`, `ttlAt: Timestamp` *(24h TTL; เคลียร์คีย์ของผู้รีเซ็ตรหัสผ่านสำเร็จ — **M9/M10**)* |
| `assets` | `{uuid}` | `workspaceId`, `ownerId`, `name`, `targetHost`, `assetType`, `environment`, `criticality`, `exposure`, `description`, `archived`, `createdAt`, `updatedAt` |
| `findings` | `{uuid}` | `workspaceId`, `ownerId`, `assetId` *(verified same `workspaceId`)*, `code`, `title`, `strideCategory`, `severity`, `cvssScore`, `status` *(FSM)*, `pocMarkdown`, `restrictedEvidenceEnc?` (`ciphertext`, `iv`, `tag`, `aadSchemaVersion`, `wrappedDek`, `kekVersion`), `remediationSummary`, `dueDate?`, `createdAt`, `updatedAt` |
| `remediations` | `{uuid}` | `workspaceId`, `ownerId`, `findingId` *(verified same `workspaceId`)*, `title`, `notes`, `status`, `priority`, `dueDate?`, `verifiedAt?`, `createdAt`, `updatedAt` |
| `checklists` | `{uuid}` | `workspaceId`, `ownerId`, `assetId?`, `title`, `standard`, `items`, `createdAt`, `updatedAt` |
| `api_tokens` | `{tokenId}` | `workspaceId`, `ownerId`, `name`, `prefix` (`sd_live_xxxx`), `tokenHash`, `scopes`, `lastUsedAt?`, `expiresAt`, `revokedAt?`, `createdAt` |
| `audit_logs` | `s{shard}_{seq}` | **Pseudonymized 16-Shard Append-Only:** `shard`, `seq`, `prevHash`, `entryHash`, `signature?` *(ECDSA P-256)*, `keyVersion?`, `eventType`, `actorUid`, `targetType`, `targetId`, `outcome`, `ipHash` *(HMAC)*, `userAgentSummary`, `requestId`, `metadata` *(redacted, no direct PII)*, `expiresAt`, `ttlAt: Timestamp` *(Retention 180d — **M9**)*, `createdAt` |
| `audit_heads` | `shard_{0..15}` | `lastSeq`, `lastHash`, `lastCreatedAt` *(monotonic clamp — **M13**)*, `updatedAt` |
| `audit_checkpoints` | `{checkpointId}` | `shardHeads`, `rootHash`, `signature` *(ECDSA P-256)*, `keyVersion`, `anchoredExternally`, `createdAt` *(พร้อม `audit_checkpoint_heads/latest` สำหรับ lookup O(1) — **M9**)* |

---

## 7. Phased Roadmap, CI/CD & Plan Mutation Protocol

- **Phase 0:** Scaffold Next.js `16.4.6` + TS `7.0.2` + Tailwind `4.3.5` + All Latest Packages · Firestore `deny all` Rules + `firebase.json` + `firestore.indexes.json` · `DESIGN.md` + WCAG-verified `tokens.css` · `src/env.ts` · `scripts/generate-secrets.ts` & `scripts/generate-audit-keys.ts` · GitHub Actions CI + `CODEOWNERS` + `dependabot.yml` · **Gate:** `typecheck`, `lint`, `test:rules`, `@node-rs/argon2` smoke on Node 26, `build`, JS bundle baseline
- **Phase 1 (Doubt Gate 1):** `src/proxy.ts` (Split CSP, Headers) + Security/Crypto Core (`argon2`, `jwt`, `kms`, `envelope` with `aadSchemaVersion` vs `kekVersion` + rotation test, `hkdf`, `totp`, `backup-codes`, `csrf`, `rate-limit` contract tests, `ip/64`, `redirect` fuzz, `safe-markdown` no external images, `audit-signer`, `tokens-contrast.test.ts`, `copy-lint.test.ts`) + Stryker ≥ 80%
- **Phase 2 (Doubt Gate 2):** `SecureAuth` Engine on Firestore (`email_index`, `email_outbox` + sweep, Per-Device `familyId` refresh rotation + cross-tab lock + grace window, Mandatory TOTP & WebAuthn Passkeys FIDO2 MFA, Password History 5, Reset Rotation) — Modules 1, 2, 3 + Playwright Concurrency & Passkey Virtual Authenticator Tests
- **Phase 3 (Parallel 3A / 3B):** 3A: Dashboard + Assets + Findings (Cross-Workspace guard, FSM, Envelope Evidence, Signed Export) · 3B: Remediations + Checklists + Scoped PATs (`/api/v1/*`) + **Bilingual Error/Loading/Fallback Boundaries (`global-error.tsx`, `error.tsx`, `loading.tsx`, correlation `requestId`, 0 stack/PII leak — M11)** — Modules 4, 5, 6, 7
- **Phase 4 (Doubt Gate 3):** Profile (`/change-email` zero enum), Settings (Passkeys/TOTP/Sessions/Step-Up Re-auth Endpoint/PDPA Batch Delete), **Ultra-Hardened Super-Admin & Audit Console (`/admin`, `/admin/audit`: L3 Timeouts, Optional `ADMIN_ALLOWED_CIDRS`, Fresh Step-Up on Export/Ops, No Self-Demote, Last-Admin Guard, Read-Only 16-Shard ECDSA Audit Verifier, Audit-the-Auditor signed events, Outbox/Queue Health & Safe Ops Triggers + Single/Multi-Actor Benchmark — M11)** — Modules 8, 9, 11
- **Phase 5:** Award Static-Cached Landing Page (Demo Fixture Fragment + Interactive Attack Trace) + Credits (`Master T` / `MASTER-TANKHUN` / `SecureAuth` / `PQode 555M` / Awards — 0 real legal name/PII) + Bilingual SEO + `break-ui` + `@axe-core/playwright` + Human-Signed Screenshot Checklist — Modules 10, 12
- **Phase 6:** `scripts/seed-local.ts` + `scripts/scan-client-bundle.ts` + **Resilience & Anti-Outage Hardening (`/api/health` liveness, `/api/internal/health` auth-gated deep check, dependency timeout/retry/fallback fault-injection tests — M11)** + 40+ Playwright Red-Team & Concurrency Suite on `next start` + `spec-to-code-compliance` + `docs/LOCAL-PENTEST-GUIDE.md`, `docs/VERCEL-PROD-CHECKLIST.md` (with Staging Gate for Composite Indexes + Vercel OIDC ↔ Cloud KMS + GCS WORM Anchor), `docs/INCIDENT-RUNBOOK.md`

### Plan Mutation Protocol (`blueprint`)
1. ห้ามเงียบแก้ข้ามแผน — บันทึกการเปลี่ยนแปลงลง `Plan.md` ก่อนแก้โค้ด
2. หากกระทบ Security Boundary (Auth/Crypto/RBAC/Audit) ต้องผ่าน `doubt-driven-development` รอบใหม่ทันที
3. ห้ามลดทอน Global Constraints หรือแอบแก้ Security Test ให้ผ่านโดยไม่แก้ต้นเหตุ

### Recorded Plan Mutations Log
- **M1–M3 (Phase 1):** Nonce + `no-store` on all dynamic HTML (`headers.ts`), 80-bit UID-bound backup codes (`backup-codes.ts`), domain-separated ECDSA P-256 audit signatures (`audit-signer.ts`).
- **M4–M6 (Phase 2):** `session_families` atomic tombstone, 15 route/per-email limiters replacing App Check, `email_outbox` claim lease/dead-letter/scrub + `email_index` 24h reclaim + `mfa_challenges.sessionVersion`.
- **M7 (Audit Remediation — Anti-Automation v2):** Turnstile verified **before** `loginEmail`/`loginEmailIp` buckets (`loginIp` stays pre-Turnstile); Upstash timeout fails **closed**; per-account MFA failure budget (`mfaFailedCount`/`mfaLockedUntil`, 10→15m/30m/60m + alert + `auth.mfa.locked`); NAT-safe limiters (`refresh` per `sid` + high IP ceiling, `mfaVerify` per `challengeHash` + high IP ceiling); discoverable passkey challenges use stateless AES-GCM sealed cookie (`WEBAUTHN_CHALLENGE_SEAL`) + single-use `auth_tokens` doc `sha256("webauthn-used:v1:" + challenge)` written **after** signature verify.
- **M8 (Audit Remediation — Session Binding v2):** Coarse normalized UA family (`browser/os/mobile`) + active-token UA mismatch soft-fails single `sid` with non-critical `auth.session.ua_changed` (D1=C); in-tx clock + `-2000ms ≤ elapsed ≤ 5000ms` refresh grace window; 30-day non-admin absolute session lifetime (D2); `__Host-`/`__Secure-` cookie prefixes in secure mode; `/[locale]/auth/resume?next=` silent auto-refresh flow; `revokedReason` on logout/reset/admin prevents false `replay_detected`; fail-closed missing `session_families` (`EX-B`) + skip rotated sessions during revoke (`SD-08`).
- **M9 (Audit Remediation — Data Lifecycle & Durability v2):** Parallel `ttlAt: Timestamp` on all expiring collections + `firestore.indexes.json` `fieldOverrides` `"ttl": true`; `sweepPendingOutbox` includes expired-lease `sending` rows + scrubs `payloadEnc` on `dead_letter`; Vercel Cron route `/api/internal/cron/[job]` (`outbox-sweep`, `audit-checkpoint`, `audit-outbox`) protected by `CRON_SECRET` (D5); checkpoint-anchored `verifyAllAuditShards` + anti-rewind check; transactional `audit_outbox` + immediate `after()` drain + atomic 3-doc drain tx (D6=B'); KMS pre-encryption outside tx + pure-TS CRC32C Castagnoli verification (`OPUS-20`).
- **M10 (Audit Remediation — Account Hygiene & Hardening):** TOTP enrollment preserves existing backup codes (`X-01`); `confirmPasswordReset` verifies pending account (`emailVerified: true` + `email_index.status: "active"`) and clears requester's `(email, ip64)` `login_throttle` (`X-03`, `EX-N`); `confirmTotpSetup` & `finishPasskeyRegistration` enforce `sessionVersion` inside tx (`SD-11`); service results never return raw tokens (`deps.onTokenIssued`, `OPUS-24`); prod env requires `NEXT_PUBLIC_TURNSTILE_SITE_KEY` & `CRON_SECRET` (`OPUS-13`); strict `sid` validation in `parseRefreshCookieValue` (`X-02`); offline breached-password corpus (D3=A); `#token=` URL fragment + immediate `history.replaceState` (D4); `512 bytes` UTF-8 password cap / `128 graphemes` for Thai passphrases (D7).
- **M11 (Hardened Super-Admin Audit Console & Failure-Resilience Contracts — Phases 3–6):** (a) **Super-Admin Audit Console (`/admin`, `/admin/audit`, Phase 4):** dual-verified admin RBAC + L3 timeouts + optional `ADMIN_ALLOWED_CIDRS` IP allowlist + mandatory fresh step-up (`Passkey`/`TOTP` ≤5m) on audit exports & ops actions + read-only audit store (zero delete/mutate routes even for Super Admin) + **Audit-the-Auditor** signed `admin.audit.*` events + live `verifyAllAuditShards()` + `email_outbox`/`audit_outbox` queue lag & safe recovery triggers + zero raw secrets rendered. (b) **Anti-Outage / Failure-Resilience (Phases 3 & 6):** keep all security boundaries strictly fail-closed while ensuring graceful UX/availability degradation — bilingual App Router `global-error.tsx`/`error.tsx`/`loading.tsx` boundaries (correlation `requestId`, 0 stack/PII leak), bounded timeouts/retries across external deps (Upstash, Resend, Turnstile, KMS, Firestore), durable transactional outboxes (`email_outbox` + `audit_outbox`), bounded cursor pagination everywhere (0 unbounded `.get()`), `/api/health` (public liveness) + `/api/internal/health` (Bearer-protected deep dependency check), and Phase 6 fault-injection tests.
- **M12 (Phase 3 Core Domain & Doubt Gate Hardening):** Added transactional `workspace_pat_quotas/{workspaceId}` active-token registry + `api_tokens(workspaceId, revokedAt, createdAt)` index + `patApiIp`/`patCreateUser`/`findingsExport` rate limiters (`21` total buckets); dedicated `"finding-report"` ECDSA P-256 signing domain in `audit-signer.ts`; immutable terminal `verified` locks + optimistic concurrency (`expectedVersion`) on Findings/Remediations; central `/api/*` edge guard in `proxy.ts` against query-string token leakage & non-v1 PATs; `(browse)` App Router route group isolating M11 `loading.tsx` from detail routes so `notFound()` preserves genuine HTTP `404` on BOLA.
- **M13 (Phase 3.5 Relentless Breaker Remediation):** Persisted `audit_heads.lastCreatedAt` and clamped effective commit timestamps monotonically inside shard transactions across `appendAuditLog` and `drainAuditOutboxEntry` (preserving `metadata.queuedAt` when clamped) to prevent `NON_MONOTONIC_TIMESTAMP` false tamper alarms; backed `listApiTokens` by `workspace_pat_quotas/{workspaceId}` so expired PATs never hide active PATs; added `session_families(uid ASC, revokedAt ASC)` composite index and switched Command Dashboard active-session count to `session_families`; scoped `--font-thai` to `html[lang="th"]` with universal CSS `var()` fallbacks; added CommonMark intraword underscore preservation in `safe-markdown.ts`; added `IPv4:port`/`[IPv6]:port` support in `isSafeTargetHost`; raised `LARGE_JSON_BODY_MAX_BYTES` from `64 KB` to `128 KB` for Thai UTF-8 payloads; hardened logout, session-aware Blob exports, workspace/auth locale switching, terminal remediation summary display, React 19 `useTransition` refresh locks, and bilingual App Router 404 boundaries.
