# DESIGN.md — SentinelDesk Visual System Contract

## 1. Concept & Art Direction (Crisp Monochrome Tech — Anti-AI-Slop Wave 1 & Wave 2)
- **Concept Sentence:** *SentinelDesk is a vulnerability, findings, and remediation triage workbench built with the monochrome clarity and engineering density of modern developer security tools.*
- **Visual Direction:** Inspired by Vercel, GitHub Security, and Linear — crisp neutral white (`#ffffff`) and cool slate (`#f6f8fa`) in Light Mode; deep carbon-slate tonal elevation (`#0b0d11` → `#12161d` → `#1b212b`) in Dark Mode; high-contrast monochrome primary CTAs paired with cool Cobalt Blue (`#0969da` / `#58a6ff`) technical signals.
- **Explicitly Rejected AI-Slop Patterns:**
  - **Wave 1 Slop:** Neon purple/indigo gradients, glassmorphism blur cards, 3D floating blobs, fake customer logos.
  - **Wave 2 Slop:** Muddy cream/beige backgrounds (`#f3f1ea` / `#fdfbf7`), terracotta/orange brand CTAs competing with severity colors, gratuitous italic serif emphasis words in headings (`Instrument Serif`), and repetitive rounded `01–06` icon-card bento grids.
- **Structural Rhythm:** Separate sections with generous negative space, typographic scale contrast, and open full-width hairline dividers (`1px`) rather than wrapping every block inside nested bordered cards.

## 2. Surface Modes
| Mode | Routes | Density | Rules |
|---|---|---|---|
| **Workbench Overview** | `/[locale]` (Landing) | Crisp & Open | Clean asymmetric/open hero + horizontal hairline Verification Spec Strip + GitHub-Security-style static demo findings table + open hairline Defense-in-Depth Attack Trace Inspector + 2-column open architectural specification ledger. Zero hero 3-stat vanity row, zero fake logos, zero 01–06 bento cards. |
| **Operate** | `/[locale]/app/*`, `/[locale]/admin/*`, `/[locale]/auth/*` | Moderate–Dense | Persistent sidebar, `4px–6px` border radius, `1px` borders, `tabular-nums`, explicit empty/loading/error states, zero hover-lift on data rows. |
| **Read** | `/[locale]/app/findings/[id]`, `/[locale]/credits` | Calm `65ch` | Single-column reading measure, open ruled section headers, minimal chrome. |

## 3. WCAG 2.2 AA-Verified Color System (`>= 4.5:1` text & `>= 3.0:1` borders/focus on ALL surfaces)
- **Light Crisp Monochrome Surfaces:** `--paper: #ffffff`, `--surface: #f6f8fa`, `--paper-2: #eaeef2`, `--ink: #0f172a`, `--muted: #475569` (`7.58` / `7.11` / `6.40`)
- **Dark Carbon-Slate Surfaces (`prefers-color-scheme: dark` + `[data-theme="dark"]`):** `--paper: #0b0d11`, `--surface: #12161d`, `--paper-2: #1b212b`, `--ink: #f1f5f9`, `--muted: #94a3b8` (`7.72` / `7.19` / `6.32`)
- **Primary Monochrome CTA + Cool Cobalt Technical Signal:**
  - Light: `--accent-fill: #0f172a` (`--accent-contrast: #ffffff`, `17.8:1`), `--accent: #0969da`, `--accent-ink: #0550ae` (`7.80` / `6.56`)
  - Dark: `--accent-fill: #f1f5f9` (`--accent-contrast: #0b0d11`, `17.9:1`), `--accent: #58a6ff`, `--accent-ink: #79c0ff` (`8.43+`)
- **Semantic Severity Tokens (100% exclusive to threat & verification states; ALWAYS paired with text label + icon per WCAG 1.4.1):**
  - Light: `--sev-critical: #b91c1c`, `--sev-high: #9a3412`, `--sev-medium: #854d0e`, `--sev-low: #1d4ed8`, `--status-verified: #166534` (ALL `>= 5.8:1`)
  - Dark: `--sev-critical: #f87171`, `--sev-high: #fb923c`, `--sev-medium: #facc15`, `--sev-low: #60a5fa`, `--status-verified: #4ade80` (ALL `>= 5.5:1`)
- **Theme Switching:** Automatic OS `prefers-color-scheme: dark` paired with an explicit header Light/Dark toggle persisted in an allowlisted `sd_theme` cookie (`light` | `dark`) read during SSR for zero-FOUC, zero-inline-script Strict CSP compliance.

## 4. Bilingual Three-Role Typography (`th` / `en`)
1. **Display:** `Archivo` (700–800) for English; `Anuphan` (700) for Thai (modern neo-grotesque Thai without loops, built for high-clarity technical UI). Zero italic serif accents. **Never italicize, uppercase, or apply positive `letter-spacing` to Thai text.**
2. **Reading / UI:** `Anuphan` first for Thai (`line-height: 1.65` enforced via Tailwind v4 `--text-*--line-height` tokens), `Manrope` for English.
3. **Mono Metadata (Data Only):** `IBM Plex Mono` (`font-variant-numeric: tabular-nums`, with `var(--font-thai)` / `Anuphan` fallback on `html[lang="th"]`) exclusively for Finding IDs, CVSS scores, SHA-256 digests, timestamps, TOTP codes, and source paths.

## 5. Motion & Interaction Rules (`emil-design-eng` + `animation-performance`)
- Actions performed 100+ times/day (keyboard navigation, filter toggles, table row focus): **0ms (no animation)**.
- All UI transitions `< 300ms`: press feedback `140ms` (`:active` `transform: scale(0.97)`), popovers `180ms`, modals `220ms`, easing `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`.
- Full `prefers-reduced-motion: reduce` support and themed native browser surfaces (`accent-color`, `caret-color`, `::selection`, `:focus-visible`, `:-webkit-autofill`, `scrollbar-color`).

## 6. Hard Anti-Slop & Worst-Case (`break-ui`) Checklist
- Zero emoji icons (one 24px Lucide SVG set with `aria-hidden`), zero purple/indigo AI gradients, zero cream/terracotta Wave-2 AI slop, zero glow/blob/aurora decoration.
- Every flex/grid text container uses `min-width: 0`, long identifiers/emails use `overflow-wrap: anywhere`, fixed avatars/badges/actions use `flex-shrink: 0`, initials use `Intl.Segmenter`, counts use `Intl.PluralRules`.
- Automated gates: `tests/unit/tokens-contrast.test.ts`, `tests/unit/copy-lint.test.ts`, `@axe-core/playwright` (Desktop + 320px Mobile + Light & Dark), and `break-ui` overflow verification across `320 / 390 / 780 / 1100 / 1440px` and `200%` zoom.
