# DESIGN.md — SentinelDesk Visual System Contract

## 1. Concept & Art Direction (`ui-ux-award` + `anti-ai-slop-ui`)
- **Concept Sentence:** *SentinelDesk is a vulnerability, findings, and remediation triage platform treated as a Swiss-grade forensic security instrument.*
- **Metaphor Vocabulary:** `ledger`, `seal`, `caliper`, `folio`, `chain`, `gate`.
- **Style Family:** Base **F8 (Data Instrument / Lab)** on Public Persuade surfaces blended with **F10 (Clean Product / App Utility)** on Operate/Admin surfaces, sharing one token file (`src/styles/tokens.css`).
- **Personality Quadrant (`refactoring-ui`):** **Formal + Reserved**. Trust is communicated through precision, hairlines, tabular alignment, and restraint — never purple gradients, neon glows, or floating glass cards.

## 2. Surface Modes (`impeccable`)
| Mode | Routes | Density | Rules |
|---|---|---|---|
| **Persuade** | `/[locale]` (Landing) | Sparse | Asymmetric editorial hero + real table component fed strictly by curated static demo fixtures + "One live thing" Defense-in-Depth Attack Trace Inspector. No hero 3-stat row, no fake logos/testimonials, no rotating scroll badge. |
| **Operate** | `/[locale]/app/*`, `/[locale]/admin/*`, `/[locale]/auth/*` | Moderate–Dense | Persistent sidebar, `4px–6px` border radius, `1px` borders, `tabular-nums`, explicit empty/loading/error states, zero hover-lift on data rows. |
| **Read** | `/[locale]/app/findings/[id]`, `/[locale]/credits` | Calm `65ch` | Single-column reading measure, clean ruled headers, minimal chrome. |

## 3. WCAG 2.2 AA-Verified Color System (`>= 4.5:1` on BOTH `--paper` and `--paper-2`)
- **Light Archival Surfaces:** `--paper: #f3f1ea`, `--surface: #faf9f5`, `--paper-2: #e8e5dc`, `--ink: #121311`, `--muted: #5a5952` (`6.22` / `5.58`)
- **Dark Obsidian Surfaces:** `--paper: #0d0e0d`, `--surface: #151715`, `--paper-2: #1d201d`, `--ink: #efede5`, `--muted: #9f9d94` (`7.11` / `6.05`)
- **Domain Signal (Security Seal Vermilion):**
  - Light: `--accent: #c93b1f`, `--accent-fill: #b33017` (`--accent-contrast: #faf9f5` text `5.95:1`), `--accent-ink: #962610` (`7.20` / `6.46`)
  - Dark: `--accent: #e85a3c`, `--accent-fill: #c93b1f` (`--accent-contrast: #faf9f5` text `4.83:1`), `--accent-ink: #f28068` (`7.43` / `6.32`)
- **Semantic Severity Tokens (WCAG 1.4.1 — ALWAYS paired with text label + icon, NEVER color-only):**
  - Light: `--sev-critical: #a61d24`, `--sev-high: #a33f0e`, `--sev-medium: #7d5406`, `--sev-low: #234d8c`, `--status-verified: #176644` (ALL `>= 5.0:1`)
  - Dark: `--sev-critical: #f0757c`, `--sev-high: #f0945e`, `--sev-medium: #e0b24c`, `--sev-low: #7cb2f5`, `--status-verified: #56c993` (ALL `>= 5.9:1`)

## 4. Bilingual Three-Role Typography (`th` / `en`)
1. **Display:** `Archivo` (700–800) + `Instrument Serif` (EN italic accent word only); Thai display uses `IBM Plex Sans Thai` (700). **Never italicize, uppercase, or apply positive `letter-spacing` to Thai text.**
2. **Reading / UI:** `IBM Plex Sans Thai` first, then `Manrope`. Body `line-height: 1.65` so stacked Thai vowels and tone marks never clip.
3. **Mono Metadata (Data Only):** `IBM Plex Mono` with `font-variant-numeric: tabular-nums` exclusively for Finding IDs, CVSS scores, SHA-256 digests, timestamps, TOTP codes, and request IDs.

## 5. Motion & Interaction Rules (`emil-design-eng` + `animation-performance`)
- Actions performed 100+ times/day (keyboard navigation, filter toggles, table row focus): **0ms (no animation)**.
- All UI transitions `< 300ms`: press feedback `140ms` (`:active` `transform: scale(0.97)`), popovers `180ms` (`scale(0.95) opacity: 0` with origin-aware `transform-origin`), modals `220ms`.
- Custom easing only: `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`. **Banned:** `transition: all`, `ease-in` on UI, `scale(0)`, animated `box-shadow`/layout/inherited CSS variables, bounce on toasts.
- Full `prefers-reduced-motion: reduce` support and themed native browser surfaces (`accent-color`, `caret-color`, `::selection`, `:focus-visible`, `:-webkit-autofill`, `scrollbar-color`).

## 6. Hard Anti-Slop & Worst-Case (`break-ui`) Checklist
- Zero emoji icons (one 24px Lucide SVG set with `aria-hidden`), zero purple/indigo AI gradients, zero glow/blob/aurora decoration.
- Every flex/grid text container uses `min-width: 0`, long identifiers/emails use `overflow-wrap: anywhere`, fixed avatars/badges/actions use `flex-shrink: 0`, initials use `Intl.Segmenter`, counts use `Intl.PluralRules`.
- Automated gates: `tests/unit/tokens-contrast.test.ts`, `tests/unit/copy-lint.test.ts`, `@axe-core/playwright`, and human-signed screenshots at `1440 / 1100 / 780 / 390 / 320px`, 200% zoom, and Dark Mode.
