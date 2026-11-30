# EyeZero UI Style Contract (`Viewfinder Rail`)

Repo-only design reference — **never inscribed on-chain**. All production UI lives in zero-dependency HTML/CSS/DOM inside [`ui/index.html`](./index.html).

## 1. Visual Direction (3 Non-Web References)
- **Braun / Dieter Rams instrumentation:** Restrained monochrome dark surfaces (`#0b0b0d` canvas, `#121216` panel, `#070709` recessed wells), hairline dividers (`rgba(255,255,255,0.09)`), square `5px` hardware status LEDs with **zero** neon glow blur.
- **Camera viewfinder / optical reticle:** Crisp `10px` corner L-brackets (`.vf::before`, `.vf::after`) framing primary interactive modules; single cyan reticle highlight (`.vf.hi`) on the page's primary action console.
- **Swiss financial ledger typography:** Strict `tabular-nums` monospace (`--font-mono`) for every price, balance, block height, hash, and page index (`[01]`–`[07]`); clean system sans (`--font-sans`) for readable prose only.

## 2. Structural Primitives (Shadcn-Inspired, Zero Dependencies)
- **Shell:** Fixed `204px` left rail sidebar on desktop (`>960px`) with `i0 EYEZERO` mark -> live chain/mining + Xverse balance pod immediately below the logo -> `01 Trenches` through `07 Verify` nav links. Collapses to a compact topbar + scrollable horizontal nav on mobile (`<=960px`).
- **Locked Page Geometry:** Every page renders inside an identical centered stage (`width: 100%; max-width: 1180px; margin: 0 auto; padding: 24px 28px 56px;`) starting with an identical `56px` `.page-band` header and hairline bottom rule. Switching pages or switching tabs inside any pane must cause **`0px` horizontal shift**.
- **Equal-Height Alignment:** All multi-column grids (`.g3`, `.g2`, `.s70`, `.s62`, `.s58`, `.s-swap`) use `minmax(0, ...)` tracks on every column and `align-items: stretch`. Direct `.vf` children of those grids stretch to `height: 100%` (never set `height: 100%` on direct children of `.stage`).
- **Controls:**
  - **One primary CTA per view:** Solid `#f4f4f5` fill with `#09090b` ink (`.btn-pri`).
  - **Secondary actions:** Quiet hairline outline (`.btn-ghost`) or borderless text.
  - **Destructive / Stop actions:** Crisp red hairline outline (`.btn-pri.bad-f` / `.btn-danger`), never loud neon fills.
  - **Inputs:** Recessed `#070709` wells with subtle inner top shadow (`inset 0 1px 2px rgba(0,0,0,0.55)`).
  - **Technical controls:** Collapsed behind `<details class="disc">` disclosures by default (keys, 1-block Xverse mode, fee rate, 24/7 CLI, optional token links, slippage).

## 3. Color Tokens
| Token | Value | Usage |
|---|---|---|
| `--bg` | `#0b0b0d` + 16px dot matrix | Canvas ground |
| `--rail` | `#08080a` | Docked left sidebar & mobile bar |
| `--panel` | `#121216` | Viewfinder module surface |
| `--raised` | `#1b1b21` | Active nav / active tab surface |
| `--well` | `#070709` | Recessed inputs, code logs, status pod |
| `--line-1 / 2 / 3` | `0.09 / 0.16 / 0.28` white | Hairlines, controls, viewfinder brackets |
| `--ink-1 / 2 / 3` | `#f4f4f5 / #a1a1aa / #71717a` | Primary, secondary, muted text |
| `--cyan` | `#5ad8e6` | Primary reticle accent, active mining step, new launches |
| `--ok / --bad / --mag` | `#3ecf8e / #f2556b / #ed4abf` | Semantic deltas, verified proofs, pending batch heat only |

## 4. Banned List (Anti-Slop Rules)
- No neon `box-shadow` glows on status dots or buttons.
- No rounded pill-button rainbows (multiple saturated colored primary buttons competing on the same screen).
- No generic SaaS marketing hero blocks, oversized subtitles, or floating card-inside-card nesting.
- No `align-items: start` on side-by-side equal modules (cards in a row must align top and bottom).
- No `max-width` container without `width: 100%` (prevents content-driven horizontal jitter when tabs switch).
