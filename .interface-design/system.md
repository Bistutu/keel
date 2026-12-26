# Keel Design Engineering System

Permanent visual, motion, typography, and component craft specification for **Keel** (zero-dependency Linux server operations console, Vanilla HTML/CSS/JS, strict CSP, zero external fonts/CDNs, Light + Dark, EN + ZH, Desktop + Mobile).

Synthesized from `dammyjay93/interface-design`, `emilkowalski/skills`, `vercel-labs/web-interface-guidelines`, `jakubkrehel/skills`, `ibelick/skills`, and `pbakaus/impeccable` (Operate mode).

---

## 1. Direction & Depth Strategy

Keel is a **high-density Operate-mode operations console** modeled on Linear, Vercel, and Raycast. Operators use it dozens to hundreds of times per day to inspect telemetry, mutate system configs, review plans, and operate live Linux services.

### Committed Depth Model: Precision Hairline Borders + Tonal Surface Elevation
- **Primary structural separation:** Semi-transparent single-hue hairline borders (`1px solid var(--border)`) paired with whisper-quiet tonal surface steps (`L0` -> `L1` -> `L2` -> `L2.5` -> `L3`), NOT heavy Tailwind drop shadows or glassmorphism.
- **Light mode shadows:** Layered low-alpha neutral hairline shadows (`--shadow-card` is ultra-crisp; `--shadow-popover`, `--shadow-md`, `--shadow-lg` reserve depth strictly for floating layers: popovers, dropdowns, modals, drawers, toasts).
- **Dark mode edge lighting:** Drop shadows vanish on dark canvases. Dark surfaces use crisp hairline rings (`--border` / `--border-strong`) paired with top-edge specular inset lighting (`inset 0 1px 0 rgba(255, 255, 255, 0.04–0.07)`) on cards, overlays, and primary buttons.
- **Forced-colors safety:** Every container and control keeps a real `1px solid` border (`transparent` on ghost resting states) so Windows High Contrast / `forced-colors` mode draws crisp boundaries without layout shift.
- **Zero boot flash & zero theme smear:**
  - `tokens.css` mirrors dark tokens inside `@media (prefers-color-scheme: dark)` on `:root:not([data-theme="light"])` so OS dark-mode users never see a white FOUC before JS hydrates.
  - Switching Light <-> Dark adds `html.is-theme-switching` (`transition: none !important` across `*`, `*::before`, `*::after`), flips `data-theme`, flushes layout, and removes the class after two animation frames.

---

## 2. Color & Surface Ladder

### Single-Hue Cool Neutral Foundation
Every neutral surface, border, shadow, and text token shares ONE consistent cool Zinc/Slate temperature (zero mixing of warm gray borders on cool canvases or slate shadows on pure zinc text).

| Layer | Token | Light Hex | Dark Hex | Role |
|---|---|---|---|---|
| `L0` | `--bg` | `#f6f7f9` | `#090a0d` | App ground / page canvas (`<meta name="theme-color">`) |
| `L1` | `--surface` | `#ffffff` | `#12141a` | Primary cards, panels, sidebar, topbar |
| `L2` | `--surface-2` | `#f0f2f5` | `#191c24` | Subtle wells, table headers, row hover, card/modal footers |
| `L2.5` | `--surface-3` | `#e5e8ee` | `#232833` | Active inset tracks, elevated neutral chips, hover on L2 |
| `L3` | `--surface-elevated` | `#ffffff` | `#171a22` | Floating overlays (modals, drawers, popovers, toasts, command palette) |
| Control | `--control-bg` | `#ffffff` | `#14171e` | Dedicated input / select / textarea surface |
| Control Border | `--control-border` | `rgba(12,16,23,0.22)` | `rgba(228,234,245,0.17)` | Distinct higher-contrast border for interactive form controls |
| Hover Tint | `--surface-hover-tint` | `rgba(12,16,23,0.055)` | `rgba(228,234,245,0.075)` | Translucent hover fill so ghost/subtle controls never vanish on `--surface-2` |

### 4-Level Text Contrast Ramp (WCAG AA+ Verified)
Levels 1–3 exceed WCAG AA (`>= 4.5:1`) across **all** surfaces including `--surface-3` in both Light and Dark themes:

| Level | Token | Light | Min Contrast (Light) | Dark | Min Contrast (Dark) | Usage |
|---|---|---|---|---|---|---|
| 1 | `--text` | `#0c1017` | `15.5:1` (`19.1:1` on L1) | `#f1f3f7` | `13.3:1` (`16.6:1` on L1) | Primary headings, values, primary table cells |
| 2 | `--text-muted` | `#454d5b` | `6.9:1` (`8.5:1` on L1) | `#b2bac9` | `7.6:1` (`9.4:1` on L1) | Descriptions, secondary labels, nav items |
| 3 | `--text-subtle` | `#596272` | `5.0:1` (`6.2:1` on L1) | `#919bad` | `5.3:1` (`6.6:1` on L1) | Table headers, timestamps, diff line numbers, hints |
| 4 | `--text-faint` | `#7a8394` | `3.4:1` (UI/deco) | `#6c7588` | `3.7:1` (UI/deco) | Placeholders, disabled cues, slashes, chevrons |

### Brand Accent & Semantic Status Colors
- **Brand Accent (Crisp Teal):**
  - Light: `--accent: #0d6b64` (`6.36:1` with white CTA text), `--accent-text: #0b5c56` (`7.84:1` on white), `--accent-hover: #0a5650` (`8.54:1`).
  - Dark: `--accent: #14b8a6`, `--accent-text: #2dd4bf` (`9.89:1` on L1), `--accent-solid: #0c625b` (`7.21:1` with white CTA text).
  - Budget rule: accent stays <= ~10% of the viewport (single primary CTA, active nav/tab indicator, focus rings, links).
- **Semantic Status:** `--ok` (emerald), `--warn` (amber), `--danger` (crimson), `--info` (cobalt). Every status soft badge maintains `>= 4.98:1` contrast even on hovered `--surface-2` rows and pairs color with text or iconography (never color alone).

---

## 3. Typography & EN / ZH CJK Rules

### Zero-CDN System Stacks
- `--sans`: `system-ui, -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif`
- `--mono`: `ui-monospace, SFMono-Regular, "SF Mono", Menlo, Monaco, Consolas, "Liberation Mono", monospace` (strictly for code, paths, IPs, ports, hashes, logs, CLI commands, and chart readouts).

### Integer Scale (No Inverted Hierarchy, No Fractional Sizes)
| Token | Size | Weight | Line-Height | Role |
|---|---|---|---|---|
| `--fs-kpi` | `26px` | `600` | `1.1` | KPI primary numbers (`tabular-nums`) |
| `--fs-xl` | `20px` | `600` | `1.25` | `.page-title` (`<h1>`) |
| `--fs-lg` | `18px` | `600` | `1.3` | Auth / section headings |
| `--fs-md` | `15px` | `600` | `1.3` | `.card-title`, `.modal-title` |
| `--fs-base` | `14px` | `400` | `1.5` | Body prose, Command Palette input |
| `--fs-sm` | `13px` | `400` / `500` | `1.45` | Tables, buttons, inputs, nav items, dense UI |
| `--fs-xs` | `12px` | `500` / `600` | `1.35` | Table headers, labels, badges, metadata, hints |

### Mandatory Typographic Craft
- **Weights:** Strictly `400`, `500`, `600`, `700` (never fractional `650` or thin `< 400`).
- **Tabular figures:** `font-variant-numeric: tabular-nums` on `.num`, `.metric-val`, `.metric-foot`, `.badge`, `.deadman-bar`, `.chart-readout`, `.chart-legend`, `.chart-axis-text`, `#pty-dims`, `td.num`, `.nav-badge`, `.bell-badge`, `.diff-stats`, `.diff-ln`, `.log-ts`. Add `slashed-zero` on monospace tokens.
- **Wrapping:** `text-wrap: balance` on headings (`h1`–`h3`, `.page-title`, `.card-title`, `.modal-title`, `.empty-title`); `text-wrap: pretty` on subtitles, descriptions, hints, and `.inline-alert`.
- **CJK (`:lang(zh)`) Overrides:**
  - Reset `letter-spacing: 0` on all headings, KPI values, uppercase section labels (`.nav-group`, `.cmdk-group`, `.topo-kind`), and mobile table labels (negative tracking crowds Han strokes; uppercase tracking stretches Chinese text).
  - Increase line-height to `1.6` globally and `1.65` on descriptions/hints because CJK ideographs fill the full em-box without Latin ascender/descender breathing room.
  - Never set global `font-synthesis: none` so system CJK fonts synthesize crisp bold weights when needed.

---

## 4. Concentric Radius, 4px Grid & Control Alignment

### Concentric Border Radius Equation
`outerRadius = innerRadius + padding (+ borderWidth)` — parent and nested child **never** share identical radii.

| Token | Value | Application |
|---|---|---|
| `--radius-xs` | `4px` | Keyboard badges (`.kbd`), compact inner chips (`.chart-range-btn`) |
| `--radius-sm` | `6px` | Buttons, inputs, selects, menu items (`.overflow-item`), nav buttons, cmdk rows |
| `--radius` | `8px` | Segmented tracks (`.tabs`, `.seg-group`), toasts, inline alerts, code/diff shells |
| `--radius-lg` | `12px` | Modals (`.modal`), Spotlight palette (`.cmdk-dialog`), auth card |
| `--radius-pill` | `999px` | Status badges (`.badge`), nav/bell count pills, meter bars |

Verified concentric pairs:
- `.overflow-popover`: `10px` outer, `4px` pad -> `.overflow-item` `6px` (`6 + 4 = 10`)
- `.tabs` & `.seg-group`: `8px` outer, `3px` pad -> `.tab-btn` / `.seg-btn` `5px` (`5 + 3 = 8`)
- `.chart-range-group`: `7px` outer, `2px` pad + `1px` border -> `.chart-range-btn` `4px` (`4 + 2 + 1 = 7`)
- `.card`: `10px` outer, `1px` border -> flush `.card-head` / `.card-foot` `9px` (`10 - 1 = 9`)

### 4px Spacing Grid & Control Height Tokens
- Spacing tokens: `--space-1: 4px`, `--space-2: 8px`, `--space-3: 12px`, `--space-4: 16px`, `--space-5: 20px`, `--space-6: 24px`, `--space-8: 32px`.
- Control heights: `--ctrl-h-sm: 28px`, `--ctrl-h: 32px`, `--ctrl-h-lg: 36px`.
- Topbar (`--topbar-h: 48px`): every interactive control (`#btn-cmdk`, `#btn-notif`, `#btn-lang`, `#btn-theme`, `#btn-menu`) locks to exact `32px` height.
- Toolbars: standard `.btn` / `.input` / `.select` lock to `32px` (`--ctrl-h`); compact `.btn-sm` / `.toolbar-search` / `.toolbar-select` lock to `28px` (`--ctrl-h-sm`).
- Mobile (`<= 768px`): inputs/selects/textareas switch to `font-size: 16px` (prevents iOS Safari auto-zoom); interactive hit targets enforce `>= 40px` (`>= 44px` under `@media (pointer: coarse)`).

---

## 5. Motion Architecture, Curves & 0ms Frequency Gate

### Easing Curves (Zero `--ease-in` on UI Exits)
- `--ease-out`: `cubic-bezier(0.23, 1, 0.32, 1)` — primary snappy enter **and** exit curve (fast frame-1 response, authoritative settle; never `ease-in` on dismissal).
- `--ease-out-expo`: `cubic-bezier(0.16, 1, 0.3, 1)` — crisp arrival alternative.
- `--ease-in-out`: `cubic-bezier(0.77, 0, 0.175, 1)` — on-screen morphing / shimmer.
- `--ease-drawer`: `cubic-bezier(0.32, 0.72, 0, 1)` — desktop slide-over `.modal.drawer` & mobile `#sidebar` drawer.
- `--ease-toast`: `cubic-bezier(0.25, 0.1, 0.25, 1)` — toast queue settle.
- `--ease-spring-snappy`: critically damped `linear(...)` spring via `@supports (transition-timing-function: linear(0, 1))`, zero overshoot.

### Duration Budget & Surface Matrix
Tokens: `--dur-micro: 100ms`, `--dur-fast: 150ms`, `--dur-base: 220ms`, `--dur-slow: 300ms`.

| Interaction / Surface | Enter | Exit | Transform / Curve |
|---|---|---|---|
| **0ms Frequency Gate** (route switch, tab switch, sidebar collapse, `⌘K` open & arrow nav, table sort/filter, live polling ticks, theme toggle) | **`0ms`** | **`0ms`** | Instant, zero layout reflow, zero forced reflow |
| Hover (color/border/bg) | `100ms` | `100ms` | Gated strictly inside `@media (hover: hover) and (pointer: fine)` |
| Tactile `:active` press | `100ms` | `100ms` | `scale(0.975)` on `:not(:disabled):active` (`.pw-toggle` preserves `translateY(-50%) scale(0.95)`) |
| Popover / overflow / notif menu | `150ms` | `130ms` | Origin-anchored `scale(0.97) translateY(-4px)` + opacity, `--ease-out` |
| Modal dialog + backdrop | `200ms` | `140ms` | Centered `scale(0.97)` + opacity, `--ease-out`; `.is-closing` sets `pointer-events: none` |
| Slide-over drawer (`.modal.drawer`) | `260ms` | `160ms` | `translateX(100%)` <-> `0`, `--ease-drawer` enter / `--ease-out` exit |
| Mobile nav drawer (`#sidebar`) | `260ms` | `160ms` | `translateX(-100%)` <-> `0`, `--ease-drawer` enter / `--ease-out` exit |
| Toast notification | `240ms` | `150ms` | Same vertical axis `translateY` enter & exit, `--ease-toast` / `--ease-out` |

### Hard Motion & CSP Bans
1. **ZERO `transition: all`** anywhere in stylesheets.
2. **ZERO layout-property transitions:** never transition `width`, `height`, `max-height`, `grid-template-columns`, `padding`, `margin`, `top`, `left`, or `gap`.
3. **ZERO inline `style="..."`** in HTML/JS and **ZERO external `https?://` / `@import` URLs**.
4. **Scroll discipline:** `html { scrollbar-gutter: stable; -webkit-tap-highlight-color: transparent; }`, `@media (pointer: fine) { html { overscroll-behavior: none; } }`, and `overscroll-behavior: contain` on every internal scroll container (`.sidebar`, `.modal-body`, `.notif-popover`, `.cmdk-list`, `.diff-box`, `.diff-split`, `.log-view`, `.table-wrap`, `.code-block`).

### Reduced Motion (`prefers-reduced-motion: reduce`)
Gentler, never broken:
- Disables spatial `translate`/`scale` motion, hover/active transforms, and skeleton shimmer sweeps.
- Keeps subtle `100–120ms` opacity fades on overlays so state changes remain legible.
- Keeps `.boot-spinner` and `.btn-spinner` rotating gently (`1.4s linear infinite`) so active loading states never appear frozen.

---

## 6. Anti-AI-Slop Guardrails

- **Max 1 `.btn-primary` per viewport:** Secondary actions use default neutral `.btn` or `.btn-ghost`; filter/toggle bars use `.seg-group` / `.seg-btn` (never `btn-primary` walls).
- **Zero card-in-card-in-card nesting:** Flat 1-level containment; unbox chart grids or strip nested card shadows (`.card .chart-card` flattens automatically).
- **Zero redundant headers:** Topbar renders quiet breadcrumb context (`.topbar-crumb` + `.topbar-title`), while `.page-header h1.page-title` owns the single visible `<h1>` per view.
- **Zero static hover lifts:** Non-clickable `.metric`, `.chart-card`, and static `.app-card` never lift (`translateY`) on hover; only explicit `.is-clickable` interactive cards get crisp hairline border/surface hover.
- **Zero gimmick chrome:** No `.metric-val.is-ticking` color strobe, no infinite `.dot.pulse`, no `.doctor-strip` horizontal color-wash gradients, no `.toast` `border-left: 3px` bar, no `nowrap` `.badge` abused for prose warnings (use `.inline-alert`).

---

## 7. Component & CSS Class Inventory

| Category | Classes / Primitives |
|---|---|
| **Shell & Navigation** | `.shell`, `.shell.is-collapsed`, `body.has-mobile-drawer`, `.sidebar` (`.open`, `.is-closing`), `.sidebar-scrim` (`.open`, `.is-closing`), `.brand`, `.nav`, `.nav-group`, `.nav-btn` (`.active`), `.nav-badge` (collapses to status dot when `.is-collapsed`), `.sidebar-collapse-btn`, `.sidebar-foot`, `.topbar`, `.topbar-breadcrumb`, `.topbar-crumb`, `.topbar-sep` / `.topbar-crumb-sep`, `.topbar-title`, `.topbar-sub`, `.cmdk-trigger`, `.bell-wrap`, `.bell-btn`, `.bell-badge`, `.notif-popover`, `.notif-head`, `.notif-title`, `.notif-body`, `.conn-dot`, `.deadman-bar`, `.deadman-progress` |
| **Layout & Headers** | `.content`, `.page-header`, `.page-title`, `.page-subtitle`, `.page-actions`, `.action-group`, `.card`, `.card-head`, `.card-title`, `.card-sub`, `.card-body`, `.card-foot`, `.grid-4`, `.grid-3`, `.grid-2`, `.chart-grid-2`, `.toolbar`, `.toolbar-inline`, `.toolbar-search`, `.toolbar-select`, `.files-split` (`.is-open`), `.editor-split`, `.settings-form`, `.settings-grid`, `.settings-section`, `.settings-row` |
| **Buttons & Controls** | `.btn`, `.btn-primary`, `.btn-danger`, `.danger-soft-btn`, `.btn-danger-solid`, `.btn-ghost`, `.btn-subtle`, `.btn-sm`, `.btn-icon`, `.copy-btn`, `.btn-copy-ok`, `.chip`, `.seg-group`, `.seg-btn` (`.active`), `.overflow-wrap`, `.overflow-trigger`, `.overflow-popover` (`.is-up`, `.is-left`, `.is-closing`), `.overflow-item` (`.is-danger`), `.pw-wrap` / `.pw-toggle` |
| **Tabs** | `.tabs` (segmented), `.tabs-underline` (horizontal scroll `nowrap` across all viewports), `.tab-btn[data-text]` (bold-width locked via `::after`, active underline via `::before`) |
| **Data, Charts & Diff** | `.metric` (`.is-clickable`), `.metric-label`, `.metric-val`, `.metric-foot`, `.chart-card`, `.chart-head`, `.chart-title`, `.chart-readout`, `.chart-legend`, `.chart-swatch` (`.s2`, `.s3`, `.s4`), `.chart-frame` (`128px` / `.compact` `76px`), `.chart-svg`, `.chart-baseline`, `.chart-axis-x`, `.chart-empty-label`, `.chart-range-group`, `.chart-range-btn`, `.table-wrap`, `.responsive-table`, `th.is-sortable` / `.sort-btn` / `.sort-label` / `.sort-indicator`, `.null-val`, `.diff-shell` (`.is-wrap`), `.diff-toolbar`, `.diff-box`, `.diff-split` (`.is-wrap`), `.diff-split-cell` (`.diff-split-left`, `.diff-split-right`, `.hunk-span`, `.is-empty`), `.diff-ln`, `.diff-fold-btn` |
| **Alerts, Badges & Status** | `.inline-alert` (`.warn`, `.danger`, `.info`, `.ok`), `.badge` (hairline bordered; `.ok`, `.warn`, `.danger`, `.info`, `.accent`), `.doctor-strip` (`.is-ok`, `.is-warn`, `.is-danger`, `.is-expanded`, `[data-doctor-toggle].is-expanded`, `.doctor-strip-chevron`), `.dot`, `.meter-bar` |
| **Overlays & Feedback** | `.modal-backdrop` (`.is-drawer`, `.is-closing`), `.modal` (`.sm`, `.lg`, `.xl`, `.drawer`, `.cmdk-dialog`), `.modal-head`, `.modal-form`, `.modal-body`, `.modal-foot` (`.modal-foot-left`, `.modal-foot-right`), `.form-modal-error`, `.cmdk-search-bar`, `.cmdk-search-icon`, `.cmdk-input`, `.cmdk-loading`, `.cmdk-esc-hint`, `.cmdk-list`, `.cmdk-group`, `.cmdk-item` (`.is-active`), `.cmdk-enter`, `.cmdk-foot`, `.cmdk-hint`, `.toast` (`.ok`, `.warn`, `.error`, `.info`, `.is-leaving`), `.toast-icon`, `.toast-msg`, `.toast-close`, `.skel`, `.empty` |
| **Domain Views** | `.auth-shell` / `.auth-screen`, `.auth-card`, `.auth-err`, `.totp-disclosure` / `.totp-summary`, `.boot-offline-card`, `.app-grid`, `.app-card` (`.is-clickable`, `.app-card-head`, `.app-icon`, `.app-card-foot`, `.app-image`), `.stack-list`, `.stack-row`, `.probe-row`, `.topo-row`, `.topo-node`, `.topo-canvas`, `.term-xterm-wrap`, `.log-view`, `.qr-box` |
