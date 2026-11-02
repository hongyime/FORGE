# Todo 38 - Accessibility + Visual QA gate

Build: `NEXT_PUBLIC_MOCK=1 npm run build:static` (mock harness), served at http://127.0.0.1:4173
Pages: `/dashboard`, `/function/tasks`, `/function/tasks/detail?tab=progress`, `/system/settings`, `/system/llm`, `/system/mcp`, `/system/skills`
Viewports: 1440x900 and 390x844. Themes: light + dark. Preset: tangerine. Auth: `forge_token=mock-demo`.

## Capture inventory (28 page shots + 4 flow shots)
`<page>-1440-light.png`, `<page>-390-light.png`, `<page>-1440-dark.png`, `<page>-390-dark.png` for every page above.
Additional evidence: `focus-add-mcp.png`, `focus-mcp-card.png`, `keyboard-mcp-success-toast.png`, `keyboard-mcp-error-toast-dark.png`, `keyboard-skills-visibility-toast.png`.
All captures were produced after the final source edit. Dimensions verified 1440x900 / 390x844.

## Automated evidence
- Contrast: `contrast.txt` - 0 WCAG AA text violations across all 7 pages in both themes (canvas-resolved sRGB).
- Keyboard transcript: `../38-visualqa-neg.txt` - both core flows PASS, no traps, Esc returns focus.
- Toast severity: success green `rgb(236,253,243)/rgb(0,138,46)`, error dark red `rgb(45,6,7)/rgb(255,158,161)`.

## Checklist (per item)
| Item | Verdict | Evidence / note |
|---|---|---|
| A1 content anchored | PASS | all pages, 1440/390 |
| A2 full-bleed backgrounds | PASS | shell/sidebar/cards |
| A3 symmetric margins, measure | PASS | cards/columns at both widths |
| A4 phone safe areas | N/A | web console in mobile viewport, no native safe-area chrome |
| A5 overlay scrollbars | PASS | no reserved gutter at 390 |
| A6 one scroll owner | PASS | sidebar nav + main; table wrapper is the only horizontal owner |
| A7 shared edges / spacing | PASS | token spacing unchanged |
| A8 grouping | PASS | page headers, card groups |
| A9 no horizontal page scroll | PASS | tasks table scrolls inside its wrapper; page itself does not |
| A10 continuation cue | PASS | scrollbars/fades on activity/token panels |
| A11 mac window minimum | N/A | not a mac desktop app |
| A12 layout contract | PASS | existing Next/shadcn layout retained; no layout changes |
| B1 one primary action | PASS | Add MCP / Add / Save / New task |
| B2 destructive not default | PASS | delete uses outline/destructive, confirm dialogs keep Cancel |
| B3 plain titles | PASS | Dashboard, Tasks, MCP, LLM, Skills, System Settings |
| B4 priority order | PASS | page title -> content -> secondary |
| B5 accent restraint | PASS | tangerine accent on primary controls only |
| B6 type hierarchy | PASS | Geist + text-2xs scale preserved |
| B7 matches brief | PASS | no new screens; touched surfaces keep their briefs |
| C1 body sizes | PASS | >= text-xs/label sizes; no new smaller text |
| C2 no raw machine text | PASS | existing labels/i18n only |
| C3 labels/capitalization | PASS | unchanged |
| C4 truncation/wrapping | PASS | truncation used in cards/tables; no clipping at 390 |
| C5 CJK line breaks | N/A | UI copy is English in this branch |
| C6 empty/error states | PASS | Progress empty state, MCP error alert, skills empty states |
| C7 labelled fields | PASS | MCP Name/Command/Args/Env all labelled |
| C8 selectable labels | PASS | native text |
| D1 touch targets | PASS | shadcn control sizes at 390; switch/checkbox hit area extended |
| D2 phone tab bar | N/A | no bottom tab bar in this console |
| D3 toolbar groups | PASS | header actions unchanged, labelled |
| D4 adjacent hit areas | PASS | shadcn button group spacing |
| E1 light/dark render | PASS | both themes captured; no light-only assets |
| E2 WCAG AA contrast | PASS | automated audit 0 violations (contrast.txt) |
| E3 not colour-only | PASS | status badges carry text; focus ring visible |
| E4 one meaning per colour | PASS | status tones unchanged in meaning |
| E5 translucent surfaces | PASS | popovers/sheets use opaque popover bg |
| E6 follows system | PASS | existing light/dark/system control |
| F1 one icon set | PASS | Lucide only |
| F2 token spacing/radii | PASS | unchanged shadcn tokens |
| F3 shared component consistency | PASS | fixes applied in shared primitives (button/switch/tabs/sheet/sonner/sidebar) |
| F4 brand elements | PASS | FORGE mark unchanged |
| F5 focus/active state | PASS | visible focus ring on button/switch/checkbox/tabs/cards; no accent side stripes added |
| F6 standard glyphs | PASS | unchanged |
| F7 system shapes | PASS | sheets/dialogs/alerts unchanged |
| G1 motion has cause | PASS | hover/entrance only; no new motion |
| G2 identity/exit | PASS | sheet slide/fade preserved |
| G3 interruptible | PASS | no gating animations |
| G4 reduced motion | PASS | existing CSS transitions; no new positional animation |
| G5 press/loading feedback | PASS | switches/checkboxes update; spinners only on long actions |
| G6 no post-load shift | PASS | no new dynamic insert above content |
| G7 no flashing | PASS | none |
| H1 empty/loading/error | PASS | Progress empty, loading spinner, error alert + retry; skills/mcp empty states |
| H2 loading feedback | PASS | spinner after async wait; no frozen indicator |
| H3 failure near object | PASS | MCP/LLM/skills inline alerts; toasts for cross-page outcomes |
| H4 alert structure | PASS | archive/delete dialogs keep title/description/Cancel |
| H5 control states | PASS | hover/pressed/focus/disabled present in shadcn primitives |
| H6 one sheet, visible exit | PASS | single sheet; X + Esc; focus returns to trigger (fixed in sheet.tsx) |
| H7 cancellable long ops | PASS | existing refresh/retry controls |
| H8 consent in context | N/A | no permission prompts on these pages |
| H9 sign-in | N/A | beyond this gate |
| H10 search | PASS | command palette/search unchanged |
| H11 settings labels | PASS | Switch labels state ON effect; no duplicated system settings |
| I1 focus ring/order/trap | PASS | visible ring verified (focus-add-mcp.png, focus-mcp-card.png); Esc closes and returns focus; no trap |
| I2 Esc/Enter/shortcuts | PASS | Esc closes sheet; Enter activates; Cmd-J search unchanged |
| I3 a11y tree names | PASS | icon-only buttons/switch/checkbox/graph reload now named; sheets keep titles |
| I4 gesture alternative | N/A | no gesture-only actions |
| I5 media controls | N/A | no autoplay media |
| J1 mac chrome | N/A | web console |
| J2 phone specifics | N/A | not a native phone app; measured at 390 viewport only |

## Findings
### Fixed in this todo
- MCP server cards are now `role=button`, tabbable, Enter/Space opens the editor, with a shared visible focus ring.
- Add MCP card and dashboard/task custom buttons get the shared `forge-focus-ring`.
- MCP enable switch / delete already had aria-labels; skills tree icon actions gained aria-labels; LLM model refresh and IOC graph reload gained aria-labels; layout preferences trigger gained an aria-label.
- Sheets now return focus to the element that opened them (Esc/close), fixing focus falling to `body`.
- `richColors` + app-resolved theme make success/error toasts distinct in light and dark (call sites unchanged).
- Contrast: stronger muted/destructive/primary-foreground tangerine values, status tone -700/-300, tab labels and sidebar group labels; automated audit is clean.

### Pre-existing / out of scope
- Skills tree row actions (new file/folder/delete) are `display:none` until hover; not keyboard reachable. Names added, but making hover-only actions tabbable is a separate UX change.
- Dashboard token chart renders "No data" with the mock fixture (fixture gap, not layout).
- Browser console still logs missing `llmGuide.provider.kiroCli.*` i18n keys (pre-existing).
- `/function/tasks` table scrolls horizontally inside its own container at 1440; page itself does not scroll horizontally.
- Progress tab screenshots show the empty ladder state because the mock activity fixture has no phase rows; populated ladder rendering is covered by `.omo/qa/36-progress.png` and `progress-tab.test.tsx`.
