# Application Atlas UI/UX Overhaul Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform Application Atlas into a fast, cohesive, autocompleting, low-click UI across all workspaces (`Explore`, `Map`, `Agents`, `Protocols`, `Cases`, `Endpoints`, `Move groups`, and `Shell`).

**Architecture:** Preserve all existing Splunk URL contracts, search/security invariants, and accessible labels while introducing a global `⌘K` Quick Jump palette in `Shell`, upgrading high-frequency text inputs to `SuggestCombobox`, collapsing secondary tools/rules into progressive-disclosure popovers, and unifying button/form/time-preset styling across every workspace using existing Splunk theme tokens (`--adm-*`).

**Tech Stack:** React 18, TypeScript, Vite, `@splunk/react-ui`, `@splunk/themes`, `lucide-react`, Vitest, Playwright.

**Spec:** Grounded in `docs/UX_REVIEW_2026-11.md`, `docs/superpowers/specs/2026-11-27-protocol-lenses-ux.md`, and the 2026-12-11 visual + code audit.

## Global Constraints

- **No new runtime dependencies**: Use existing React, `lucide-react`, `@splunk/react-ui`, and `SuggestCombobox` primitives only.
- **Splunk theme tokens only**: All new/updated styles use `--adm-*` CSS custom properties and work in both `light` and `dark` themes.
- **Layout budgets**: Zero horizontal overflow at `1280×800` and `1440×900`; Map canvas starts `≤ 125 px` from the top at `1280×800` (single-row toolbar); Explore catalog starts `≤ 150 px`; Agents topology starts `≤ 220 px`.
- **Accessibility**: WCAG 2.2 AA, full keyboard navigation (`⌘K`, `Esc`, arrow keys, `Tab` focus containment in dialogs/popovers), minimum 24 px interactive target size.
- **Backward-compatible contracts**: Keep existing `data-testid`s (`map-agent-dependency-link`, `agents-page`, `protocol-header`, etc.), URL query parameters, and accessible labels relied upon by `tests/browser/*.spec.ts` and `frontend/src/**/*.test.tsx`.
- **Security**: Never construct unsafe hrefs or bypass `isSafeIdentifier` / `pageURL` / `validatedBuild*` guards.
- **No git commits or pushes without explicit user authorization** (per `AGENTS.md`).

## Review Focus

1. **Keyboard conflict in `⌘K` / `/` Quick Jump**: Pressing `/` while focused inside an `<input>`, `<textarea>`, `<select>`, or `[contenteditable]` must never hijack typing; only `⌘K` / `Ctrl+K` (or `/` when focus is outside form controls) opens the palette, and `Esc` returns focus to the triggering element.
2. **Omnibox dual-mode ambiguity on Explore (`ApplicationsPage`)**: Typing a partial service name (e.g., `front`) must filter the catalog table without displaying the *"Enter an exact IP, EPG or attached-device value."* error; pressing `Enter` on a highlighted service suggestion opens or focuses that service instead of failing Find validation.
3. **1-click Map Quick Scope fallback**: When `useScopeOptions` fails, returns zero rows, or the user needs a manual/unlisted scope, the 4-field cascading `ScopeBar` must remain reachable and editable without dead-ending.
4. **Cases window isolation**: Clicking `Change window` on `CasesPage` must unmount the active `JourneyLazyEvidence` session cleanly before allowing a new UTC window to be submitted, and preset buttons must emit strictly valid `YYYY-MM-DDTHH:MM:SSZ` strings passing `validCasesWindow`.
5. **Agents URL parameter preservation**: Hiding `Earliest`/`Latest` behind `Custom` and `OTel index`/`AO index` behind `Advanced` must still hydrate and preserve `ag_earliest`, `ag_latest`, `ag_index`, and `ag_ao_index` when deep-linked from Map or shared URLs.

---

### Task 1: Shared Control Styling & Global Quick Jump (`⌘K`) in `Shell`

**Files:**
- Create: `frontend/src/app/QuickJump.tsx`
- Create: `frontend/src/app/QuickJump.test.tsx`
- Modify: `frontend/src/app/Shell.tsx:160-205`
- Modify: `frontend/src/styles.css`

**Interfaces:**
- Consumes: `pageURL`, `isSafeIdentifier` from `./urlState`; `PROTOCOL_LENSES` from `../protocols/registry`; `protocolLink` from `../protocols/inputs`.
- Produces:
  - `export interface QuickJumpItem { id: string; label: string; group: "Pages" | "Protocols" | "Actions"; subtitle?: string; href: string; keywords?: string }`
  - `export function buildQuickJumpItems(search: string): QuickJumpItem[]`
  - `export function filterQuickJumpItems(items: readonly QuickJumpItem[], query: string): QuickJumpItem[]`
  - `export function QuickJump({ search }: { search: string }): JSX.Element`

- [ ] **Step 1: Write failing unit tests in `frontend/src/app/QuickJump.test.tsx`**

```tsx
import { describe, expect, it } from "vitest";
import { buildQuickJumpItems, filterQuickJumpItems } from "./QuickJump";

describe("QuickJump", () => {
  it("builds navigation items for pages and all protocol lenses", () => {
    const items = buildQuickJumpItems("?mode=demo");
    expect(items.some((i) => i.label === "Map" && i.href.includes("mode=demo"))).toBe(true);
    expect(items.some((i) => i.group === "Protocols" && i.label.includes("DNS"))).toBe(true);
    expect(items.some((i) => i.group === "Protocols" && i.label.includes("Multicast"))).toBe(true);
  });

  it("filters items by label, subtitle, or keywords case-insensitively", () => {
    const items = buildQuickJumpItems("");
    const matches = filterQuickJumpItems(items, "bgp");
    expect(matches.length).toBeGreaterThan(0);
    expect(matches.some((i) => i.label.includes("Routing") || i.label.includes("EVPN"))).toBe(true);
  });

  it("offers direct Device and Endpoint jump actions for valid IP/host queries", () => {
    const items = buildQuickJumpItems("?mode=live");
    const matches = filterQuickJumpItems(items, "10.42.0.15");
    expect(matches.some((i) => i.group === "Actions" && i.href.includes("device"))).toBe(true);
    expect(matches.some((i) => i.group === "Actions" && i.href.includes("endpoints"))).toBe(true);
  });
});
```

- [ ] **Step 2: Run unit test to verify it fails**

Run: `npx vitest run frontend/src/app/QuickJump.test.tsx`
Expected: FAIL (`Cannot find module './QuickJump'`).

- [ ] **Step 3: Implement `frontend/src/app/QuickJump.tsx`**

Implement `buildQuickJumpItems(search)`, `filterQuickJumpItems(items, query)`, and `QuickJump({ search })`:
- Renders a compact nav button (`Jump… ⌘K`, `aria-label="Quick jump"`, `aria-keyshortcuts="Meta+K Control+K /"`).
- Global `keydown` listener opens the modal on `(e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k"`, or `/` when `document.activeElement` is NOT an `INPUT`, `TEXTAREA`, `SELECT`, or `isContentEditable`.
- Modal supports `ArrowDown`/`ArrowUp` selection, `Enter` to navigate via `location.assign(item.href)`, `Escape` to close and restore focus to the trigger button.
- When `query.trim()` passes `isSafeIdentifier`, appends dynamic `"Actions"` items: `Open device "<query>"` → `pageURL("device", ...)` and (for IPv4/IPv6) `Investigate endpoint "<query>"` → `pageURL("endpoints", ...)`.

- [ ] **Step 4: Mount `<QuickJump search={search} />` in `frontend/src/app/Shell.tsx` and unify base `.atlas` button/link styles in `frontend/src/styles.css`**

- Insert `<QuickJump search={search} />` in `.atlas-nav` right before `.atlas-nav-spacer` (or right before Health).
- In `frontend/src/styles.css`, style `.atlas-quickjump-*` (light & dark via `--adm-*`) and ensure `.atlas button.link`, `.atlas .atlas-btn-primary`, and `.atlas .atlas-btn-secondary` render cleanly with zero raw browser button borders.

- [ ] **Step 5: Run tests & lint**

Run: `npx vitest run frontend/src/app/QuickJump.test.tsx`
Expected: PASS.

---

### Task 2: Explore (`ApplicationsPage`) — Autocompleting Omnibox, 1-Click Rows, Collapsible Tools

**Files:**
- Modify: `frontend/src/pages/ApplicationsPage.tsx`
- Create: `frontend/src/pages/ApplicationsPage.test.tsx`
- Modify: `frontend/src/styles.css`

**Interfaces:**
- Consumes: `SuggestCombobox`, `filterSuggestOptions`, `type SuggestOption` from `../SuggestCombobox`.
- Produces:
  - `export function buildCatalogSuggestions(rows: readonly CatalogRow[], capturedQueries: readonly string[]): SuggestOption[]`

- [ ] **Step 1: Write failing unit tests in `frontend/src/pages/ApplicationsPage.test.tsx`**

```tsx
import { describe, expect, it } from "vitest";
import { buildCatalogSuggestions } from "./ApplicationsPage";

describe("buildCatalogSuggestions", () => {
  it("merges catalog services and captured queries without duplicates", () => {
    const options = buildCatalogSuggestions(
      [
        {
          _key: "1",
          service: "frontend",
          environment: "prod",
          cluster: "eks-1",
          namespace: "shop",
          pods: 2,
          peers: 4,
          conversations_1h: 10,
          blocked_1h: 0,
          unknown_peers_1h: 0,
        },
      ],
      ["10.42.0.15", "frontend"],
    );
    expect(options.find((o) => o.value === "frontend")?.label).toContain("prod");
    expect(options.some((o) => o.value === "10.42.0.15")).toBe(true);
    expect(options.filter((o) => o.value === "frontend")).toHaveLength(1);
  });
});
```

- [ ] **Step 2: Run unit test to verify it fails**

Run: `npx vitest run frontend/src/pages/ApplicationsPage.test.tsx`
Expected: FAIL (`buildCatalogSuggestions` not exported).

- [ ] **Step 3: Upgrade `ApplicationsPage.tsx` omnibox, tool popovers, and table rows**

- Replace the `@splunk/react-ui/Text` omnibox with `SuggestCombobox` (`id="atlas-find-value"`, `aria-label="Find an address, EPG, or device"` preserved for existing tests), fed by `filterSuggestOptions(buildCatalogSuggestions(sorted, capturedQueries), findValue)`.
- Suppress the `findValidation` helper text whenever `textMatches.length > 0` (the user is actively filtering the catalog by service/scope name, not typing a broken IP).
- Move `TracePathForm` and `DeviceLookup` into compact toggle buttons (`Trace path`, `Device`) on the omnibox row that open inline popovers when clicked (automatically open if `traceRequest` is present in the URL).
- Pass catalog-derived suggestions to `DeviceLookup` and `TracePathForm` so neither starts with an empty combobox.
- In the catalog table Service cell, make the service name clickable to open the map (retaining the accessible `Open map for <service>` button) and place `Ownership` inline as a styled `.link` button instead of a stacked bordered button.

- [ ] **Step 4: Run unit tests**

Run: `npx vitest run frontend/src/pages/ApplicationsPage.test.tsx`
Expected: PASS.

---

### Task 3: Map — 1-Click Searchable Quick Scope & Single-Row 1280px Toolbar

**Files:**
- Modify: `frontend/src/map/ScopeBar.tsx`
- Create: `frontend/src/map/ScopeBar.test.tsx`
- Modify: `frontend/src/pages/MapPage.tsx`
- Modify: `frontend/src/styles.css`

**Interfaces:**
- Consumes: `SuggestCombobox`, `filterSuggestOptions` from `../SuggestCombobox`; `useScopeOptions` from `../data/useScopeOptions`.
- Produces:
  - `export function quickScopeOptions(rows: readonly GraphArgs[]): SuggestOption[]`
  - `export function resolveQuickScope(rows: readonly GraphArgs[], selectedValue: string): GraphArgs | undefined`
  - Optional prop on `ScopeBar`: `onQuickSelect?: (args: GraphArgs) => void`

- [ ] **Step 1: Write failing unit tests in `frontend/src/map/ScopeBar.test.tsx`**

```tsx
import { describe, expect, it } from "vitest";
import { quickScopeOptions, resolveQuickScope } from "./ScopeBar";

describe("Quick scope helpers", () => {
  const rows = [
    { service: "frontend", environment: "prod", cluster: "eks-1", namespace: "shop" },
    { service: "checkout", environment: "prod", cluster: "eks-1", namespace: "shop" },
  ];

  it("formats searchable quick-scope options with service and scope tuple", () => {
    const opts = quickScopeOptions(rows);
    expect(opts).toHaveLength(2);
    expect(opts[0].value).toContain("frontend");
    expect(opts[0].label).toContain("prod · eks-1 · shop");
  });

  it("resolves a selected option back to its full GraphArgs tuple", () => {
    const opts = quickScopeOptions(rows);
    expect(resolveQuickScope(rows, opts[1].value)).toEqual(rows[1]);
    expect(resolveQuickScope(rows, "missing")).toBeUndefined();
  });
});
```

- [ ] **Step 2: Run unit test to verify it fails**

Run: `npx vitest run frontend/src/map/ScopeBar.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement Quick Scope in `ScopeBar.tsx` and declutter `MapPage.tsx` header/toolbar**

- In `ScopeBar.tsx`: When `!demoArgs && options.rows.length > 0`, render a top **"Quick select application"** `SuggestCombobox` above the 4 cascading `ComboBox` fields. Selecting an option calls `onChange(tuple)` and `onQuickSelect?.(tuple)`. Keep the 4 cascading fields intact underneath so manual entry and existing `ScopeBar` tests continue working seamlessly.
- In `MapPage.tsx`:
  - Add `"trace"` to the `Panel` union.
  - Replace the inline `<TracePathForm compact ... />` inside `.toolbar-tools` with a compact `secondary-button` (`Trace` with active state when `traceRequest` is set) that toggles `panel === "trace"` and renders `<TracePathForm>` inside `.popover.trace-popover`.
  - Change the `Agent dependencies` link (`data-testid="map-agent-dependency-link"`) from `className="primary-button"` to `className="secondary-button"`.
  - Wire `onQuickSelect` on `ScopeBar` in live mode so selecting a known application sets `args` and closes the scope popover cleanly (ready for 1-click build or immediate refresh).

- [ ] **Step 4: Run unit tests**

Run: `npx vitest run frontend/src/map/ScopeBar.test.tsx`
Expected: PASS.

---

### Task 4: Agents Workspace — Compact Header, Progressive Disclosure, Autocomplete, & Shared Styling

**Files:**
- Modify: `frontend/src/agents/AgentsPage.tsx`
- Modify: `frontend/src/agents/InspectorDrawer.tsx`
- Modify: `frontend/src/agents/agents.css`
- Modify: `frontend/src/agents/AgentsPage.test.tsx`

**Interfaces:**
- Consumes: `SuggestCombobox`, `filterSuggestOptions` from `../SuggestCombobox`.
- Produces: Cleanly styled, autocompleting Agents toolbar and inspector drawer preserving all `ag_*` URL params and `data-testid="agents-*"` selectors.

- [ ] **Step 1: Add failing test in `frontend/src/agents/AgentsPage.test.tsx`**

Add tests asserting:
- When preset is `-15m` (non-custom), raw `Earliest` / `Latest` text inputs are not rendered by default, and appear when switching preset to `custom`.
- In live mode, `OTel index` and `AO index` live inside a collapsed `Advanced` disclosure while still preserving initial `ag_index` / `ag_ao_index` query params.

- [ ] **Step 2: Run unit test to verify it fails**

Run: `npx vitest run frontend/src/agents/AgentsPage.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Refactor `AgentsPage.tsx`, `InspectorDrawer.tsx`, and `agents.css`**

- Render `Earliest` and `Latest` inputs only when `preset === "custom"`.
- Upgrade `Agent / service` input to `SuggestCombobox` populated with distinct `agentName` and `service` values from `activeFleet` and `activeGraph.nodes`.
- Wrap `OTel index` and `AO index` in a compact `<details className="agents-advanced">` disclosure (`summary`: `Indexes`).
- Compact vertical spacing in `agents.css` (inline verdict + controls, tighter KPI strip, inline layer toggles) so `.agents-workspace` starts `≤ 220 px` from the top.
- In `InspectorDrawer.tsx` & `agents.css`, style the `Close` button with shared secondary button tokens, render `<dl>` as a compact 2-column grid, and format large token counts (e.g., `19,032`).

- [ ] **Step 4: Run unit tests**

Run: `npx vitest run frontend/src/agents/AgentsPage.test.tsx`
Expected: PASS.

---

### Task 5: Protocols Hub — Quick Search Filter, Unconfigured Toggle, & Actionable Setup Link

**Files:**
- Modify: `frontend/src/protocols/ProtocolsPage.tsx`
- Modify: `frontend/src/protocols/protocols.css`
- Modify: `frontend/src/protocols/ProtocolsPage.test.tsx`

**Interfaces:**
- Consumes: `pageURL("setup")` from `../app/urlState`.
- Produces: Real-time client-side lens filtering and collapsible unconfigured lens group on the Protocols Hub.

- [ ] **Step 1: Add failing test in `frontend/src/protocols/ProtocolsPage.test.tsx`**

Add tests asserting:
- Filtering the hub by `"dns"` shows `DNS Operations` and hides non-matching cards.
- When `configuredCount === 0`, the verdict includes an actual link (`href` pointing to `setup`) to configure profiles.
- When `configuredCount > 0` and some lenses are `Not covered`, a `Show unconfigured (N)` toggle hides unconfigured lenses until expanded or searched.

- [ ] **Step 2: Run unit test to verify it fails**

Run: `npx vitest run frontend/src/protocols/ProtocolsPage.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Implement hub search, unconfigured toggle, and Setup link in `ProtocolsPage.tsx` & `protocols.css`**

- Add a compact `<input type="search" aria-label="Filter protocol lenses" placeholder="Filter lenses…" />` in `.pl-header-controls`.
- Filter `sortedLenses` (and the Multicast card) against title + summary.
- When `configuredCount > 0 && !hubQuery.trim()`, split `sortedLenses` into active/configured lenses and `unconfiguredLenses` (`profiles === 0`), rendering `unconfiguredLenses` behind a `Show unconfigured (${unconfiguredLenses.length})` button.
- Render the unconfigured verdict with an inline `<a href={pageURL("setup")}>Admin → Setup</a>` link.

- [ ] **Step 4: Run unit tests**

Run: `npx vitest run frontend/src/protocols/ProtocolsPage.test.tsx`
Expected: PASS.

---

### Task 6: Cases — Quick UTC Presets, Editable Window, & Consistent Styling

**Files:**
- Modify: `frontend/src/pages/CasesPage.tsx`
- Modify: `frontend/src/pages/CasesPage.test.tsx`
- Modify: `frontend/src/styles.css`

**Interfaces:**
- Produces:
  - `export function utcPresetWindow(minutes: number, nowMs?: number): { start: string; end: string }`

- [ ] **Step 1: Add failing unit tests in `frontend/src/pages/CasesPage.test.tsx`**

```tsx
it("generates valid absolute UTC preset windows", () => {
  const w = utcPresetWindow(60, Date.UTC(2026, 0, 1, 1, 0, 0));
  expect(w).toEqual({
    start: "2026-01-01T00:00:00Z",
    end: "2026-01-01T01:00:00Z",
  });
  expect(validCasesWindow(w.start, w.end)).toBe(true);
});
```

- [ ] **Step 2: Run unit test to verify it fails**

Run: `npx vitest run frontend/src/pages/CasesPage.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Upgrade `CasesPage.tsx` and `.atlas-cases-window` styles**

- Add `utcPresetWindow(minutes, nowMs)` emitting exact `YYYY-MM-DDTHH:MM:SSZ` strings.
- Render preset pills (`Last 15m`, `Last 1h`, `Last 4h`, `Last 24h`) inside the `Case window` form that populate `start` and `end` in 1 click (disabled while a window is locked open).
- Keep the existing `Case window start (UTC)` and `Case window end (UTC)` labels and `validCasesWindow` check intact.
- When `window` is open, render a `Change window` secondary button alongside the status line that clears `window` cleanly (unmounting `JourneyLazyEvidence` so a new window can be chosen without refreshing the browser).
- Style the submit/preset/change buttons with shared Atlas button classes.

- [ ] **Step 4: Run unit tests**

Run: `npx vitest run frontend/src/pages/CasesPage.test.tsx`
Expected: PASS.

---

### Task 7: Endpoints & Move Groups — Aligned Grid, Window Presets, & Collapsible Rules

**Files:**
- Modify: `frontend/src/pages/EndpointsPage.tsx`
- Modify: `frontend/src/pages/EndpointsPage.test.tsx`
- Modify: `frontend/src/migration/MigrationPlannerPage.tsx`
- Modify: `frontend/src/migration/migration.css`
- Modify: `frontend/src/styles.css`

- [ ] **Step 1: Add failing test in `frontend/src/pages/EndpointsPage.test.tsx`**

Assert that `EndpointsPage` renders quick window preset buttons (`15m`, `1h`, `4h`, `24h`) while preserving `aria-label="Start time"`, `aria-label="End time"`, `aria-label="IP address"`, and `aria-label="Verified routing scope"`.

- [ ] **Step 2: Run unit test to verify it fails**

Run: `npx vitest run frontend/src/pages/EndpointsPage.test.tsx`
Expected: FAIL.

- [ ] **Step 3: Polish `EndpointsPage.tsx`, `MigrationPlannerPage.tsx`, and CSS**

- In `EndpointsPage.tsx`: Add compact window preset pills (`15m`, `1h`, `4h`, `24h`) that update `start`/`end` in 1 click; wrap `RoutingScopeSelect` in a consistent stacked field container so all 4 labels (`IP address`, `Verified routing scope`, `Start (local time)`, `End (local time)`) align on the exact same baseline, and style buttons with Atlas tokens.
- In `MigrationPlannerPage.tsx` & `migration.css`: Move the `Traversal rules` and `Shared-service rules` fieldsets inside a single `<details className="atlas-disclosure migration-rules-disclosure">` (collapsed by default) with a dynamic summary showing current key settings (e.g., `Rules (depth 2 · max group 200 · shared ports)`), keeping all rule inputs accessible when expanded and preserving all existing tests.

- [ ] **Step 4: Run unit tests**

Run: `npx vitest run frontend/src/pages/EndpointsPage.test.tsx frontend/src/migration/MigrationPlannerPage.test.tsx`
Expected: PASS.

---

### Task 8: Full Verification, Before/After Screenshot Audit, & UX Review Gate

**Files:**
- Verify only (no unrelated refactors).

- [ ] **Step 1: Run frontend lint, typecheck, and full Vitest suite**

Run: `npm run lint && npm test`
Expected: 0 lint/type/format errors, all Vitest tests PASS.

- [ ] **Step 2: Run Playwright browser tests for affected views**

Run: `npx playwright test tests/browser/app.spec.ts tests/browser/agents.spec.ts tests/browser/protocols.spec.ts tests/browser/cases.spec.ts tests/browser/suggest-combobox.spec.ts`
Expected: All PASS (if any test selector intentionally changed, update and justify explicitly).

- [ ] **Step 3: Capture post-overhaul screenshots & layout metrics at 1440×900 and 1280×800 (light & dark)**

Verify:
- `map-1280` toolbar is single-row (`toolbarHeight ≤ 40px`, `canvasTop ≤ 125px`).
- `explore-applications` catalog starts `≤ 150px` with zero unstyled buttons.
- `agents` workspace starts `≤ 220px`.
- `scrollWidth === clientWidth` on all views at `1280×800` and `1440×900`.
- Embed after-screenshots for the user to inspect side-by-side.
