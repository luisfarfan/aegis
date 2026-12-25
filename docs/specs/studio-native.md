# AEGIS Studio native: Rust, GPUI Kit and PRISM UI

Status: draft for implementation · 2026-12-09 · Base: 2.1.0 (`469b73d`)

Studio 2.1.0 is a Tauri 2 shell around a React/TypeScript webview. This change replaces it with a
native GPUI application built on PRISM UI 0.3 from crates.io. No WebView, JavaScript, Node.js or
Tauri remain in the shipped app. The core, gateway, MCP and CLI are not touched: Studio keeps
calling the same typed request (`aegis_core::owner_api::Req`) through the same dispatcher, in the
same two modes (ADR 0017, ADR 0019).

## 1. Audit of Studio 2.1.0

### 1.1 Shape

| Part | Size | Role |
|---|---|---|
| `studio/src-tauri` | 185 lines Rust + 365 lines tests | `api(req)`, `studio_mode`, `copy_secret`; mode detection; refuses `SecretValue{Copy}` and `ProfileRun` |
| `studio/src` | ~2,770 lines TS/TSX/CSS, 12 routes + onboarding | all presentation, plus a few client-side rules (see §1.4) |
| `studio/vite.config.ts` | test bridge | maps `Req` to `aegis --json …` for Playwright |
| Tests | 1 IPC test, 21 Playwright tests, 1 WebDriver run (Linux CI) | canary sweep of every page |

Business logic lives only in `aegis_core::owner_api::dispatch` and `owner_client`. Studio adds
none, and the native app must add none.

### 1.2 Functional inventory (parity checklist)

Every row is a parity item. `P-` ids are referenced by the parity tests (§6).

**Shell**

| Id | Capability |
|---|---|
| P-01 | Boot: `overview`; `initialized:false` → onboarding without sidebar |
| P-02 | Sidebar: Inventory (Overview, Search, Discovery, Projects, Secrets, Graph), Access (Agents, Policy, Providers), Safety (Security, Backup, Health) |
| P-03 | Deep links: `overview`, `search/<q>`, `projects/<id>`, `secrets/<ref>`, `secrets/var:<NAME>`, `graph/<node>`; aliases `sessions`→agents, `settings`→health; unknown → overview |
| P-04 | Global search (⌘K or `/`): ≥2 chars, 140 ms debounce, top 8 hits, ↑/↓/Enter/Esc, ⌘Enter → full results |
| P-05 | Notifications: success/error, max 3 visible |
| P-06 | Modal sheets and confirmations, danger tone, Escape closes topmost, focus restored |
| P-07 | Busy state: writes disable actions while in flight |
| P-08 | Owner mode: lazy login, re-login on expired session, Touch ID per step-up request through `aegis-presence` |

**Views**

| Id | View | Capability (Req) |
|---|---|---|
| P-10 | Overview | ledger (9 counts), last scan, "needs attention" links (findings_high, broken_refs, missing_requirements, duplicate_groups, pending_requests) |
| P-11 | Search | `search{query,kind}` with kind filter; table; open hit → secret / variable / project / provider / service |
| P-12 | Discovery | `roots`, `root_add`, `root_remove` (confirm); `scan` + `scan_progress` (phases, determinate bar while indexing, result card) |
| P-13 | Discovery | `findings` tabs open/accepted/false_positive/all; `finding_triage`; reopen; Import… for dotenv findings |
| P-14 | Import | `import_preview` (namespace/env guessed, debounced), per-key selection, `import` |
| P-15 | Projects | `projects` list; detail `project{project,environment}`; env filter; worktrees; requirements with status; files table |
| P-16 | Projects | `validate`; `bind` with ref suggestions (`search{kind:secret}`) |
| P-17 | Projects | `profile_preview` → `profile_approve{sha256}` bound to the reviewed snapshot |
| P-18 | Secrets | `secrets` list (aegis:// only), text filter; `shares`, `share`, `unshare` (confirm) |
| P-19 | Secrets | `link` (providers with read capability, external ids from `secrets{provider}`) |
| P-20 | Secrets | `secret_put` new secret / new version: 9 types, typed value or file (≤1 MiB), description |
| P-21 | Secret detail | `describe` facts; `impact` consumers, plaintext copies, brokered services |
| P-22 | Secret detail | versions; reveal any version (30 s, audited); copy current; `secret_rollback` (confirm) |
| P-23 | Secret detail | destinations: `destinations`, `dest_add`, `sync_plan`, `sync_apply` (+ overwrite conflicts, danger), `dest_remove` |
| P-24 | Secret detail | `secret_delete` (danger, `force` when consumers exist) |
| P-25 | Variable | `describe{NAME}`: occurrences, projects, distinct value groups, matching refs |
| P-26 | Graph | `graph{focus}`: 7 node kinds, 9 relations, confirmed/inferred, kind legend toggles (value hidden), hover highlights neighbours, focus on click, open secret, truncation notice |
| P-27 | Agents | `requests` pending: approve with TTL 15m/1h/8h/1d (confirm), deny; a secret an agent prepared opens Store value; recent decisions |
| P-28 | Agents | `sessions` + `session_revoke`; `profiles` + `profile_revoke`; `project_grants` + `project_disallow`, and `project_allow` from the project page or for every project; "Set up projects…" on Projects: folder, plan with a checkbox per project, one confirmation (ADR 0024) |
| P-29 | Policy | `policy` rules and provenance; apply from file |
| P-30 | Providers | `providers` with capabilities; check, refresh, refresh all, remove (confirm) |
| P-31 | Providers | add: typed forms for dotenv, sops, openbao, aws-ssm, aws-secrets-manager, github, cloudflare |
| P-32 | Providers | `leases`, `leases_revoke` |
| P-33 | Security | `security`: findings, duplicates, shared across environments, ref duplicates, conflicts, broken refs, unencrypted files |
| P-34 | Security | `audit` table; `audit_verify` chain banner |
| P-35 | Backup | `backup_create` into a chosen folder; `backup_verify`; recovery instructions |
| P-36 | Health | `doctor` checks; isolation card; mode (local/owner) |
| P-37 | Onboarding | `init{backend}` (keychain/file), roots, first scan |

**Capabilities the request lists that Studio 2.1.0 does not have**

The mission lists some capabilities that Studio does not offer today. The native app shows only what
AEGIS supports through `Req`:

- Machine identities (`aegis identity …`), devices (`aegis device …`), `env export` and backup
  *restore* are CLI-only. `Req` has no variant for them. Adding variants would be a core change,
  and this change excludes core changes. Studio shows them as read-only guidance pointing to the
  CLI command, the same way 2.1.0 handles restore. A core follow-up can add the variants.
- `secret_history`, `audit{action}`, `destinations{provider}`, `sync_plan{provider}`,
  `sync_apply{provider}`, `bind{worktree}` and `policy_apply_content` already exist in `Req`, and
  the native app uses them (audit filter, per-provider sync, worktree bind, policy apply in owner
  mode).

### 1.3 Security behaviour to preserve

- Mode detection unchanged (`AEGIS_OWNER_SOCKET` → owner; own initialized home → local; default
  owner socket → owner; else local).
- `SecretValue{Copy}` is never displayed. Copy goes through the same zeroizing path into
  `aegis_core::clipboard::copy` (concealed from history, cleared after 30 s, clamped to 1–300 s,
  only if still present).
- `ProfileRun` is refused in Studio (values belong to `aegis owner run`).
- Reveal: explicit, audited as `secret.reveal`, strict UTF-8, binary refused, hidden after 30 s or
  on close, navigation or Escape. The buffer is zeroized on hide.
- No session token or provider credential is ever displayed. `set_no_core_dumps()` at start.
- `require_human` refusals in agent environments come from the core and stay as they are.

### 1.4 Defects found during the audit (fixed in the native app)

| Defect in 2.1.0 | Native behaviour |
|---|---|
| Policy apply sends a path; in owner mode the custodian cannot read the owner's file | read the file in Studio (≤1 MiB, regular file), send `policy_apply_content` |
| No visible mode or owner-session indicator, no sign-out | status bar shows mode, session state and expiry; "End session" |
| Copy only of the current version | copy any version (`copy_secret` already takes one) |
| Graph says "first N nodes" but truncates at 800 edges | correct wording |
| Confirm closes even if the action failed | sheet stays open with the error |
| Overview requested twice on boot | once, cached |
| Search and graph focus not reflected in the route | route updated, history works |
| Lists have no sorting | virtualized tables sortable by column |

## 2. Architecture

```
studio/                       (new, own Cargo workspace, own toolchain 1.100.1)
  Cargo.toml                  workspace: aegis-studio-core, aegis-studio
  rust-toolchain.toml         1.100.1 (GPUI Kit 0.13 needs 1.100; the root keeps 1.99.1)
  crates/aegis-studio-core/   no GPUI: Backend trait, mode, request executor, value guards,
                              route parsing, view models. Unit-tested on stable.
  crates/aegis-studio/        GPUI + PRISM: shell, views, graph canvas, settings, packaging
studio-tauri/                 the 2.1.0 app, moved; removed in 2.2 once parity was checked
```

- **Dependencies:** `prism-ui = "0.3"` and `gpui-kit = "=0.13.0"` from crates.io, same backend
  feature, no git or path dependencies, no fork. `aegis-core` by path (same repository).
- **One executor, off the UI thread.** `aegis-studio-core::Backend` wraps `run(Req)` (local
  dispatch or `OwnerClient`). Views send typed requests through `cx.background_spawn`. Results come
  back as view-model updates. Nothing blocking runs on the UI thread, including Touch ID prompts.
- **No polling** except `scan_progress` while a scan runs (200 ms, as today), stopped when it ends.
  Settings changes and system appearance are PRISM events.
- **Values never live in view state.** A revealed value is a `Zeroizing<String>` held by a reveal
  entity with a 30 s timer. Render reads it each frame (GPUI text shaping copies glyph runs, not the
  buffer). It is dropped and zeroized on hide. Typed input for `secret_put` uses a masked Kit input;
  the buffer is taken, encoded and cleared on submit or cancel. File input reads through the native
  picker straight into `Zeroizing<Vec<u8>>`.
- **Settings:** `PrismSettings` (language, color mode Light/Dark/System, density, performance
  policy) persisted as TOML in the platform config directory. The file holds no vault data.

## 3. UX

- `AppShell` with a glass `Sidebar` (three sections, as today), a toolbar with route title and
  actions, and a status bar (mode, owner session, last scan, scan progress).
- Global search is the toolbar's main element. ⌘K opens a native-overlay command palette with
  search hits plus commands (navigate, scan, new secret, add provider, toggle theme).
- Tables: Kit `DataTable` (virtualized, sortable), with surfaces set to Translucent or Solid. No
  native glass on rows or cards (Balanced policy).
- The hierarchy project → environment → reference shows as a breadcrumb and badges. The secret
  detail is a split view: facts, consumers, versions, destinations.
- State is explicit: loading uses skeleton and shimmer, errors use Banner, sync and conflict use
  Badge tones, success uses toast. Motion uses PRISM `MotionRole` transitions and respects reduced
  motion.
- Settings page: visual language picker (PRISM's four languages), Light/Dark/System,
  PerformancePolicy, density, and diagnostics of realized materials.
- Graph: a GPUI canvas painted with PRISM tokens. Force layout runs incrementally on a background
  task and is bounded by the 800-edge limit. Added over 2.1.0: zoom, pan, drag a node, keyboard
  focus traversal.
- Any reusable visual missing from PRISM (e.g. a masked secret field with a countdown) is proposed
  upstream to PRISM and not built as a look-alike in AEGIS. If it cannot be released in time, the
  app composes existing PRISM components and the gap is recorded in
  `docs/specs/studio-native-upstream.md`.

## 4. Security

The threat model is unchanged. Gates, all automated:

1. **Surface:** the app constructs only `Req` variants from a fixed table. A test enumerates the
   variants it can send and fails on `ProfileRun` or `SecretValue{Copy}` outside the copy path.
2. **Canaries:** run the app on the synthetic lab vault, render every route and dump the GPUI
   element text of each window. No `AEGIS-CANARY-*` may appear except in the reveal test, and
   there it must disappear after hide and after 30 s. The same sweep runs over logs, the settings
   file, crash and diagnostic output, and screenshots (OCR-free: screenshots are taken only on the
   synthetic vault and the strings are checked from the element tree).
3. **Agent environment:** with `CLAUDECODE=1`, reveal, copy, import and share are refused (core).
4. **Clipboard:** concealed type and clearing are verified with the existing `aegis_core::clipboard`
   tests plus one app-level test.
5. **Memory:** reveal and put buffers are `Zeroizing`. No `Debug` impl on value holders. Core dumps
   are disabled.
6. **No network:** the app opens no sockets except the owner socket and what the core's providers
   already open.

## 5. Performance

Baseline: Studio 2.1.0 (Tauri, release bundle) and native, same machine, same lab
(`lab/generate.py --services 1000`, 32k occurrences), measured with an extended `lab/bench.py`
(`studio_bench`):

- startup to first frame and to the overview being interactive;
- RSS and `footprint` physical footprint (Tauri: main + WebKit processes), idle CPU over 60 s;
- search latency (keystroke → hits painted), secrets table with 2,000 rows (scroll frame time);
- graph with 800 edges (layout time, frame time while hovering);
- scan with progress (UI frame time while scanning), sync plan on the lab providers.

Each metric is measured for gpui-pre and gpui-fast. The default backend is chosen by those
numbers. Balanced stays the default policy unless the numbers justify another.

## 6. Certification

| Gate | How |
|---|---|
| Unit and contract | `aegis-studio-core` tests: route parsing, Req construction, value guards, mode detection |
| Headless UI | `gpui-kit/test-support`: every route renders on the lab vault, every P-item's action sends the expected `Req` and handles success and error |
| Parity | `studio/tests/parity.rs` maps each P-id (§1.2) to a test; CI fails if an id has none |
| Security | §4 gates |
| E2E | `lab/e2e.sh` step `studio` runs the native suite instead of Playwright |
| Visual | Computer Use walk of every screen on the synthetic vault, light and dark, all four languages; screenshots are kept only from the synthetic vault, and paths are scrubbed before committing |
| Review | independent security and architecture review (REIN audit role); FORJEN `verify` on the change |
| Performance | §5 table in `docs/benchmarks.md` |

## 7. Delivery

1. Move the Tauri app to `studio-tauri/` unchanged; CI keeps building it.
2. Build the native app in `studio/` behind its own CI job (macOS + Linux headless).
3. Certify parity (§6). Install `AEGIS Studio.app` locally next to, not over, any existing install,
   using a synthetic `AEGIS_HOME` for all testing.
4. Retire `studio-tauri/`, Node and Playwright from CI. Update ADR 0008 (superseded by a new ADR),
   README, install docs, packaging (`scripts/package-studio.sh`) and `release.yml`.
5. One PR with atomic commits, evidence under `docs/evidence/2.2.0/studio-native/`, and the
   before/after table.

Out of scope: any change to `aegis-core`, gateway, MCP or CLI behaviour; new `Req` variants; real
vault data in tests.
