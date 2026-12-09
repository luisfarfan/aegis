# ADR 0022: AEGIS Studio native, on GPUI Kit and PRISM UI

Status: accepted (2.2). Supersedes ADR 0008.

## Context

Studio 2.1.0 was a Tauri 2 shell with a React and TypeScript frontend (ADR 0008, ADR 0017).
Every screen crossed a WebView boundary. The app carried a Node toolchain, an npm dependency
tree, a CSP and an IPC capability list, and a second implementation of every view model in
TypeScript. The audit in `docs/specs/studio-native.md` §1 counted 37 parity items. It also
found defects that came from that split: policy apply failed in owner mode, and long lists
had no bound.

PRISM UI 0.3 offers a native design system on GPUI Kit, with Liquid Glass and three other
visual languages, Light/Dark/System modes, density settings and a performance policy.
GPUI Kit renders with Metal, has no WebView and no JavaScript, and has virtualized tables.

## Decision

- **Studio is a Rust application on GPUI Kit 0.13 and PRISM UI 0.3.** No WebView, no
  JavaScript, no Node, no Tauri. The dependencies come from crates.io: no forks, no git or
  path dependencies, no private APIs. A gap in PRISM is fixed upstream (for example 0.3.1,
  which fixed confirmation dialogs that had no buttons). It is not rebuilt inside AEGIS.
- **Its own workspace, `studio/`**, with its own toolchain pin, because GPUI Kit needs a
  newer compiler than the core. The workspace has two crates:
  - `aegis-studio-core`, with no UI: the `Backend` trait (local dispatch, or the owner plane
    with presence), the refusals, the values module, route parsing and form checks;
  - `aegis-studio`: the shell, the views, the graph canvas and the settings.
- **Requests and values do not change.** Every operation is one `aegis_core::owner_api::Req`,
  as in 2.1.0 (ADR 0017, 0019).
  - Views cannot fetch values or run profiles. `send` refuses `SecretValue` and `ProfileRun`.
  - Values come only through `values::reveal` (30 s, audited, hidden on Escape and when
    the window loses focus) and `values::copy` (concealed from clipboard history, cleared
    after the configured time).
  - No new `Req` variants. Machine identities, devices, env export and restore stay
    CLI-only. Studio documents them, with copyable commands.
- **Nothing blocking on the UI thread.** Every backend call, including the palette search,
  the graph layout and Touch ID prompts, runs on a background task.
- **Settings are PRISM settings**: visual language, color mode, density, performance policy
  and the clipboard clear time. They are stored as TOML in the platform config folder and
  hold no vault data. Balanced is the default policy.
- **Renderer: gpui-pre by default.** Over 10 runs, gpui-pre is ahead on overview-ready time
  (213 vs 263 ms), memory (96.6 vs 99.1 MiB) and idle CPU (0 vs 0.07 s per 5 s). gpui-fast
  builds and passes the same tests. The numbers are in `docs/benchmarks.md`.
  `scripts/package-studio.sh --renderer` builds either.
- **Tauri is retired** in 2.2, once parity was checked (the parity map test, the headless walk
  and a Computer Use walk on a synthetic vault). The before/after baseline is the 2.1.0 app,
  built from the `v2.1.0` tag (`lab/bench_studio.py --tauri`).

## Consequences

- One language for the whole product. The Node toolchain, npm audit, CSP and IPC ACL go away,
  and so does their attack surface.
- Studio gets the PRISM upgrades (languages, materials, accessibility) without owning a
  design system.
- GPUI's accessibility tree exposes controls but not static text yet. VoiceOver reads
  buttons, tabs and inputs, but not paragraphs. This is proposed upstream; see
  `docs/specs/studio-native-upstream.md`.
- GPUI brings four unmaintained-crate notices, none a vulnerability. They are listed with
  their reasons in `studio/deny.toml`.
