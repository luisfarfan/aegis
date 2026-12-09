# AEGIS Studio 2.2.0 (native): visual evidence

All captures come from the synthetic certification lab (`lab/generate.py` + `lab/e2e.sh`).
Every credential in that lab is a fictitious canary. No value was revealed while capturing,
so each value column reads sealed (`********`).

- **Liquid Glass**, light and dark: overview, secrets, dependency graph, agents, providers,
  machines & devices, backup & recovery, preferences.
- **Material Expressive, Professional and Minimal**, light and dark: overview and graph.

Some pages are not in this folder, because they show build-machine details:
- Policy shows the OS account that applied the policy.
- Security audit, project detail and secret detail show local file paths.

The headless walk (`studio/crates/aegis-studio/src/ui_tests.rs`) covers those pages in CI,
in every language and in both modes. The Computer Use walk covered the Show → confirm →
Hide flow on a synthetic value, without capturing it.

## Before and after

| | Studio 2.1.0 (Tauri) | Studio 2.2.0 (native) |
|---|---|---|
| UI runtime | WebView (WebKit), React 19, TypeScript, Node build | Rust, GPUI Kit 0.13, PRISM UI 0.3.1, Metal |
| Processes | app + WebKit content + networking | one |
| Memory 3 s after launch | 190.5 MiB with WebKit | 96.6 MiB |
| Ready | 389 ms to a blank WebView | 213 ms to the overview with data |
| Visual languages / modes | 1 / light, dark | 4 / light, dark, system, plus density and performance policy |
| Graph | d3-force in the WebView, click to open | GPU canvas, off-thread layout (42 ms for 800 edges), zoom, pan, drag, arrow-key focus |
| Command palette | search box | ⌘K palette with searches and commands, off the UI thread |
| Policy apply in owner mode | failed (path sent to the custodian) | works (content sent) |

Before (2.1.0): `docs/evidence/1.1.0/studio/`. Numbers: `docs/benchmarks.md`.
