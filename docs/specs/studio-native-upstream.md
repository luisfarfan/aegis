# AEGIS Studio native: gaps proposed upstream

Studio does not build look-alikes of design-system components (spec §3). Every gap found while
building it is listed here, with where it was taken and what Studio does until it lands.

| Gap | Found | Upstream | Studio meanwhile |
|---|---|---|---|
| `confirm()` showed a title and message but no buttons: a Kit `Dialog` ignores `button_props` without a footer | Computer Use walk, Secrets → Show… | PRISM UI 0.3.1: fix and regression test | Pinned to 0.3.1 |
| Static text (`Text`, captions, table cells) is not in GPUI's accessibility tree; VoiceOver reads controls only | Headless walk with an accessibility client (`ui_tests.rs`) | Proposal: PRISM `Text` exposes a static-text role | Every action is a labelled control; the canary sweep reads controls and is backed by the core contract test for text |
| Two Kit `DataTable`s under one parent produce duplicate accessibility ids (debug-build panic) | Computer Use walk, Security audit | Proposal: GPUI Kit table derives its inner id from the table entity | `ui::data_table` wraps each table in an id from its entity |
| `IconButton` has no tooltip | Graph toolbar | Proposal: optional tooltip on `IconButton` | The label is the accessible name; the caption under the graph lists the shortcuts |
| A `Banner` action with long text squeezes the title into one column | Isolation & health | Proposal: wrap or cap the action slot | The long text moved into the banner message |
