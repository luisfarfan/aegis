# ADR 0017: Studio operations through one typed IPC command and the shared core

Status: accepted (1.1.0)

## Context

Up to 1.0.0 Studio was read-only. It had a single Tauri command taking a command name and a
map of strings. Every write (init, authorized directories, import, links, provider setup,
approvals, backup) needed the terminal, so a user went back and forth between the two.
The 1.1.0 specification asks Studio to carry the human workflows itself, while keeping the
IPC small, typed and free of arbitrary commands, and without duplicating logic that the CLI
already has.

Three risks follow from adding writes to a desktop shell:

- **A wider IPC surface.** Each command added to `invoke_handler` is reachable from any
  script in the webview. A generic "run this" command would turn an XSS into code
  execution.
- **Two implementations of one operation.** If Studio wrote its own import or approval, the
  CLI and Studio could drift. One might audit, check `require_human` or validate input, and
  the other not.
- **Agents driving Studio.** An agent running as the same OS user can start the app or send
  it input.

## Decision

1. **One command, one typed request.** Studio registers a single command, `api(req: Req)`.
   `Req` is a Rust enum, serde internally tagged (`cmd`) with `deny_unknown_fields`. Every
   variant names one operation and its typed fields. Its parts:
   - reads: `overview`, `search`, `project`, `audit`, `scan_progress`, …;
   - previews: `import_preview`, `profile_preview`, `backup_verify`;
   - writes: `init`, `root_add`, `scan`, `finding_triage`, `import`, `bind`, `link`, `share`,
     `provider_add`, `request_approve`, `profile_approve`, `backup_create`, ….
   
   An unknown `cmd` or an unknown field fails to deserialize before any code runs. There is
   no shell, process, filesystem or HTTP plugin. The only plugin is the native file dialog,
   which returns a path the user picked and never reads the file. The frontend mirrors `Req`
   as a TypeScript union, so the compiler checks every call.
2. **The app ACL gates the command per window.** `build.rs` declares `api` in an app
   manifest. `capabilities/default.json` grants `allow-api` (and `dialog:allow-open`) to the
   `main` window only. Tauri refuses another window or a remote origin before the command
   runs.
3. **One core function per human operation.** `aegis_core::admin` holds every human
   operation. Each function checks `require_human` where the operation widens access,
   performs the change and records an audit event with `via: cli | studio`. The CLI and
   Studio call the same functions. Studio contains no business rules, only argument mapping.
4. **Studio is stricter than the CLI where its input is weaker.**
   - **Imports.** A terminal user names a file deliberately. Studio imports only dotenv
     files that a scan of an authorized directory indexed (`ops::indexed_dotenv`).
   - **Profile approvals.** Studio approves a profile only with the snapshot sha256 the human
     reviewed in the preview. If the manifest changes in between, the approval is refused.
   - **Backups.** Studio writes a backup only into a folder the user chose, under a generated
     file name.
5. **Confirmation shows the consequence.** Every write that grants, revokes or deletes
   opens a sheet that states what will change before it runs: who gets what, for how long,
   and what is not undone. Approvals carry an explicit TTL choice.
6. **Agents.** `require_human` refuses widening operations when agent markers are present
   in Studio's environment, exactly as in the CLI. That is a speed bump, not a boundary. A
   same-user agent able to drive the GUI is outside what Studio can prevent (THREAT_MODEL
   A1). Separate-user mode (ADR 0014) is the boundary.

## Certification

- **Real Tauri IPC (`studio/src-tauri/src/api/tests.rs`, `tauri::test`).** Covers:
  - a window without the capability is refused, and so is a remote origin;
  - unknown commands and fields are rejected;
  - the onboarding, discovery, import, bind, provider, backup and audit flows, with
    `via=studio`;
  - with an agent marker set, import and share are refused.
- **UI flows (`studio/tests/*.spec.ts`, Playwright).** Run on the synthetic lab through the
  test bridge (ADR 0008), which maps each typed request to the same core operation through
  the CLI. Every page is checked for canary values in its text and DOM.
- **Native app (`studio/tests/native/webdriver.mjs`).** Runs in CI on Linux, through
  tauri-driver and WebKitWebDriver against the built application. Every section renders
  through the real IPC. A scan started from the app is audited with `via=studio`. Unknown
  requests and unregistered commands are refused.

## Consequences

- Adding an operation to Studio means adding a `Req` variant, a core `admin` function (if
  it is new) and a TypeScript union member. Every surface goes through review.
- The bridge cannot reproduce checks that exist only in the Studio command, such as the
  indexed-file rule for imports. Those are certified by the native IPC test, not the UI test.
- Studio's session token, if any, is never displayed: sessions are issued from a terminal.
