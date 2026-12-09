import { useState } from "react";
import { call } from "../api";
import { PathField, Progress, useNotify } from "../ui";
import { useScan } from "./Discovery";

type Step = "welcome" | "roots" | "scan";

/** First run: create the vault, choose the directories to inventory, run the first scan. */
export function Onboarding({ onDone }: { onDone: () => void }) {
  const notify = useNotify();
  const [step, setStep] = useState<Step>("welcome");
  const [backend, setBackend] = useState("keychain");
  const [busy, setBusy] = useState(false);
  const [path, setPath] = useState("");
  const [roots, setRoots] = useState<string[]>([]);
  const scan = useScan();

  const init = async () => {
    setBusy(true);
    try {
      await call({ cmd: "init", backend });
      setStep("roots");
    } catch (e: any) {
      const msg = String(e?.message ?? e);
      // No keychain on this machine (Linux without Secret Service, CI): offer the file backend.
      notify("error", backend === "keychain" ? `${msg}. Choose “Identity file” instead.` : msg);
    } finally {
      setBusy(false);
    }
  };
  const addRoot = async () => {
    setBusy(true);
    try {
      const r = await call<{ path: string }>({ cmd: "root_add", path: path.trim() });
      setRoots((x) => [...x, r.path]);
      setPath("");
    } catch (e: any) {
      notify("error", String(e?.message ?? e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="onboarding">
      <div className="onboarding-card">
        <div className="mark mark-dark">
          <span className="mark-glyph" aria-hidden="true" />
          <span className="mark-name">AEGIS Studio</span>
        </div>
        <ol className="steps" aria-label="Setup steps">
          <li aria-current={step === "welcome" ? "step" : undefined}>Create the vault</li>
          <li aria-current={step === "roots" ? "step" : undefined}>Choose directories</li>
          <li aria-current={step === "scan" ? "step" : undefined}>First scan</li>
        </ol>

        {step === "welcome" && (
          <section aria-labelledby="ob-title">
            <h1 id="ob-title">Keep secrets out of your code and away from agents</h1>
            <p>AEGIS finds the credentials scattered across your projects, seals them in a local encrypted vault and injects them only into the processes you allow. Studio shows names, places and relationships. It never shows a value.</p>
            <fieldset className="choice">
              <legend>Where should the vault key live?</legend>
              <label className={backend === "keychain" ? "picked" : ""}>
                <input type="radio" name="backend" value="keychain" checked={backend === "keychain"} onChange={() => setBackend("keychain")} />
                <span><strong>System keychain</strong> (recommended). The key is protected at rest by the operating system.</span>
              </label>
              <label className={backend === "file" ? "picked" : ""}>
                <input type="radio" name="backend" value="file" checked={backend === "file"} onChange={() => setBackend("file")} />
                <span><strong>Identity file</strong>. A file readable only by your user. Use it where no keychain exists.</span>
              </label>
            </fieldset>
            <p className="muted small">Neither choice isolates AEGIS from agents running as your user. For that, set up separate-user mode later from Isolation &amp; health.</p>
            <div className="onboarding-actions">
              <button onClick={init} disabled={busy}>{busy ? "Creating…" : "Create the vault"}</button>
            </div>
          </section>
        )}

        {step === "roots" && (
          <section aria-labelledby="ob-title">
            <h1 id="ob-title">Which directories may AEGIS read?</h1>
            <p>Add the folders that hold your repositories. AEGIS reads only inside them, skips dependency and build folders, and never follows links out of them. Your home directory and <code>/</code> are refused.</p>
            <form onSubmit={(e) => { e.preventDefault(); if (path.trim()) addRoot(); }}>
              <PathField id="ob-root" label="Directory" value={path} onChange={setPath} directory />
              <button type="submit" disabled={busy || !path.trim()}>Add directory</button>
            </form>
            {roots.length > 0 && (
              <ul className="plain roots-added" data-testid="ob-roots">
                {roots.map((r) => <li key={r}><code className="ref">{r}</code></li>)}
              </ul>
            )}
            <div className="onboarding-actions">
              <button className="ghost" onClick={onDone}>Skip for now</button>
              <button disabled={roots.length === 0} onClick={() => { setStep("scan"); scan.start(); }}>Scan {roots.length === 1 ? "this directory" : "these directories"}</button>
            </div>
          </section>
        )}

        {step === "scan" && (
          <section aria-labelledby="ob-title">
            <h1 id="ob-title">{scan.result ? "Inventory ready" : "Reading your projects"}</h1>
            {!scan.result && !scan.error && (
              <>
                <Progress value={scan.progress?.files_done ?? 0} max={scan.progress?.files_total ?? 0} label="Scan progress" />
                <p className="muted" data-testid="ob-progress">{scan.describe()}</p>
              </>
            )}
            {scan.error && <p className="notice notice-error" role="alert">{scan.error}</p>}
            {scan.result && (
              <p data-testid="ob-result">
                {scan.result.files_seen} files read, {scan.result.projects} projects in {scan.result.repositories} repositories, {scan.result.occurrences} variable occurrences, {scan.result.findings} findings.
              </p>
            )}
            <div className="onboarding-actions">
              <button disabled={!scan.result && !scan.error} onClick={onDone}>Open the overview</button>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
