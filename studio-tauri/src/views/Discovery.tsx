import { useEffect, useRef, useState } from "react";
import { call } from "../api";
import type { Nav } from "../App";
import { Badge, Confirm, Field, Page, PathField, Progress, Ref, Severity, Sheet, State, shortPath, useAction, useApi, useNotify, when } from "../ui";

type Root = { id: number; path: string; excludes: string[]; added_at: string; last_scan?: string };
type ProgressView = { phase: string; roots_total: number; roots_done: number; files_total: number; files_done: number };
export type ScanResult = { files_seen: number; new: number; updated: number; unchanged: number; deleted: number; projects: number; repositories: number; occurrences: number; findings: number; duration_ms: number };
export type Finding = { id: number; kind: string; severity: string; file?: string; project?: string; line?: number; detector?: string; name?: string; message: string; status: string };

const PHASE: Record<string, string> = { idle: "Starting", walking: "Listing files", indexing: "Reading files", linking: "Linking projects and references", done: "Finishing" };

/** Run a scan while polling its progress counters. */
export function useScan(onDone?: (r: ScanResult) => void) {
  const [progress, setProgress] = useState<ProgressView | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearInterval(timer.current), []);
  const start = async () => {
    setRunning(true);
    setResult(null);
    setError(null);
    setProgress(null);
    timer.current = window.setInterval(() => {
      call<{ running: boolean; progress: ProgressView }>({ cmd: "scan_progress" }).then((p) => setProgress(p.progress)).catch(() => {});
    }, 200);
    try {
      const r = await call<ScanResult>({ cmd: "scan" });
      setResult(r);
      onDone?.(r);
    } catch (e: any) {
      setError(String(e?.message ?? e));
    } finally {
      window.clearInterval(timer.current);
      setRunning(false);
    }
  };
  const describe = () => {
    if (!progress || progress.phase === "idle") return "Starting the scan…";
    const root = progress.roots_total > 1 ? ` (directory ${Math.min(progress.roots_done + 1, progress.roots_total)} of ${progress.roots_total})` : "";
    if (progress.phase === "indexing") return `${PHASE.indexing}: ${progress.files_done.toLocaleString()} of ${progress.files_total.toLocaleString()}${root}`;
    return PHASE[progress.phase] + root + "…";
  };
  return { start, running, progress, result, error, describe };
}

const STATUS_TABS: [string, string][] = [["open", "To review"], ["accepted", "Accepted risk"], ["false_positive", "Not a secret"], ["all", "All"]];

export function Discovery({ nav }: { param: string; nav: Nav }) {
  const roots = useApi<Root[]>({ cmd: "roots" });
  const findings = useApi<Finding[]>({ cmd: "findings" });
  const notify = useNotify();
  const { busy, run } = useAction();
  const [adding, setAdding] = useState(false);
  const [path, setPath] = useState("");
  const [tab, setTab] = useState("open");
  const [importing, setImporting] = useState<Finding | null>(null);
  const scan = useScan((r) => {
    notify("ok", `Scan finished: ${r.files_seen.toLocaleString()} files, ${r.new} new, ${r.updated} changed, ${r.deleted} removed.`);
    roots.reload();
    findings.reload();
  });
  const shown = (findings.data ?? []).filter((f) => tab === "all" || f.status === tab);
  const count = (s: string) => (findings.data ?? []).filter((f) => s === "all" || f.status === s).length;
  const triage = async (f: Finding, status: "open" | "accepted" | "false_positive") => {
    const label = status === "open" ? "reopened" : status === "accepted" ? "marked as an accepted risk" : "marked as not a secret";
    if (await run("t" + f.id, { cmd: "finding_triage", id: f.id, status }, `Finding ${label}. It reopens if the file changes.`)) findings.reload();
  };

  return (
    <Page
      title="Discovery"
      lede="The directories AEGIS may read, the scan that inventories them, and what the scan found."
      actions={<button onClick={scan.start} disabled={scan.running || (roots.data?.length ?? 0) === 0}>{scan.running ? "Scanning…" : "Scan now"}</button>}
    >
      {(scan.running || scan.error) && (
        <div className="card-sheet scan-card" data-testid="scan-progress">
          {scan.running && (
            <>
              <Progress value={scan.progress?.files_done ?? 0} max={scan.progress?.phase === "indexing" ? scan.progress.files_total : 0} label="Scan progress" />
              <p className="muted">{scan.describe()}</p>
            </>
          )}
          {scan.error && <p className="notice notice-error" role="alert">{scan.error}</p>}
        </div>
      )}
      {scan.result && !scan.running && (
        <p className="notice" data-testid="scan-result">
          Last scan read {scan.result.files_seen.toLocaleString()} files in {(scan.result.duration_ms / 1000).toFixed(1)} s: {scan.result.projects} projects, {scan.result.occurrences.toLocaleString()} variable occurrences, {scan.result.findings} findings.
        </p>
      )}

      <h2>Authorized directories</h2>
      <State loading={roots.loading} error={roots.error} empty={roots.data?.length === 0 && "No directory is authorized yet. Add the folder that holds your repositories."}>
        <table className="grid" data-testid="roots">
          <thead><tr><th>Directory</th><th>Excluded</th><th>Last scan</th><th /></tr></thead>
          <tbody>
            {roots.data?.map((r) => (
              <tr key={r.id}>
                <td><Ref>{shortPath(r.path)}</Ref></td>
                <td className="muted small">{r.excludes.length ? r.excludes.join(", ") : "defaults only"}</td>
                <td>{when(r.last_scan)}</td>
                <td className="row-actions">
                  <Confirm
                    label="Remove"
                    tone="danger"
                    title="Stop reading this directory?"
                    consequence={<p>AEGIS will no longer read <Ref>{shortPath(r.path)}</Ref>. Its indexed names are purged at the next scan. Nothing on disk changes, and secrets already in the vault stay there.</p>}
                    confirmLabel="Remove directory"
                    disabled={busy !== null}
                    onConfirm={async () => { if (await run("r" + r.id, { cmd: "root_remove", path: r.path }, "Directory removed.")) roots.reload(); }}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      {adding ? (
        <form className="inline-form" onSubmit={async (e) => {
          e.preventDefault();
          if (await run("add", { cmd: "root_add", path: path.trim() }, "Directory added. Scan to inventory it.")) {
            setPath(""); setAdding(false); roots.reload();
          }
        }}>
          <PathField id="root-path" label="Directory to authorize" value={path} onChange={setPath} directory hint="Your home directory and / are refused. Dependency, build and VCS folders are skipped." />
          <div className="form-actions">
            <button type="button" className="ghost" onClick={() => setAdding(false)}>Cancel</button>
            <button type="submit" disabled={!path.trim() || busy !== null}>Add directory</button>
          </div>
        </form>
      ) : (
        <button className="ghost add" onClick={() => setAdding(true)}>Add a directory</button>
      )}

      <h2>Findings</h2>
      <div className="tabs" role="tablist" aria-label="Review state">
        {STATUS_TABS.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} className="tab" onClick={() => setTab(id)}>
            {label} <span className="tab-count">{count(id)}</span>
          </button>
        ))}
      </div>
      <State loading={findings.loading} error={findings.error} empty={shown.length === 0 && (tab === "open" ? "Nothing left to review." : "No findings in this state.")}>
        <table className="grid" data-testid="findings">
          <thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Decision</th></tr></thead>
          <tbody>
            {shown.map((f) => (
              <tr key={f.id}>
                <td><Severity level={f.severity} /></td>
                <td>
                  {f.message}
                  {f.name && <> · <button className="link" onClick={() => nav("secrets/var:" + f.name)}>{f.name}</button></>}
                  {f.detector && <div className="muted small">detector: {f.detector}{f.project ? ` · ${f.project}` : ""}</div>}
                </td>
                <td><Ref>{shortPath(f.file ?? "")}{f.line ? `:${f.line}` : ""}</Ref></td>
                <td className="row-actions">
                  {f.status !== "open" ? (
                    <>
                      <Badge tone={f.status === "accepted" ? "warn" : "plain"}>{f.status === "accepted" ? "accepted risk" : "not a secret"}</Badge>
                      <button className="ghost" disabled={busy !== null} onClick={() => triage(f, "open")}>Reopen</button>
                    </>
                  ) : (
                    <>
                      {f.file && /(^|\/)\.env[^/]*$/.test(f.file) && <button onClick={() => setImporting(f)}>Import…</button>}
                      <button className="ghost" disabled={busy !== null} onClick={() => triage(f, "false_positive")}>Not a secret</button>
                      <button className="ghost" disabled={busy !== null} onClick={() => triage(f, "accepted")}>Accept risk</button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      {importing?.file && (
        <ImportSheet
          file={importing.file}
          project={importing.project}
          only={importing.name}
          onClose={() => setImporting(null)}
          onImported={() => { setImporting(null); findings.reload(); }}
        />
      )}
    </Page>
  );
}

type ImportItem = { key: string; ref: string };

function guessEnv(file: string): string {
  const m = file.match(/\.env\.([a-z]+)/i)?.[1]?.toLowerCase();
  if (!m) return "development";
  return ({ dev: "development", prod: "production", stage: "staging", local: "development" } as Record<string, string>)[m] ?? m;
}

/** Import keys of one indexed dotenv file into the vault: preview, choose keys, confirm. */
export function ImportSheet({ file, project, only, onClose, onImported }: { file: string; project?: string; only?: string; onClose: () => void; onImported: () => void }) {
  const [namespace, setNamespace] = useState((project ?? "").toLowerCase().replace(/[^a-z0-9_.-]+/g, "-") || "app");
  const [environment, setEnvironment] = useState(guessEnv(file));
  const [plan, setPlan] = useState<ImportItem[] | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | null>(null);
  const { busy, run } = useAction();
  useEffect(() => {
    setPlan(null);
    setError(null);
    const t = setTimeout(() => {
      call<ImportItem[]>({ cmd: "import_preview", file, namespace, environment })
        .then((p) => {
          setPlan(p);
          setPicked(new Set(p.filter((i) => !only || i.key === only).map((i) => i.key)));
        })
        .catch((e) => setError(String(e?.message ?? e)));
    }, 250);
    return () => clearTimeout(t);
  }, [file, namespace, environment, only]);
  const toggle = (k: string) => setPicked((s) => { const n = new Set(s); n.has(k) ? n.delete(k) : n.add(k); return n; });
  return (
    <Sheet title="Import into the vault" onClose={onClose} wide>
      <div className="sheet-body">
        <p>From <Ref>{shortPath(file)}</Ref>. The file is not modified: remove it yourself once its projects use <code>aegis run</code>.</p>
        <div className="field-row">
          <Field id="imp-ns" label="Namespace" hint="Usually the project that owns these secrets."><input id="imp-ns" value={namespace} onChange={(e) => setNamespace(e.target.value)} spellCheck={false} /></Field>
          <Field id="imp-env" label="Environment"><input id="imp-env" value={environment} onChange={(e) => setEnvironment(e.target.value)} spellCheck={false} /></Field>
        </div>
        {error && <p className="notice notice-error" role="alert">{error}</p>}
        {!plan && !error && <p className="notice" aria-busy="true">Reading key names…</p>}
        {plan && (
          <table className="grid compact" data-testid="import-plan">
            <thead><tr><th /><th>Key</th><th>Becomes</th></tr></thead>
            <tbody>
              {plan.map((i) => (
                <tr key={i.key}>
                  <td><input type="checkbox" aria-label={`Import ${i.key}`} checked={picked.has(i.key)} onChange={() => toggle(i.key)} /></td>
                  <td>{i.key}</td>
                  <td><Ref>{i.ref}</Ref></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <footer className="sheet-foot">
        <button className="ghost" onClick={onClose}>Cancel</button>
        <button
          disabled={!plan || picked.size === 0 || busy !== null}
          onClick={async () => {
            const keys = [...picked];
            if (await run("imp", { cmd: "import", file, namespace, environment, keys }, `Imported ${keys.length} ${keys.length === 1 ? "key" : "keys"} into the vault.`)) onImported();
          }}
        >
          Import {picked.size} {picked.size === 1 ? "key" : "keys"}
        </button>
      </footer>
    </Sheet>
  );
}
