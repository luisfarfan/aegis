import { useState } from "react";
import { call } from "../api";
import type { Nav } from "../App";
import { Badge, Confirm, Field, Page, Ref, Sheet, State, shortPath, useAction, useApi } from "../ui";
import { ImportSheet } from "./Discovery";

type Wt = { path: string; branch?: string; is_main: boolean };
type P = { id: number; name: string; kind: string; repository: string; rel_path: string; worktrees: Wt[]; has_manifest: boolean; variables: number; credentials: number; missing: number; environments: string[] };
type Requirement = { name: string; sources: string[]; confidence: string; defined_in: string[]; bound?: string; status: string };
type FileRow = { path: string; kind: string; environment?: string; encrypted: boolean; worktree?: string; entries: number; findings: number };
type Detail = { project: P; requirements: Requirement[]; files: FileRow[]; manifest?: string; profiles: string[] };
type Issue = { severity: string; code: string; message: string; key?: string };
type Validation = { ok: boolean; resolved: { project: string; environment: string; entries: { key: string }[]; issues: Issue[] } };
type Snapshot = { project: string; profile: string; environment: string; command: string[]; mapping: { key: string; ref?: string }[]; sha256: string };

function branchOf(p: P, wt?: string) {
  const w = p.worktrees.find((x) => x.path === wt);
  return w ? w.branch ?? (w.is_main ? "main" : "—") : "—";
}

const STATUS_TONE: Record<string, "seal" | "warn" | "risk" | "plain"> = { bound: "seal", defined_locally: "warn", missing: "risk", unresolved: "risk", optional: "plain" };
const STATUS_LABEL: Record<string, string> = { bound: "bound to a reference", defined_locally: "plaintext file only", missing: "missing", unresolved: "unresolved", optional: "optional" };

export function Projects({ param, nav }: { param: string; nav: Nav }) {
  return param ? <ProjectDetail id={param} nav={nav} /> : <ProjectList nav={nav} />;
}

function ProjectList({ nav }: { nav: Nav }) {
  const { data, error, loading } = useApi<P[]>({ cmd: "projects" });
  return (
    <Page title="Projects" lede="Every project found under your authorized directories, merged across git worktrees.">
      <State loading={loading} error={error} empty={data?.length === 0 && <>No projects yet. Authorize a directory and scan it from <a href="#/discovery">Discovery</a>.</>}>
        <table className="grid" data-testid="projects">
          <thead><tr><th>Project</th><th>Repository</th><th className="num">Variables</th><th className="num">Credentials in files</th><th className="num">Unmet</th><th>Worktrees</th><th>Environments</th><th>Manifest</th></tr></thead>
          <tbody>
            {data?.map((p) => (
              <tr key={p.id} className="clickable" tabIndex={0} onClick={() => nav("projects/" + p.id)} onKeyDown={(e) => e.key === "Enter" && nav("projects/" + p.id)}>
                <td><strong>{p.name}</strong></td>
                <td>{p.repository}{p.rel_path && p.rel_path !== "." ? ` / ${p.rel_path}` : ""}</td>
                <td className="num">{p.variables}</td>
                <td className="num">{p.credentials > 0 ? <Badge tone="warn">{p.credentials}</Badge> : 0}</td>
                <td className="num">{p.missing > 0 ? <Badge tone="risk">{p.missing}</Badge> : 0}</td>
                <td>{p.worktrees.length}</td>
                <td>{p.environments.join(", ") || "—"}</td>
                <td>{p.has_manifest ? <Badge tone="seal">aegis.yaml</Badge> : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
    </Page>
  );
}

function ProjectDetail({ id, nav }: { id: string; nav: Nav }) {
  const [env, setEnv] = useState("");
  const { data, error, loading, reload } = useApi<Detail>({ cmd: "project", project: id, environment: env || undefined }, [env]);
  const [binding, setBinding] = useState<string | null>(null);
  const [importing, setImporting] = useState<string | null>(null);
  const [validation, setValidation] = useState<Validation | null>(null);
  const [reviewing, setReviewing] = useState<string | null>(null);
  const { busy, run } = useAction();
  const p = data?.project;
  const validate = async () => {
    const v = await run<Validation>("val", { cmd: "validate", project: id, environment: env || undefined });
    if (v) setValidation(v);
  };
  return (
    <Page
      title={p?.name ?? "Project"}
      lede={p ? `${p.kind} project in ${p.repository}` : undefined}
      actions={
        <>
          <button className="ghost" onClick={() => nav("projects")}>All projects</button>
          {p && p.environments.length > 0 && (
            <>
              <label htmlFor="env" className="sr-only">Environment</label>
              <select id="env" value={env} onChange={(e) => setEnv(e.target.value)}>
                <option value="">Any environment</option>
                {p.environments.map((e) => <option key={e}>{e}</option>)}
              </select>
            </>
          )}
          {data?.manifest && <button onClick={validate} disabled={busy !== null}>Validate aegis.yaml</button>}
        </>
      }
    >
      <State loading={loading} error={error}>
        {p && data && (
          <>
            {validation && (
              <div className={`notice ${validation.ok ? "" : "notice-error"}`} data-testid="validation" role="status">
                <p><strong>{validation.ok ? "aegis.yaml is valid" : "aegis.yaml has problems"}</strong> for {validation.resolved.environment}: {validation.resolved.entries.length} entries checked against the registry.</p>
                {validation.resolved.issues.length > 0 && (
                  <ul className="plain">{validation.resolved.issues.map((i, n) => <li key={n}><Badge tone={i.severity === "error" ? "risk" : "warn"}>{i.severity}</Badge> {i.key && <strong>{i.key}: </strong>}{i.message}</li>)}</ul>
                )}
              </div>
            )}
            <h2>Worktrees</h2>
            <ul className="plain">
              {p.worktrees.length === 0 && <li className="muted">Not a git repository.</li>}
              {p.worktrees.map((w) => (
                <li key={w.path}><Ref>{shortPath(w.path)}</Ref> {w.branch && <span className="muted">on {w.branch}</span>} {w.is_main && <Badge>main</Badge>}</li>
              ))}
            </ul>
            <h2>What this project needs</h2>
            <table className="grid" data-testid="requirements">
              <thead><tr><th>Variable</th><th>Status</th><th>Evidence</th><th>Bound to</th><th /></tr></thead>
              <tbody>
                {data.requirements.map((r) => (
                  <tr key={r.name}>
                    <td><button className="link" onClick={() => nav("secrets/var:" + r.name)}>{r.name}</button></td>
                    <td><Badge tone={STATUS_TONE[r.status] ?? "plain"}>{STATUS_LABEL[r.status] ?? r.status}</Badge></td>
                    <td className="muted">{r.sources.join(", ")} · {r.confidence}</td>
                    <td>{r.bound ? <Ref>{r.bound}</Ref> : "—"}</td>
                    <td className="row-actions">{!r.bound && <button className="ghost" onClick={() => setBinding(r.name)}>Bind…</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <button className="ghost add" onClick={() => setBinding("")}>Bind another variable</button>

            {data.profiles.length > 0 && (
              <>
                <h2>Run profiles</h2>
                <p className="muted">A profile is a command plus the references it receives. Agents can run a profile only after you approve a snapshot of it.</p>
                <ul className="plain" data-testid="profiles">
                  {data.profiles.map((name) => (
                    <li key={name} className="decide"><span><strong>{name}</strong></span><button className="ghost" onClick={() => setReviewing(name)}>Review for agents…</button></li>
                  ))}
                </ul>
              </>
            )}

            <h2>Files</h2>
            <table className="grid">
              <thead><tr><th>File</th><th>Worktree</th><th>Kind</th><th>Environment</th><th className="num">Variables</th><th className="num">Open findings</th><th /></tr></thead>
              <tbody>
                {data.files.map((f) => (
                  <tr key={f.path}>
                    <td><Ref>{f.worktree && f.path.startsWith(f.worktree + "/") ? f.path.slice(f.worktree.length + 1) : shortPath(f.path)}</Ref> {f.encrypted && <Badge tone="seal">encrypted</Badge>}</td>
                    <td>{branchOf(p, f.worktree)}</td>
                    <td>{f.kind}</td>
                    <td>{f.environment || "—"}</td>
                    <td className="num">{f.entries}</td>
                    <td className="num">{f.findings > 0 ? <Badge tone="warn">{f.findings}</Badge> : 0}</td>
                    <td className="row-actions">{f.kind === "dotenv" && !f.encrypted && f.entries > 0 && <button className="ghost" onClick={() => setImporting(f.path)}>Import…</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </State>
      {binding !== null && p && <BindSheet project={p} variable={binding} environments={p.environments} onClose={() => setBinding(null)} onDone={() => { setBinding(null); reload(); }} />}
      {importing && p && <ImportSheet file={importing} project={p.name} onClose={() => setImporting(null)} onImported={() => { setImporting(null); reload(); }} />}
      {reviewing && p && <ProfileReview project={String(p.id)} profile={reviewing} environment={env || undefined} onClose={() => setReviewing(null)} />}
    </Page>
  );
}

/** Write `KEY: { ref: … }` into the project's aegis.yaml (created if missing). */
function BindSheet({ project, variable, environments, onClose, onDone }: { project: P; variable: string; environments: string[]; onClose: () => void; onDone: () => void }) {
  const [key, setKey] = useState(variable);
  const [reference, setReference] = useState("");
  const [environment, setEnvironment] = useState("");
  const [suggest, setSuggest] = useState<{ id: string }[]>([]);
  const { busy, run } = useAction();
  const lookup = (q: string) => {
    setReference(q);
    if (q.length < 2) return setSuggest([]);
    call<{ kind: string; id: string }[]>({ cmd: "search", query: q.replace(/^aegis:\/\//, "").replace(/[/:]+/g, " "), kind: "secret" })
      .then((h) => setSuggest(h.slice(0, 6)))
      .catch(() => setSuggest([]));
  };
  return (
    <Sheet title={`Bind a variable of ${project.name}`} onClose={onClose}>
      <form className="sheet-body" id="bind-form" onSubmit={async (e) => {
        e.preventDefault();
        if (await run("bind", { cmd: "bind", project: String(project.id), key: key.trim(), reference: reference.trim(), environment: environment || undefined }, `${key} now comes from ${reference}.`)) onDone();
      }}>
        <p className="muted">AEGIS writes the reference into the project's <code>aegis.yaml</code> in its main worktree. The value is injected by <code>aegis run</code>; it is never written to the file.</p>
        <Field id="bind-key" label="Variable"><input id="bind-key" value={key} onChange={(e) => setKey(e.target.value)} spellCheck={false} required /></Field>
        <Field id="bind-ref" label="Reference" hint="A reference already in the vault or linked from a provider. Start typing to search.">
          <input id="bind-ref" value={reference} onChange={(e) => lookup(e.target.value)} placeholder="aegis://namespace/environment/name" spellCheck={false} required list="bind-ref-list" />
          <datalist id="bind-ref-list">{suggest.map((s) => <option key={s.id} value={s.id} />)}</datalist>
        </Field>
        <Field id="bind-env" label="Environment">
          <select id="bind-env" value={environment} onChange={(e) => setEnvironment(e.target.value)}>
            <option value="">Every environment</option>
            {environments.map((e) => <option key={e}>{e}</option>)}
          </select>
        </Field>
      </form>
      <footer className="sheet-foot">
        <button className="ghost" onClick={onClose}>Cancel</button>
        <button type="submit" form="bind-form" disabled={busy !== null || !key.trim() || !reference.trim()}>Bind</button>
      </footer>
    </Sheet>
  );
}

/** Show exactly what an approval would let agents run, then approve that snapshot. */
function ProfileReview({ project, profile, environment, onClose }: { project: string; profile: string; environment?: string; onClose: () => void }) {
  const snap = useApi<Snapshot>({ cmd: "profile_preview", project, profile, environment });
  const { busy, run } = useAction();
  const refs = snap.data?.mapping.filter((m) => m.ref) ?? [];
  return (
    <Sheet title={`Profile “${profile}”`} onClose={onClose} wide>
      <div className="sheet-body">
        <State loading={snap.loading} error={snap.error}>
          {snap.data && (
            <>
              <p>Approving lets agent sessions allowed by your policy run this command in <strong>{snap.data.environment}</strong>, with these values injected. Later edits to <code>aegis.yaml</code> change nothing until you approve again.</p>
              <dl className="facts">
                <div><dt>Command</dt><dd><code className="ref">{snap.data.command.join(" ")}</code></dd></div>
                <div><dt>References</dt><dd>{refs.length === 0 ? "none" : <ul className="plain">{refs.map((m) => <li key={m.key}>{m.key} ← <Ref>{m.ref}</Ref></li>)}</ul>}</dd></div>
                <div><dt>Snapshot</dt><dd><code>{snap.data.sha256.slice(0, 16)}…</code></dd></div>
              </dl>
            </>
          )}
        </State>
      </div>
      <footer className="sheet-foot">
        <button className="ghost" onClick={onClose}>Cancel</button>
        {snap.data && (
          <Confirm
            label="Approve for agents"
            title="Approve this profile?"
            consequence={<p>Agents will be able to run <code>{snap.data.command.join(" ")}</code> with {refs.length} {refs.length === 1 ? "secret" : "secrets"} injected, until you revoke the approval from Agents.</p>}
            confirmLabel="Approve"
            disabled={busy !== null}
            onConfirm={async () => {
              if (await run("ap", { cmd: "profile_approve", project, profile, environment, sha256: snap.data!.sha256 }, `Profile ${profile} approved.`)) onClose();
            }}
          />
        )}
      </footer>
    </Sheet>
  );
}
