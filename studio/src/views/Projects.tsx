import { useState } from "react";
import type { Nav } from "../App";
import { Badge, Page, Ref, State, shortPath, useApi } from "../ui";

type Wt = { path: string; branch?: string; is_main: boolean };
type P = { id: number; name: string; kind: string; repository: string; rel_path: string; worktrees: Wt[]; has_manifest: boolean; variables: number; credentials: number; missing: number; environments: string[] };
type Req = { name: string; sources: string[]; confidence: string; defined_in: string[]; bound?: string; status: string };
type Detail = { project: P; requirements: Req[]; files: { path: string; kind: string; environment?: string; encrypted: boolean; worktree?: string; entries: number; findings: number }[]; manifest?: string };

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
  const { data, error, loading } = useApi<P[]>("projects");
  return (
    <Page title="Projects" lede="Every project found under your roots, merged across git worktrees.">
      <State loading={loading} error={error} empty={data?.length === 0 && "No projects yet. Run `aegis scan` after adding a root."}>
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
  const { data, error, loading } = useApi<Detail>("project", { project: id, environment: env || undefined }, [env]);
  const p = data?.project;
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
        </>
      }
    >
      <State loading={loading} error={error}>
        {p && (
          <>
            <h2>Worktrees</h2>
            <ul className="plain">
              {p.worktrees.map((w) => (
                <li key={w.path}><Ref>{shortPath(w.path)}</Ref> {w.branch && <span className="muted">on {w.branch}</span>} {w.is_main && <Badge>main</Badge>}</li>
              ))}
            </ul>
            <h2>What this project needs</h2>
            <table className="grid" data-testid="requirements">
              <thead><tr><th>Variable</th><th>Status</th><th>Evidence</th><th>Bound to</th></tr></thead>
              <tbody>
                {data!.requirements.map((r) => (
                  <tr key={r.name}>
                    <td><button className="link" onClick={() => nav("secrets/var:" + r.name)}>{r.name}</button></td>
                    <td><Badge tone={STATUS_TONE[r.status] ?? "plain"}>{STATUS_LABEL[r.status] ?? r.status}</Badge></td>
                    <td className="muted">{r.sources.join(", ")} · {r.confidence}</td>
                    <td>{r.bound ? <Ref>{r.bound}</Ref> : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <h2>Files</h2>
            <table className="grid">
              <thead><tr><th>File</th><th>Worktree</th><th>Kind</th><th>Environment</th><th className="num">Variables</th><th className="num">Findings</th></tr></thead>
              <tbody>
                {data!.files.map((f) => (
                  <tr key={f.path}>
                    <td><Ref>{f.worktree && f.path.startsWith(f.worktree + "/") ? f.path.slice(f.worktree.length + 1) : shortPath(f.path)}</Ref> {f.encrypted && <Badge tone="seal">encrypted</Badge>}</td>
                    <td>{branchOf(p, f.worktree)}</td>
                    <td>{f.kind}</td>
                    <td>{f.environment || "—"}</td>
                    <td className="num">{f.entries}</td>
                    <td className="num">{f.findings > 0 ? <Badge tone="warn">{f.findings}</Badge> : 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </State>
    </Page>
  );
}
