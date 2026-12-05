import type { Nav } from "../App";
import { Badge, Clipped, Page, Ref, Seal, State, shortPath, useApi } from "../ui";

type S = { ref: string; name: string; namespace: string; environment: string; classification: string; provider: string; description?: string; tags: string[]; current_version?: number; value_readable: boolean; updated_at: string; verification: string };
type Occ = { name: string; project?: string; file: string; line?: number; role: string; environment?: string; classification: string; detector?: string; value_group?: string };

export function Secrets({ param, nav }: { param: string; nav: Nav }) {
  if (param.startsWith("var:")) return <Variable name={param.slice(4)} nav={nav} />;
  if (param) return <SecretDetail reference={param} nav={nav} />;
  return <SecretList nav={nav} />;
}

function SecretList({ nav }: { nav: Nav }) {
  const { data, error, loading } = useApi<S[]>("secrets");
  return (
    <Page title="Secrets" lede="References stored in the vault or linked from providers. Values stay sealed: Studio cannot read them.">
      <State loading={loading} error={error} empty={data?.length === 0 && "The vault is empty. Import a dotenv file with `aegis import dotenv` or store one with `aegis secret put`."}>
        <table className="grid" data-testid="secrets">
          <thead><tr><th>Reference</th><th>Environment</th><th>Provider</th><th>Classification</th><th>Value</th><th className="num">Version</th></tr></thead>
          <tbody>
            {data?.map((s) => (
              <tr key={s.ref} className="clickable" tabIndex={0} onClick={() => nav("secrets/" + s.ref)} onKeyDown={(e) => e.key === "Enter" && nav("secrets/" + s.ref)}>
                <td><Ref>{s.ref}</Ref></td>
                <td>{s.environment}</td>
                <td>{s.provider}</td>
                <td>{s.classification}</td>
                <td><Seal /></td>
                <td className="num">{s.current_version ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
    </Page>
  );
}

type Detail = { secret: S; versions: { version: number; created_at: string; source: string }[]; sources: Occ[]; same_value_locations: { project?: string; file: string; line?: number; name: string }[]; bindings: { project: string; key: string; environment: string; access: string }[]; services: string[] };
type Impact = { consumers: { project: string; relation: string; confidence: string; evidence?: string; worktrees: string[] }[]; note: string };

function SecretDetail({ reference, nav }: { reference: string; nav: Nav }) {
  const { data, error, loading } = useApi<Detail>("describe", { target: reference });
  const impact = useApi<Impact>("impact", { ref: reference });
  const s = data?.secret;
  return (
    <Page title={s?.name ?? "Secret"} lede={s?.description ?? undefined} actions={<button className="ghost" onClick={() => nav("secrets")}>All secrets</button>}>
      <State loading={loading} error={error}>
        {s && (
          <>
            <div className="card-sheet">
              <dl className="facts">
                <div><dt>Reference</dt><dd><Ref>{s.ref}</Ref></dd></div>
                <div><dt>Value</dt><dd><Seal /> <span className="muted">use <code>aegis run</code> to inject it into a process</span></dd></div>
                <div><dt>Provider</dt><dd>{s.provider}</dd></div>
                <div><dt>Environment</dt><dd>{s.environment}</dd></div>
                <div><dt>Classification</dt><dd>{s.classification}</dd></div>
                <div><dt>Verification</dt><dd>{s.verification}</dd></div>
                {s.tags.length > 0 && <div><dt>Tags</dt><dd>{s.tags.map((t) => <Badge key={t}>{t}</Badge>)}</dd></div>}
              </dl>
            </div>
            <h2>Who depends on it</h2>
            <State loading={impact.loading} error={impact.error} empty={impact.data?.consumers.length === 0 && "No project consumes this reference yet."}>
              <Clipped
                testId="impact"
                items={impact.data?.consumers ?? []}
                render={(c) => <><strong>{c.project}</strong> <span className="muted">{c.relation === "binds" ? "bound in its manifest" : c.relation === "holds_copy" ? "keeps a plaintext copy" : c.relation}{c.confidence === "inferred" ? " (inferred)" : ""}</span></>}
              />
            </State>
            {data!.same_value_locations.length > 0 && (
              <>
                <h2>Plaintext copies still on disk</h2>
                <p className="notice notice-warn">The same value is still written in these files. Remove them once projects use <code>aegis run</code>.</p>
                <Clipped items={data!.same_value_locations} render={(l) => <><Ref>{shortPath(l.file)}{l.line ? `:${l.line}` : ""}</Ref> as {l.name}</>} />
              </>
            )}
            {data!.services.length > 0 && (<><h2>Brokered services</h2><p>{data!.services.join(", ")}</p></>)}
            <h2>Versions</h2>
            <table className="grid">
              <thead><tr><th className="num">Version</th><th>Created</th><th>Source</th><th>Value</th></tr></thead>
              <tbody>{data!.versions.map((v) => <tr key={v.version}><td className="num">{v.version}</td><td>{new Date(v.created_at).toLocaleString()}</td><td>{shortPath(v.source.replace(/^import:/, "imported from "))}</td><td><Seal /></td></tr>)}</tbody>
            </table>
          </>
        )}
      </State>
    </Page>
  );
}

type VarDetail = { name: string; occurrences: Occ[]; distinct_values: number; projects: string[]; secrets: S[]; note?: string };

function Variable({ name, nav }: { name: string; nav: Nav }) {
  const { data, error, loading } = useApi<VarDetail>("describe", { target: name });
  return (
    <Page title={name} lede={data ? `Seen ${data.occurrences.length} times in ${data.projects.length} projects, with ${data.distinct_values} distinct values.` : undefined} actions={<button className="ghost" onClick={() => history.back()}>Back</button>}>
      <State loading={loading} error={error}>
        {data?.note && <p className="notice notice-warn">{data.note}</p>}
        {data && data.secrets.length > 0 && (
          <>
            <h2>Matching references</h2>
            <ul className="plain">{data.secrets.map((s) => <li key={s.ref}><button className="link" onClick={() => nav("secrets/" + s.ref)}><Ref>{s.ref}</Ref></button></li>)}</ul>
          </>
        )}
        <h2>Where it appears</h2>
        <table className="grid" data-testid="occurrences">
          <thead><tr><th>Project</th><th>File</th><th>Role</th><th>Environment</th><th>Value</th></tr></thead>
          <tbody>
            {data?.occurrences.map((o, i) => (
              <tr key={i}>
                <td>{o.project ?? "—"}</td>
                <td><Ref>{shortPath(o.file)}{o.line ? `:${o.line}` : ""}</Ref></td>
                <td>{o.role}</td>
                <td>{o.environment ?? "—"}</td>
                <td>{o.role === "definition" ? <span className="group" title="Rows with the same mark hold the same value">{o.value_group ? <><Seal /> <span className="muted">group {o.value_group.slice(0, 4)}</span></> : <Seal />}</span> : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
    </Page>
  );
}
