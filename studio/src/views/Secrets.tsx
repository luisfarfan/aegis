import { useState } from "react";
import type { Nav } from "../App";
import { Badge, Clipped, Confirm, Field, Page, Ref, Seal, Sheet, State, shortPath, useAction, useApi } from "../ui";

type S = { ref: string; name: string; namespace: string; environment: string; classification: string; provider: string; description?: string; tags: string[]; current_version?: number; value_readable: boolean; updated_at: string; verification: string; external_id?: string };
type Share = { namespace: string; project: string; granted_at: string; granted_by: string };
type Prov = { name: string; kind: string; capabilities: { capabilities: { read: boolean; dynamic_credentials: boolean } } };
type Occ = { name: string; project?: string; file: string; line?: number; role: string; environment?: string; classification: string; detector?: string; value_group?: string };

export function Secrets({ param, nav }: { param: string; nav: Nav }) {
  if (param.startsWith("var:")) return <Variable name={param.slice(4)} nav={nav} />;
  if (param) return <SecretDetail reference={param} nav={nav} />;
  return <SecretList nav={nav} />;
}

function SecretList({ nav }: { nav: Nav }) {
  const { data, error, loading, reload } = useApi<S[]>({ cmd: "secrets" });
  const shares = useApi<Share[]>({ cmd: "shares" });
  const [linking, setLinking] = useState(false);
  const [sharing, setSharing] = useState(false);
  const { busy, run } = useAction();
  const [filter, setFilter] = useState("");
  const refs = (data ?? []).filter((s) => s.ref.startsWith("aegis://") && (!filter || s.ref.includes(filter.toLowerCase())));
  const remote = (data ?? []).filter((s) => !s.ref.startsWith("aegis://")).length;
  return (
    <Page
      title="Secrets"
      lede="References stored in the vault or linked to a provider. Values stay sealed: Studio cannot read them."
      actions={<><button className="ghost" onClick={() => setSharing(true)}>Share a namespace…</button><button onClick={() => setLinking(true)}>Link a provider item…</button></>}
    >
      <State loading={loading} error={error} empty={refs.length === 0 && !filter && <>No references yet. Import a dotenv file from <a href="#/discovery">Discovery</a> or a project page, or link an item a provider holds.</>}>
        <div className="toolbar">
          <label htmlFor="sfilter" className="sr-only">Filter references</label>
          <input id="sfilter" placeholder="Filter references" value={filter} onChange={(e) => setFilter(e.target.value)} spellCheck={false} />
          <span className="muted small">{refs.length} references · {remote} provider items listed as metadata</span>
        </div>
        <table className="grid" data-testid="secrets">
          <thead><tr><th>Reference</th><th>Environment</th><th>Source</th><th>Classification</th><th>Value</th><th className="num">Version</th></tr></thead>
          <tbody>
            {refs.map((s) => (
              <tr key={s.ref} className="clickable" tabIndex={0} onClick={() => nav("secrets/" + s.ref)} onKeyDown={(e) => e.key === "Enter" && nav("secrets/" + s.ref)}>
                <td><Ref>{s.ref}</Ref></td>
                <td>{s.environment}</td>
                <td>{s.provider === "aegis-vault" ? "vault" : <>{s.provider} <span className="muted small">{s.external_id?.startsWith("lease:") ? "dynamic" : "linked"}</span></>}</td>
                <td>{s.classification}</td>
                <td><Seal /></td>
                <td className="num">{s.current_version ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      <h2>Namespaces shared with other projects</h2>
      <p className="muted">A project's manifest may use references of its own namespace only, unless you share another namespace with it.</p>
      <State loading={shares.loading} error={shares.error} empty={shares.data?.length === 0 && "No namespace is shared."}>
        <table className="grid compact" data-testid="shares">
          <thead><tr><th>Namespace</th><th>Usable by project</th><th>Since</th><th /></tr></thead>
          <tbody>
            {shares.data?.map((sh) => (
              <tr key={sh.namespace + sh.project}>
                <td>{sh.namespace}</td><td>{sh.project}</td><td>{new Date(sh.granted_at).toLocaleString()}</td>
                <td className="row-actions">
                  <Confirm label="Withdraw" tone="danger" title="Withdraw this share?" confirmLabel="Withdraw"
                    consequence={<p>Runs of <strong>{sh.project}</strong> will no longer receive references of <strong>{sh.namespace}</strong>. Agent profiles that use them stop working until you share again.</p>}
                    disabled={busy !== null}
                    onConfirm={async () => { if (await run("u", { cmd: "unshare", namespace: sh.namespace, project: sh.project }, "Share withdrawn.")) shares.reload(); }} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      {linking && <LinkSheet onClose={() => setLinking(false)} onDone={() => { setLinking(false); reload(); }} />}
      {sharing && <ShareSheet onClose={() => setSharing(false)} onDone={() => { setSharing(false); shares.reload(); }} />}
    </Page>
  );
}

/** Map a logical ref to an item a provider holds. Nothing is copied. */
function LinkSheet({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const providers = useApi<Prov[]>({ cmd: "providers" });
  const [provider, setProvider] = useState("");
  const items = useApi<S[]>(provider ? { cmd: "secrets", provider } : null, [provider]);
  const [externalId, setExternalId] = useState("");
  const [reference, setReference] = useState("");
  const { busy, run } = useAction();
  const usable = (providers.data ?? []).filter((p) => p.kind !== "aegis-vault");
  const chosen = usable.find((p) => p.name === provider);
  return (
    <Sheet title="Link a provider item" onClose={onClose} wide>
      <form className="sheet-body" id="link-form" onSubmit={async (e) => {
        e.preventDefault();
        if (await run("link", { cmd: "link", reference: reference.trim(), provider, external_id: externalId.trim() }, `${reference} now resolves through ${provider}.`)) onDone();
      }}>
        <p className="muted">The value stays in the provider. <code>aegis run</code> fetches it when a process starts. Write-only providers (GitHub Actions secrets, Cloudflare Worker secrets) cannot be linked: their APIs never return values.</p>
        <Field id="lk-prov" label="Provider">
          <select id="lk-prov" value={provider} onChange={(e) => { setProvider(e.target.value); setExternalId(""); }} required>
            <option value="">Choose a provider</option>
            {usable.map((p) => <option key={p.name} value={p.name}>{p.name} ({p.kind})</option>)}
          </select>
        </Field>
        {chosen && !chosen.capabilities.capabilities.read && <p className="notice notice-warn">{chosen.kind} values cannot be read. Keep the source value in the vault or in a readable provider, and treat {chosen.kind} as a deployment target.</p>}
        <Field id="lk-id" label="Item" hint={chosen?.kind === "openbao" ? "path#field, or lease:<engine path>#<field> for dynamic credentials" : "As listed by the provider"}>
          <input id="lk-id" value={externalId} onChange={(e) => setExternalId(e.target.value)} list="lk-items" spellCheck={false} required />
          <datalist id="lk-items">{(items.data ?? []).filter((i) => i.external_id).map((i) => <option key={i.ref} value={i.external_id}>{i.environment}</option>)}</datalist>
        </Field>
        <Field id="lk-ref" label="Reference" hint="aegis://namespace/environment/name. The environment must match the item's.">
          <input id="lk-ref" value={reference} onChange={(e) => setReference(e.target.value)} placeholder="aegis://payments/production/stripe-key" spellCheck={false} required />
        </Field>
      </form>
      <footer className="sheet-foot">
        <button className="ghost" onClick={onClose}>Cancel</button>
        <button type="submit" form="link-form" disabled={busy !== null || !provider || !externalId.trim() || !reference.trim()}>Link</button>
      </footer>
    </Sheet>
  );
}

function ShareSheet({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [namespace, setNamespace] = useState("");
  const [project, setProject] = useState("");
  const { busy, run } = useAction();
  return (
    <Sheet title="Share a namespace" onClose={onClose}>
      <form className="sheet-body" id="share-form" onSubmit={async (e) => {
        e.preventDefault();
        if (await run("sh", { cmd: "share", namespace: namespace.trim(), project: project.trim() }, `${project} may now use references of ${namespace}.`)) onDone();
      }}>
        <p className="muted">The project's manifests and approved profiles may then receive every reference of the namespace. Share only what the project needs.</p>
        <Field id="sh-ns" label="Namespace"><input id="sh-ns" value={namespace} onChange={(e) => setNamespace(e.target.value)} spellCheck={false} required /></Field>
        <Field id="sh-p" label="With project"><input id="sh-p" value={project} onChange={(e) => setProject(e.target.value)} spellCheck={false} required /></Field>
      </form>
      <footer className="sheet-foot">
        <button className="ghost" onClick={onClose}>Cancel</button>
        <button type="submit" form="share-form" disabled={busy !== null || !namespace.trim() || !project.trim()}>Share</button>
      </footer>
    </Sheet>
  );
}

type Detail = { secret: S; versions: { version: number; created_at: string; source: string }[]; sources: Occ[]; same_value_locations: { project?: string; file: string; line?: number; name: string }[]; bindings: { project: string; key: string; environment: string; access: string }[]; services: string[] };
type Impact = { consumers: { project: string; relation: string; confidence: string; evidence?: string; worktrees: string[] }[]; note: string };

function SecretDetail({ reference, nav }: { reference: string; nav: Nav }) {
  const { data, error, loading } = useApi<Detail>({ cmd: "describe", target: reference });
  const impact = useApi<Impact>({ cmd: "impact", reference });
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
                <div><dt>Provider</dt><dd>{s.provider}{s.external_id && <> · <code>{s.external_id}</code></>}</dd></div>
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
  const { data, error, loading } = useApi<VarDetail>({ cmd: "describe", target: name });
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
