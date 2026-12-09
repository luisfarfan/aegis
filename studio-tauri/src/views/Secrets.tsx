import { useEffect, useState } from "react";
import type { Nav } from "../App";
import { SECRET_TYPES, type SecretType, copySecret, fileToB64, toB64, valuesAvailable } from "../api";
import { Badge, Clipped, Confirm, Field, Page, Ref, Seal, Sheet, State, shortPath, useAction, useApi, useNotify } from "../ui";

type S = { ref: string; name: string; namespace: string; environment: string; classification: string; provider: string; secret_type?: string; description?: string; tags: string[]; current_version?: number; value_readable: boolean; updated_at: string; verification: string; external_id?: string };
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
  const [adding, setAdding] = useState(false);
  const { busy, run } = useAction();
  const [filter, setFilter] = useState("");
  const refs = (data ?? []).filter((s) => s.ref.startsWith("aegis://") && (!filter || s.ref.includes(filter.toLowerCase())));
  const remote = (data ?? []).filter((s) => !s.ref.startsWith("aegis://")).length;
  return (
    <Page
      title="Secrets"
      lede="References stored in the vault or linked to a provider. Values stay sealed: agents never receive them, and Studio shows or copies one only when you ask and confirm."
      actions={<><button className="ghost" onClick={() => setSharing(true)}>Share a namespace…</button><button className="ghost" onClick={() => setLinking(true)}>Link a provider item…</button><button onClick={() => setAdding(true)}>New secret…</button></>}
    >
      <State loading={loading} error={error} empty={refs.length === 0 && !filter && <>No references yet. Import a dotenv file from <a href="#/discovery">Discovery</a> or a project page, or link an item a provider holds.</>}>
        <div className="toolbar">
          <label htmlFor="sfilter" className="sr-only">Filter references</label>
          <input id="sfilter" placeholder="Filter references" value={filter} onChange={(e) => setFilter(e.target.value)} spellCheck={false} />
          <span className="muted small">{refs.length} references · {remote} provider items listed as metadata</span>
        </div>
        <table className="grid" data-testid="secrets">
          <thead><tr><th>Reference</th><th>Environment</th><th>Source</th><th>Type</th><th>Classification</th><th>Value</th><th className="num">Version</th></tr></thead>
          <tbody>
            {refs.map((s) => (
              <tr key={s.ref} className="clickable" tabIndex={0} onClick={() => nav("secrets/" + s.ref)} onKeyDown={(e) => e.key === "Enter" && nav("secrets/" + s.ref)}>
                <td><Ref>{s.ref}</Ref></td>
                <td>{s.environment}</td>
                <td>{s.provider === "aegis-vault" ? "vault" : <>{s.provider} <span className="muted small">{s.external_id?.startsWith("lease:") ? "dynamic" : "linked"}</span></>}</td>
                <td>{(s.secret_type ?? "generic").replace(/_/g, " ")}</td>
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
      {adding && <PutSheet onClose={() => setAdding(false)} onDone={(r) => { setAdding(false); nav("secrets/" + r); }} />}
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

/** Store a value: typed, pasted or read from a file. It goes straight to the vault (over the
 *  owner plane after a Touch ID confirmation in separate-user mode); nothing is kept here. */
function PutSheet({ reference: fixed, type: currentType, onClose, onDone }: { reference?: string; type?: string; onClose: () => void; onDone: (ref: string) => void }) {
  const [reference, setReference] = useState(fixed ?? "");
  const [type, setType] = useState<SecretType | "">((currentType as SecretType) ?? "");
  const [description, setDescription] = useState("");
  const [value, setValue] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const { busy, run } = useAction();
  const fileLike = type === "certificate" || type === "private_key" || type === "file" || type === "service_account_json";
  const ready = reference.trim() && (value || file);
  return (
    <Sheet title={fixed ? "Store a new value" : "New secret"} onClose={() => { setValue(""); onClose(); }} wide>
      <form className="sheet-body" id="put-form" autoComplete="off" onSubmit={async (e) => {
        e.preventDefault();
        const value_b64 = file ? await fileToB64(file) : toB64(value);
        setValue("");
        const r = await run<{ ref: string; version: number }>("put", { cmd: "secret_put", reference: reference.trim(), secret_type: type || undefined, value_b64, description: description.trim() || undefined }, (x) => `${x.ref} is now at version ${x.version}.`);
        if (r) onDone(r.ref);
      }}>
        <p className="muted">The previous value stays as an earlier version; you can restore it. Projects that bind this reference receive the new value at their next <code>aegis run</code>.</p>
        {!fixed && (
          <Field id="put-ref" label="Reference" hint="aegis://namespace/environment/name">
            <input id="put-ref" value={reference} onChange={(e) => setReference(e.target.value)} placeholder="aegis://payments/development/stripe-key" spellCheck={false} required />
          </Field>
        )}
        <Field id="put-type" label="Type" hint="Certificates and private keys are checked for well-formed PEM blocks.">
          <select id="put-type" value={type} onChange={(e) => setType(e.target.value as SecretType | "")}>
            <option value="">{fixed ? "Keep the current type" : "generic"}</option>
            {SECRET_TYPES.map((t) => <option key={t} value={t}>{t.replace(/_/g, " ")}</option>)}
          </select>
        </Field>
        {fileLike || file ? (
          <Field id="put-file" label="File" hint="Read byte for byte; the file is not modified. Up to 1 MiB.">
            <input id="put-file" type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          </Field>
        ) : null}
        {!file && (
          <Field id="put-value" label="Value" hint="Hidden while you type. Studio keeps no copy.">
            {fileLike ? (
              <textarea id="put-value" className="mono secret-input" rows={6} value={value} onChange={(e) => setValue(e.target.value)} spellCheck={false} autoCorrect="off" autoCapitalize="off" />
            ) : (
              <input id="put-value" type="password" value={value} onChange={(e) => setValue(e.target.value)} spellCheck={false} autoComplete="new-password" />
            )}
          </Field>
        )}
        {!fixed && (
          <Field id="put-desc" label="Description (optional)">
            <input id="put-desc" value={description} onChange={(e) => setDescription(e.target.value)} />
          </Field>
        )}
      </form>
      <footer className="sheet-foot">
        <button className="ghost" onClick={() => { setValue(""); onClose(); }}>Cancel</button>
        <button type="submit" form="put-form" disabled={busy !== null || !ready}>Store</button>
      </footer>
    </Sheet>
  );
}

/** Show a value the owner asked to see. Hidden again after 30 s or when closed. */
function RevealSheet({ reference, version, onClose }: { reference: string; version?: number; onClose: () => void }) {
  const [value, setValue] = useState<string | null>(null);
  const [binary, setBinary] = useState(false);
  const [left, setLeft] = useState(30);
  const { busy, run } = useAction();
  useEffect(() => {
    if (value === null) return;
    if (left <= 0) { setValue(null); onClose(); return; }
    const t = setTimeout(() => setLeft((n) => n - 1), 1000);
    return () => clearTimeout(t);
  }, [value, left]);
  useEffect(() => () => setValue(null), []);
  return (
    <Sheet title={`Value of ${reference}${version ? ` (version ${version})` : ""}`} onClose={() => { setValue(null); onClose(); }} wide>
      <div className="sheet-body">
        {value === null ? (
          <>
            <p>Showing a value records <code>secret.reveal</code> in the audit log{" "}and, in separate-user mode, asks for Touch ID.</p>
            <p className="muted">Make sure nobody is looking at or recording your screen.</p>
          </>
        ) : binary ? (
          <p className="notice notice-warn">This value is binary. Use <code>aegis run</code> with <code>as: file</code> to give it to a process.</p>
        ) : (
          <>
            <pre className="revealed mono" data-testid="revealed">{value}</pre>
            <p className="muted small">Hidden in {left} s.</p>
          </>
        )}
      </div>
      <footer className="sheet-foot">
        <button className="ghost" onClick={() => { setValue(null); onClose(); }}>{value === null ? "Cancel" : "Hide"}</button>
        {value === null && (
          <button disabled={busy !== null} onClick={async () => {
            const r = await run<{ value_b64: string }>("reveal", { cmd: "secret_value", reference, version, purpose: "reveal" });
            if (!r) return;
            const bin = atob(r.value_b64);
            const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
            try { setValue(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { setBinary(true); setValue(""); }
            setLeft(30);
          }}>Show</button>
        )}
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
  const { data, error, loading, reload } = useApi<Detail>({ cmd: "describe", target: reference });
  const impact = useApi<Impact>({ cmd: "impact", reference });
  const s = data?.secret;
  const [putting, setPutting] = useState(false);
  const [revealing, setRevealing] = useState<{ version?: number } | null>(null);
  const { busy, run } = useAction();
  const notify = useNotify();
  const inVault = s?.provider === "aegis-vault";
  const copy = async (version?: number) => {
    try {
      const r = await copySecret(s!.ref, version);
      notify("ok", `Copied. Hidden from clipboard history; cleared in ${r.clear_after} s.`);
    } catch (e: any) {
      notify("error", String(e?.message ?? e));
    }
  };
  const consumers = impact.data?.consumers.length ?? 0;
  return (
    <Page title={s?.name ?? "Secret"} lede={s?.description ?? undefined} actions={<>
      <button className="ghost" onClick={() => nav("secrets")}>All secrets</button>
      {inVault && valuesAvailable && <button className="ghost" onClick={() => setRevealing({})}>Show…</button>}
      {inVault && valuesAvailable && <button className="ghost" onClick={() => copy()}>Copy</button>}
      {inVault && <button onClick={() => setPutting(true)}>New value…</button>}
    </>}>
      <State loading={loading} error={error}>
        {s && (
          <>
            <div className="card-sheet">
              <dl className="facts">
                <div><dt>Reference</dt><dd><Ref>{s.ref}</Ref></dd></div>
                <div><dt>Value</dt><dd><Seal /> <span className="muted">use <code>aegis run</code> to inject it into a process</span></dd></div>
                <div><dt>Type</dt><dd>{(s.secret_type ?? "generic").replace(/_/g, " ")}</dd></div>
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
            <table className="grid" data-testid="versions">
              <thead><tr><th className="num">Version</th><th>Created</th><th>Source</th><th>Value</th><th /></tr></thead>
              <tbody>{data!.versions.map((v) => (
                <tr key={v.version}>
                  <td className="num">{v.version}{v.version === s.current_version && <> <Badge>current</Badge></>}</td>
                  <td>{new Date(v.created_at).toLocaleString()}</td>
                  <td>{shortPath(v.source.replace(/^import:/, "imported from ").replace(/^rollback:/, "restored from version "))}</td>
                  <td><Seal /></td>
                  <td className="row-actions">
                    {inVault && valuesAvailable && <button className="ghost small" onClick={() => setRevealing({ version: v.version })}>Show…</button>}
                    {inVault && v.version !== s.current_version && (
                      <Confirm label="Restore" title={`Restore version ${v.version}?`} confirmLabel="Restore" disabled={busy !== null}
                        consequence={<p>Its value becomes a new version, {(s.current_version ?? 0) + 1}. Nothing is deleted: you can go back the same way.</p>}
                        onConfirm={async () => { if (await run("rb", { cmd: "secret_rollback", reference: s.ref, to: v.version }, `Version ${v.version} restored.`)) reload(); }} />
                    )}
                  </td>
                </tr>
              ))}</tbody>
            </table>
            <Destinations reference={s.ref} environment={s.environment} />
            <h2>Delete</h2>
            <p className="muted">{inVault ? "Deleting removes every stored version from the vault." : "Deleting removes the reference; the provider keeps its item."} {consumers > 0 && <>{consumers} project{consumers > 1 ? "s" : ""} still depend on it.</>}</p>
            <Confirm label="Delete…" tone="danger" title={`Delete ${s.ref}?`} confirmLabel="Delete permanently" disabled={busy !== null}
              consequence={<>
                <p>{inVault ? <>All {data!.versions.length} versions are overwritten and removed. <strong>This cannot be undone</strong> unless a backup holds them.</> : <>Only the reference goes; the item stays in {s.provider}.</>}</p>
                {consumers > 0 && <p className="notice notice-warn">Bindings and brokered services that use it are removed too, and their runs will fail until you bind another reference.</p>}
              </>}
              onConfirm={async () => { if (await run("del", { cmd: "secret_delete", reference: s.ref, force: consumers > 0 }, `${s.ref} deleted.`)) nav("secrets"); }} />
            {putting && <PutSheet reference={s.ref} type={s.secret_type} onClose={() => setPutting(false)} onDone={() => { setPutting(false); reload(); }} />}
            {revealing && <RevealSheet reference={s.ref} version={revealing.version} onClose={() => setRevealing(null)} />}
          </>
        )}
      </State>
    </Page>
  );
}

type Dest = { ref: string; provider: string; item: string; environment: string; status: string; pushed_at?: string; pushed_version?: number; last_error?: string };
type PlanRow = Dest & { state: "in_sync" | "drift" | "missing" | "unknown" | "conflict" | "error"; detail: string };
type ApplyRow = { ref: string; provider: string; item: string; before: string; outcome: string; detail: string };
const STATE_LABEL: Record<PlanRow["state"], string> = {
  in_sync: "in sync", drift: "out of date", missing: "not there yet", unknown: "pushed (cannot be verified)", conflict: "changed upstream", error: "error",
};

/** Where this value is deployed (ADR 0021). One source: this ref; destinations only receive. */
function Destinations({ reference, environment }: { reference: string; environment: string }) {
  const list = useApi<Dest[]>({ cmd: "destinations", reference });
  const providers = useApi<Prov[]>({ cmd: "providers" });
  const [plan, setPlan] = useState<PlanRow[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [provider, setProvider] = useState("");
  const [item, setItem] = useState("");
  const { busy, run } = useAction();
  const writable = (providers.data ?? []).filter((p) => ["aws-ssm", "aws-secrets-manager", "github", "cloudflare"].includes(p.kind));
  const rows: (Dest & Partial<PlanRow>)[] = (list.data ?? []).map((d) => ({ ...d, ...(plan?.find((p) => p.provider === d.provider && p.item === d.item) ?? {}) }));
  const needs = plan?.filter((p) => p.state === "drift" || p.state === "missing").length ?? 0;
  const conflicts = plan?.filter((p) => p.state === "conflict").length ?? 0;
  const check = async () => { const p = await run<PlanRow[]>("plan", { cmd: "sync_plan", reference }); if (p) setPlan(p); };
  const push = async (overwrite: boolean) => {
    const r = await run<ApplyRow[]>("apply", { cmd: "sync_apply", reference, overwrite_conflicts: overwrite || undefined }, (o) => `${o.filter((x) => x.outcome === "pushed").length} pushed, ${o.filter((x) => x.outcome === "skipped").length} skipped, ${o.filter((x) => x.outcome === "error").length} failed.`);
    if (r) { list.reload(); check(); }
  };
  return (
    <>
      <h2>Destinations</h2>
      <p className="muted">Stores this value is deployed to. This reference is the source; AEGIS pushes to them only when you say so, and never deletes anything there.</p>
      <State loading={list.loading} error={list.error} empty={rows.length === 0 && "Not deployed anywhere yet."}>
        <table className="grid compact" data-testid="destinations">
          <thead><tr><th>Provider</th><th>Item</th><th>State</th><th>Last push</th><th /></tr></thead>
          <tbody>
            {rows.map((d) => (
              <tr key={d.provider + d.item}>
                <td>{d.provider}</td>
                <td><Ref>{d.item}</Ref></td>
                <td>{d.state ? <span title={d.detail}>{STATE_LABEL[d.state]}</span> : <span className="muted">{d.status === "never" ? "never pushed" : d.status}</span>}</td>
                <td>{d.pushed_at ? new Date(d.pushed_at).toLocaleString() : "—"}</td>
                <td className="row-actions">
                  <Confirm label="Stop tracking" title={`Stop tracking ${d.provider}:${d.item}?`} confirmLabel="Stop tracking" disabled={busy !== null}
                    consequence={<p>The value stays in {d.provider}. AEGIS will no longer report or update it.</p>}
                    onConfirm={async () => { if (await run("rm", { cmd: "dest_remove", provider: d.provider, item: d.item }, "No longer tracked.")) { list.reload(); setPlan(null); } }} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      <div className="toolbar">
        <button className="ghost" onClick={() => setAdding(true)}>Add a destination…</button>
        {rows.length > 0 && <button className="ghost" disabled={busy !== null} onClick={check}>Check destinations</button>}
        {plan && needs > 0 && (
          <Confirm label={`Push to ${needs}`} title="Push this value?" confirmLabel="Push" disabled={busy !== null}
            consequence={<p>The current value goes to {needs} destination{needs > 1 ? "s" : ""} that are out of date or missing. In separate-user mode you confirm with Touch ID.</p>}
            onConfirm={() => push(false)} />
        )}
        {plan && conflicts > 0 && (
          <Confirm label={`Replace ${conflicts} changed upstream`} tone="danger" title="Replace values changed upstream?" confirmLabel="Replace"
            disabled={busy !== null}
            consequence={<p>{conflicts} destination{conflicts > 1 ? "s hold" : " holds"} a value AEGIS did not push. Replacing it may break whatever set it. Check with its owner first.</p>}
            onConfirm={() => push(true)} />
        )}
      </div>
      {adding && (
        <Sheet title="Add a destination" onClose={() => setAdding(false)}>
          <form className="sheet-body" id="dest-form" onSubmit={async (e) => {
            e.preventDefault();
            if (await run("add", { cmd: "dest_add", reference, provider, item: item.trim() }, `${reference} will be deployed to ${provider}:${item.trim()}.`)) { setAdding(false); setItem(""); list.reload(); setPlan(null); }
          }}>
            <p className="muted">Only the {environment} environment's items. Nothing is pushed until you check and push.</p>
            <Field id="dst-prov" label="Provider">
              <select id="dst-prov" value={provider} onChange={(e) => setProvider(e.target.value)} required>
                <option value="">Choose a provider</option>
                {writable.map((p) => <option key={p.name} value={p.name}>{p.name} ({p.kind})</option>)}
              </select>
            </Field>
            <Field id="dst-item" label="Item" hint="SSM: /path/name · Secrets Manager: name · GitHub: actions/secrets/NAME or environments/ENV/secrets/NAME · Cloudflare: SCRIPT/secrets/NAME">
              <input id="dst-item" value={item} onChange={(e) => setItem(e.target.value)} spellCheck={false} required />
            </Field>
          </form>
          <footer className="sheet-foot">
            <button className="ghost" onClick={() => setAdding(false)}>Cancel</button>
            <button type="submit" form="dest-form" disabled={busy !== null || !provider || !item.trim()}>Add</button>
          </footer>
        </Sheet>
      )}
    </>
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
