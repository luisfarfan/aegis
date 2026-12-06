import { useState } from "react";
import type { ProviderConfig } from "../api";
import type { Nav } from "../App";
import { Badge, Confirm, Field, Page, PathField, Sheet, State, useAction, useApi, when } from "../ui";

type Caps = { discovery: boolean; list_metadata: boolean; read: boolean; write: boolean; rotate: boolean; dynamic_credentials: boolean; revoke: boolean };
type P = { name: string; kind: string; status: string; last_checked?: string; last_error?: string; items: number; capabilities: { capabilities: Caps; notes: string[] } };
type Lease = { lease_id: string; provider: string; path: string; obtained_at: string; expires_at?: string; revoked_at?: string; last_error?: string };
const CAP_LABELS: [keyof Caps, string][] = [["list_metadata", "List names"], ["read", "Read values"], ["dynamic_credentials", "Dynamic credentials"], ["write", "Write"]];

export function Providers(_: { param: string; nav: Nav }) {
  const { data, error, loading, reload } = useApi<P[]>({ cmd: "providers" });
  const leases = useApi<Lease[]>({ cmd: "leases" });
  const { busy, run } = useAction();
  const [adding, setAdding] = useState(false);
  const outstanding = (leases.data ?? []).filter((l) => !l.revoked_at);
  return (
    <Page
      title="Providers"
      lede="Where values live. AEGIS lists metadata from remote providers and reads a value only when a linked reference is injected. It never writes, rotates or deletes there."
      actions={<><button className="ghost" disabled={busy !== null} onClick={async () => { if (await run("sync", { cmd: "provider_sync" }, (r: { ok: boolean }[]) => `Listed ${r.filter((x) => x.ok).length} of ${r.length} providers.`)) reload(); }}>Refresh all</button><button onClick={() => setAdding(true)}>Add a provider…</button></>}
    >
      <State loading={loading} error={error}>
        <table className="grid" data-testid="providers">
          <thead>
            <tr><th>Provider</th><th>Kind</th><th>Status</th><th className="num">Items</th>{CAP_LABELS.map(([, l]) => <th key={l}>{l}</th>)}<th /></tr>
          </thead>
          <tbody>
            {data?.map((p) => (
              <tr key={p.name}>
                <td><strong>{p.name}</strong>{p.last_error && <div className="muted small">{p.last_error}</div>}{p.last_checked && <div className="muted small">checked {when(p.last_checked)}</div>}</td>
                <td>{p.kind}</td>
                <td><Badge tone={p.status === "ok" ? "seal" : p.status === "error" ? "risk" : "plain"}>{p.status}</Badge></td>
                <td className="num">{p.items}</td>
                {CAP_LABELS.map(([k]) => <td key={k} className="cap">{p.capabilities.capabilities[k] ? "yes" : <span className="muted">no</span>}</td>)}
                <td className="row-actions">
                  {p.kind !== "aegis-vault" && (
                    <>
                      <button className="ghost" disabled={busy !== null} onClick={async () => { if (await run("c" + p.name, { cmd: "provider_check", name: p.name }, (r: { items: number }) => `${p.name}: reachable, ${r.items} items visible.`)) reload(); else reload(); }}>Check</button>
                      <button className="ghost" disabled={busy !== null} onClick={async () => { await run("s" + p.name, { cmd: "provider_sync", name: p.name }, (r: { ok: boolean; items?: number; error?: string }[]) => r[0]?.ok ? `${p.name}: ${r[0].items} items listed.` : `${p.name}: ${r[0]?.error}`); reload(); }}>Refresh</button>
                      <Confirm label="Remove" tone="danger" title={`Remove ${p.name}?`} confirmLabel="Remove provider" disabled={busy !== null}
                        consequence={<p>AEGIS forgets this provider and its listed metadata. References linked to it stop resolving. Nothing changes in the provider itself.</p>}
                        onConfirm={async () => { if (await run("r" + p.name, { cmd: "provider_remove", name: p.name }, `Removed ${p.name}.`)) reload(); }} />
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="muted small">Credentials for remote providers are read from the environment that runs AEGIS (for example <code>BAO_TOKEN</code> or your AWS profile). AEGIS never stores them.</p>
      </State>

      <h2>Dynamic credentials</h2>
      <State loading={leases.loading} error={leases.error} empty={(leases.data?.length ?? 0) === 0 && "No OpenBao lease has been issued to aegis run."}>
        {outstanding.length > 0 && (
          <div className="notice notice-warn decide">
            <span>{outstanding.length} {outstanding.length === 1 ? "lease is" : "leases are"} still outstanding, usually from a run that was killed.</span>
            <Confirm label="Revoke outstanding" title="Revoke outstanding leases?" confirmLabel="Revoke" tone="danger" disabled={busy !== null}
              consequence={<p>OpenBao revokes the credentials of these leases now. A process still using them loses access.</p>}
              onConfirm={async () => { if (await run("lr", { cmd: "leases_revoke" }, (r: { revoked: number; failed: number }) => `Revoked ${r.revoked}; ${r.failed} could not be revoked.`)) leases.reload(); }} />
          </div>
        )}
        <table className="grid compact" data-testid="leases">
          <thead><tr><th>Engine path</th><th>Provider</th><th>Issued</th><th>Expires</th><th>State</th></tr></thead>
          <tbody>
            {leases.data?.map((l) => (
              <tr key={l.lease_id}><td><code>{l.path}</code></td><td>{l.provider}</td><td>{when(l.obtained_at)}</td><td>{when(l.expires_at)}</td><td>{l.revoked_at ? <Badge tone="seal">revoked</Badge> : <Badge tone="warn">outstanding</Badge>}</td></tr>
            ))}
          </tbody>
        </table>
      </State>
      {adding && <AddProvider onClose={() => setAdding(false)} onDone={() => { setAdding(false); reload(); }} />}
    </Page>
  );
}

const KINDS: { kind: ProviderConfig["kind"]; label: string; note: string }[] = [
  { kind: "dotenv", label: "Dotenv file", note: "Values read from a local .env file." },
  { kind: "sops", label: "SOPS file", note: "Decrypted by the sops binary with your keys. Top-level keys only." },
  { kind: "openbao", label: "OpenBao / Vault KV v2", note: "Token from BAO_TOKEN (or the variable you name). Supports dynamic credentials." },
  { kind: "aws-ssm", label: "AWS SSM Parameter Store", note: "Credentials from your AWS profile or environment." },
  { kind: "aws-secrets-manager", label: "AWS Secrets Manager", note: "Credentials from your AWS profile or environment." },
  { kind: "github", label: "GitHub Actions", note: "Names only: secret values are write-only." },
  { kind: "cloudflare", label: "Cloudflare Workers", note: "Names only: secret values are write-only." },
];

/** A typed form per kind; the core validates the result (https, no embedded credentials). */
function AddProvider({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [kind, setKind] = useState<ProviderConfig["kind"]>("openbao");
  const [name, setName] = useState("");
  const [f, setF] = useState<Record<string, string>>({});
  const set = (k: string) => (v: string) => setF((x) => ({ ...x, [k]: v }));
  const input = (k: string, label: string, hint?: string, placeholder?: string, required = true) => (
    <Field id={`pv-${k}`} label={label} hint={hint}><input id={`pv-${k}`} value={f[k] ?? ""} onChange={(e) => set(k)(e.target.value)} placeholder={placeholder} spellCheck={false} required={required} /></Field>
  );
  const opt = (k: string) => (f[k]?.trim() ? f[k].trim() : undefined);
  const config = (): ProviderConfig => {
    switch (kind) {
      case "dotenv": case "sops": return { kind, path: f.path ?? "" };
      case "openbao": return { kind, address: f.address ?? "", mount: opt("mount"), path_prefix: opt("path_prefix"), token_env: opt("token_env"), namespace: opt("namespace") };
      case "aws-ssm": return { kind, region: f.region ?? "", profile: opt("profile"), path_prefix: opt("path_prefix") };
      case "aws-secrets-manager": return { kind, region: f.region ?? "", profile: opt("profile"), name_prefix: opt("name_prefix") };
      case "github": return { kind, owner: f.owner ?? "", repo: opt("repo"), token_env: opt("token_env") };
      case "cloudflare": return { kind, account_id: f.account_id ?? "", token_env: opt("token_env") };
    }
  };
  const { busy, run } = useAction();
  return (
    <Sheet title="Add a provider" onClose={onClose} wide>
      <form className="sheet-body" id="prov-form" onSubmit={async (e) => {
        e.preventDefault();
        if (await run("add", { cmd: "provider_add", name: name.trim(), config: config() }, `Added ${name}. Check it, then refresh to list its items.`)) onDone();
      }}>
        <div className="field-row">
          <Field id="pv-kind" label="Kind">
            <select id="pv-kind" value={kind} onChange={(e) => { setKind(e.target.value as ProviderConfig["kind"]); setF({}); }}>
              {KINDS.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
            </select>
          </Field>
          <Field id="pv-name" label="Name" hint="Lowercase letters, digits, - and _."><input id="pv-name" value={name} onChange={(e) => setName(e.target.value)} pattern="[a-z0-9_-]{1,64}" spellCheck={false} required /></Field>
        </div>
        <p className="muted small">{KINDS.find((k) => k.kind === kind)?.note}</p>
        {(kind === "dotenv" || kind === "sops") && <PathField id="pv-path" label="File" value={f.path ?? ""} onChange={set("path")} directory={false} />}
        {kind === "openbao" && <>{input("address", "Address", "https, or http on 127.0.0.1 for a local dev server", "https://bao.example.internal:8200")}<div className="field-row">{input("mount", "KV mount", undefined, "secret", false)}{input("path_prefix", "Path prefix", undefined, "team/app", false)}</div><div className="field-row">{input("token_env", "Token variable", undefined, "BAO_TOKEN", false)}{input("namespace", "Namespace", undefined, "", false)}</div></>}
        {(kind === "aws-ssm" || kind === "aws-secrets-manager") && <div className="field-row">{input("region", "Region", undefined, "us-east-1")}{input("profile", "AWS profile", undefined, "default", false)}{kind === "aws-ssm" ? input("path_prefix", "Path prefix", undefined, "/app/", false) : input("name_prefix", "Name prefix", undefined, "app/", false)}</div>}
        {kind === "github" && <div className="field-row">{input("owner", "Owner")}{input("repo", "Repository", "Empty for organization secrets", "", false)}{input("token_env", "Token variable", undefined, "GITHUB_TOKEN", false)}</div>}
        {kind === "cloudflare" && <div className="field-row">{input("account_id", "Account id")}{input("token_env", "Token variable", undefined, "CLOUDFLARE_API_TOKEN", false)}</div>}
      </form>
      <footer className="sheet-foot">
        <button className="ghost" onClick={onClose}>Cancel</button>
        <button type="submit" form="prov-form" disabled={busy !== null || !name.trim()}>Add provider</button>
      </footer>
    </Sheet>
  );
}
