import type { Nav } from "../App";
import { Badge, Page, State, useApi } from "../ui";

type Caps = { discovery: boolean; list_metadata: boolean; read: boolean; write: boolean; rotate: boolean; dynamic_credentials: boolean; revoke: boolean };
type P = { name: string; kind: string; status: string; last_checked?: string; last_error?: string; items: number; capabilities: { capabilities: Caps; notes: string[] } };
const CAP_LABELS: [keyof Caps, string][] = [["list_metadata", "List names"], ["read", "Read values"], ["write", "Write"], ["rotate", "Rotate"], ["dynamic_credentials", "Dynamic credentials"]];

export function Providers(_: { param: string; nav: Nav }) {
  const { data, error, loading } = useApi<P[]>("providers");
  return (
    <Page title="Providers" lede="Where values live. AEGIS reads metadata from remote providers and never writes, rotates or deletes there.">
      <State loading={loading} error={error}>
        <table className="grid" data-testid="providers">
          <thead>
            <tr><th>Provider</th><th>Kind</th><th>Status</th><th className="num">Items</th>{CAP_LABELS.map(([, l]) => <th key={l}>{l}</th>)}</tr>
          </thead>
          <tbody>
            {data?.map((p) => (
              <tr key={p.name}>
                <td><strong>{p.name}</strong>{p.last_error && <div className="muted small">{p.last_error}</div>}</td>
                <td>{p.kind}</td>
                <td><Badge tone={p.status === "ok" ? "seal" : p.status === "error" ? "risk" : "plain"}>{p.status}</Badge></td>
                <td className="num">{p.items}</td>
                {CAP_LABELS.map(([k]) => <td key={k} className="cap">{p.capabilities.capabilities[k] ? "yes" : <span className="muted">no</span>}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
        <p className="muted small">Add providers with <code>aegis providers add</code>. Credentials for remote providers are read from your environment, never stored by AEGIS.</p>
      </State>
    </Page>
  );
}
