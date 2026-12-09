import type { Nav } from "../App";
import { Page, State, useApi } from "../ui";

type O = Record<string, number | string | null>;

export function Overview({ nav }: { param: string; nav: Nav }) {
  const { data, error, loading } = useApi<O>({ cmd: "overview" });
  const n = (k: string) => Number(data?.[k] ?? 0);
  const attention = data
    ? [
        { k: "findings_high", label: "high-severity findings to review", to: "discovery" },
        { k: "broken_refs", label: "manifest references that point nowhere", to: "security" },
        { k: "missing_requirements", label: "variables a project needs but nothing provides", to: "projects" },
        { k: "duplicate_groups", label: "values copied under more than one name", to: "security" },
        { k: "pending_requests", label: "agent requests waiting for your decision", to: "agents" },
      ].filter((a) => n(a.k) > 0)
    : [];
  return (
    <Page title="Overview" lede={data?.last_scan ? `Last scan ${new Date(String(data.last_scan)).toLocaleString()}` : "No scan yet."}
      actions={<button className="ghost" onClick={() => nav("discovery")}>Scan and review</button>}>
      <State loading={loading} error={error}>
        <div className="ledger" data-testid="overview-ledger">
          <dl>
            <div><dt>Projects</dt><dd>{n("projects")}</dd></div>
            <div><dt>Worktrees</dt><dd>{n("worktrees")}</dd></div>
            <div><dt>Indexed files</dt><dd>{n("files")}</dd></div>
            <div><dt>Variable names</dt><dd>{n("variables")}</dd></div>
            <div><dt>Credentials found in files</dt><dd>{n("credentials")}</dd></div>
            <div><dt>Sealed in the vault</dt><dd className="sealed-count">{n("vault_secrets")}</dd></div>
            <div><dt>Remote items (metadata)</dt><dd>{n("remote_items")}</dd></div>
            <div><dt>Brokered services</dt><dd>{n("services")}</dd></div>
            <div><dt>Active agent sessions</dt><dd>{n("active_sessions")}</dd></div>
          </dl>
        </div>
        <h2>Needs attention</h2>
        {attention.length === 0 ? (
          <p className="notice">Nothing needs attention right now.</p>
        ) : (
          <ul className="attention" data-testid="attention">
            {attention.map((a) => (
              <li key={a.k}>
                <button className="link" onClick={() => nav(a.to)}>
                  <strong>{n(a.k)}</strong> {a.label}
                </button>
              </li>
            ))}
          </ul>
        )}
      </State>
    </Page>
  );
}
