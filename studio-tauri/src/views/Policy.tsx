import { useState } from "react";
import type { Nav } from "../App";
import { Badge, Confirm, Page, PathField, State, useAction, useApi, when } from "../ui";

type Rule = { id: string; effect: string; principals: { kind: string; name?: string }[]; operations: string[]; environments: string[]; projects?: string[]; services?: string[]; require_approval?: boolean };
type Pol = { applied?: { sha256: string; applied_at: string; applied_by: string; rules: number } | null; policy: { default: string; require_isolation?: boolean; rules: Rule[] } };

export function Policy(_: { param: string; nav: Nav }) {
  const { data, error, loading, reload } = useApi<Pol>({ cmd: "policy" });
  const [path, setPath] = useState("");
  const { busy, run } = useAction();
  return (
    <Page title="Policy" lede="Who may do what. A request no rule allows is denied; you are never subject to the policy.">
      <State loading={loading} error={error}>
        {data && (
          <>
            <div className="card-sheet">
              <dl className="facts">
                <div><dt>Applied</dt><dd>{data.applied ? <>{when(data.applied.applied_at)} by {data.applied.applied_by} · <code>{data.applied.sha256.slice(0, 12)}</code></> : "No policy applied: every agent request is denied."}</dd></div>
                <div><dt>Unmatched requests</dt><dd><Badge tone={data.policy.default === "deny" ? "seal" : "risk"}>{data.policy.default}</Badge></dd></div>
                <div><dt>Isolation</dt><dd>{data.policy.require_isolation ? <Badge tone="seal">agents must run as another OS user</Badge> : <Badge tone="warn">not required</Badge>}</dd></div>
              </dl>
            </div>
            <h2>Rules</h2>
            {data.policy.rules.length === 0 ? <p className="notice">No rules.</p> : (
              <table className="grid" data-testid="policy-rules">
                <thead><tr><th>Rule</th><th>Effect</th><th>Who</th><th>Operations</th><th>Where</th></tr></thead>
                <tbody>
                  {data.policy.rules.map((r) => (
                    <tr key={r.id}>
                      <td><strong>{r.id}</strong>{r.require_approval && <div><Badge tone="warn">needs your approval</Badge></div>}</td>
                      <td><Badge tone={r.effect === "allow" ? "seal" : "risk"}>{r.effect}</Badge></td>
                      <td>{r.principals.map((p) => `${p.kind}${p.name ? " " + p.name : ""}`).join(", ") || "anyone"}</td>
                      <td>{r.operations.join(", ")}</td>
                      <td className="small">{[r.projects?.length ? "projects " + r.projects.join(", ") : "", r.environments.length ? "env " + r.environments.join(", ") : "", r.services?.length ? "services " + r.services.join(", ") : ""].filter(Boolean).join(" · ") || "everywhere"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </State>
      <h2>Apply a policy file</h2>
      <p className="muted">Policies are YAML files you keep in version control (see docs/policy.md). Applying one replaces the active policy; the previous one stays in the history.</p>
      <div className="inline-form">
        <PathField id="pol-path" label="Policy file" value={path} onChange={setPath} directory={false} placeholder="/path/to/policy.yaml" />
        <div className="form-actions">
          <Confirm label="Apply…" title="Apply this policy?" confirmLabel="Apply policy" disabled={!path.trim() || busy !== null}
            consequence={<p>Every agent request is decided by the rules in <code>{path}</code> from now on. Sessions and approvals already granted stay, but the new rules apply to their next request.</p>}
            onConfirm={async () => { if (await run("apply", { cmd: "policy_apply", path: path.trim() }, (a: { rules: number }) => `Policy applied: ${a.rules} rules.`)) { setPath(""); reload(); } }} />
        </div>
      </div>
    </Page>
  );
}
