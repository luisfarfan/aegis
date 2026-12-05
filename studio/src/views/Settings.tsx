import { transport } from "../api";
import type { Nav } from "../App";
import { Badge, Page, State, useApi } from "../ui";

type Check = { name: string; status: string; detail: string };

export function Settings(_: { param: string; nav: Nav }) {
  const doctor = useApi<Check[]>("doctor");
  const policy = useApi<{ applied?: { sha256: string; applied_at: string; applied_by: string; rules: number } | null; policy: { default: string; rules: { id: string; effect: string; operations: string[]; environments: string[] }[] } }>("policy");
  return (
    <Page title="Settings" lede="Installation health, isolation level and the active access policy. Change them from the terminal; Studio shows the result.">
      <h2>Health</h2>
      <State loading={doctor.loading} error={doctor.error}>
        <table className="grid" data-testid="doctor">
          <tbody>
            {doctor.data?.map((c) => (
              <tr key={c.name}>
                <td><Badge tone={c.status === "ok" ? "seal" : c.status === "fail" ? "risk" : "warn"}>{c.status}</Badge></td>
                <td>{c.name}</td>
                <td className="muted">{c.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      <h2>Access policy</h2>
      <State loading={policy.loading} error={policy.error}>
        {policy.data && (
          <>
            <p>
              {policy.data.applied ? `Applied ${new Date(policy.data.applied.applied_at).toLocaleString()} by ${policy.data.applied.applied_by}.` : "No policy applied: everything except you is denied."} Default for unmatched requests: <strong>{policy.data.policy.default}</strong>.
            </p>
            <table className="grid">
              <thead><tr><th>Rule</th><th>Effect</th><th>Operations</th><th>Environments</th></tr></thead>
              <tbody>
                {policy.data.policy.rules.map((r) => (
                  <tr key={r.id}><td>{r.id}</td><td><Badge tone={r.effect === "allow" ? "seal" : "risk"}>{r.effect}</Badge></td><td>{r.operations.join(", ")}</td><td>{r.environments.join(", ") || "any"}</td></tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </State>
      <h2>About</h2>
      <p className="muted">AEGIS Studio 1.0.0, connected through the {transport}. Studio has no command that returns a secret value.</p>
    </Page>
  );
}
