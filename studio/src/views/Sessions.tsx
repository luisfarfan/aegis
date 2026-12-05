import { useState } from "react";
import { api } from "../api";
import type { Nav } from "../App";
import { Badge, Page, Ref, State, useApi } from "../ui";

type S = { id: string; kind: string; principal: string; scope: { projects: string[]; environments: string[]; services: string[] }; created_at: string; expires_at: string; status: string; note?: string };
type R = { id: string; principal: string; target_kind: string; target: string; operation: string; environment?: string; reason?: string; status: string; created_at: string };

export function Sessions(_: { param: string; nav: Nav }) {
  const sessions = useApi<S[]>("sessions");
  const requests = useApi<R[]>("requests");
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const act = async (cmd: string, id: string, question: string, done: string) => {
    if (!window.confirm(question)) return;
    setBusy(id);
    try {
      await api(cmd, { id });
      setMsg(done);
      sessions.reload();
      requests.reload();
    } catch (e: any) {
      setMsg(String(e?.message ?? e));
    } finally {
      setBusy(null);
    }
  };
  const scope = (s: S) => [s.scope.projects.join(", "), s.scope.environments.join(", "), s.scope.services.join(", ")].filter(Boolean).join(" / ") || "policy only";
  const pending = requests.data?.filter((r) => r.status === "pending") ?? [];
  return (
    <Page title="Agent sessions" lede="Agents act through sessions you issue. They can see metadata and call brokered services; they never receive values.">
      {msg && <p className="notice" role="status">{msg}</p>}
      <h2>Waiting for you</h2>
      <State loading={requests.loading} error={requests.error} empty={pending.length === 0 && "No access requests are waiting."}>
        <table className="grid" data-testid="pending-requests">
          <thead><tr><th>Agent</th><th>Wants to</th><th>On</th><th>Reason</th><th>Decision</th></tr></thead>
          <tbody>
            {pending.map((r) => (
              <tr key={r.id}>
                <td>{r.principal}</td>
                <td>{r.operation}</td>
                <td>{r.target_kind} <Ref>{r.target}</Ref>{r.environment ? ` in ${r.environment}` : ""}</td>
                <td>{r.reason ?? "—"}</td>
                <td className="decide">
                  <span className="muted small">Approve in a terminal: <code>aegis access approve {r.id}</code></span>
                  <button className="danger" disabled={busy === r.id} onClick={() => act("deny_request", r.id, `Deny ${r.principal}'s request to ${r.operation} ${r.target}?`, "Request denied.")}>Deny</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      <h2>Sessions</h2>
      <State loading={sessions.loading} error={sessions.error} empty={sessions.data?.length === 0 && "No sessions yet. Issue one with `aegis session create --agent <name>`."}>
        <table className="grid" data-testid="sessions">
          <thead><tr><th>Principal</th><th>Kind</th><th>Scope</th><th>Status</th><th>Expires</th><th /></tr></thead>
          <tbody>
            {sessions.data?.map((s) => (
              <tr key={s.id}>
                <td><strong>{s.principal}</strong><div className="muted small">{s.id}</div></td>
                <td>{s.kind}</td>
                <td>{scope(s)}</td>
                <td><Badge tone={s.status === "active" ? "seal" : "plain"}>{s.status}</Badge></td>
                <td>{new Date(s.expires_at).toLocaleString()}</td>
                <td>{s.status === "active" && <button className="danger" disabled={busy === s.id} onClick={() => act("revoke_session", s.id, `Revoke ${s.principal}'s session now? Upstream credentials are not rotated by this.`, "Session revoked.")}>Revoke</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
    </Page>
  );
}
