import { useState } from "react";
import type { Nav } from "../App";
import { Badge, Confirm, Page, Ref, State, TTL_CHOICES, useAction, useApi, when } from "../ui";

type S = { id: string; kind: string; principal: string; scope: { projects: string[]; environments: string[]; services: string[] }; created_at: string; expires_at: string; status: string; note?: string };
type R = { id: string; principal: string; target_kind: string; target: string; operation: string; environment?: string; reason?: string; status: string; created_at: string; decided_at?: string; service_operation?: string; method?: string; manifest?: string; expires_at?: string };
type Profile = { id: string; project: string; profile: string; environment: string; command: string[]; mapping: { key: string; ref?: string }[]; sha256: string; approved_at: string; revoked_at?: string };

const OPS: Record<string, string> = { "service.invoke": "call", "runtime.inject": "run with", "secret.describe": "describe", "inventory.read": "read the inventory of" };

/** One sentence: exactly what approving grants. */
function what(r: R) {
  if (r.service_operation) return <>call <strong>{r.target}.{r.service_operation}</strong>{r.method && <> ({r.method})</>}</>;
  return <>{OPS[r.operation] ?? r.operation} <Ref>{r.target}</Ref></>;
}

export function Agents(_: { param: string; nav: Nav }) {
  const sessions = useApi<S[]>({ cmd: "sessions" });
  const requests = useApi<R[]>({ cmd: "requests" });
  const profiles = useApi<Profile[]>({ cmd: "profiles" });
  const { busy, run } = useAction();
  const [ttl, setTtl] = useState<Record<string, number>>({});
  const reload = () => { sessions.reload(); requests.reload(); profiles.reload(); };
  const scope = (s: S) => [s.scope.projects.join(", "), s.scope.environments.join(", "), s.scope.services.join(", ")].filter(Boolean).join(" / ") || "policy only";
  const pending = requests.data?.filter((r) => r.status === "pending") ?? [];
  const decided = requests.data?.filter((r) => r.status !== "pending").slice(0, 20) ?? [];
  return (
    <Page title="Agents" lede="Agents act through sessions you issue. They see metadata, call brokered services and run approved profiles; they never receive a value.">
      <h2>Waiting for your decision</h2>
      <State loading={requests.loading} error={requests.error} empty={pending.length === 0 && "No requests are waiting."}>
        <ul className="requests" data-testid="pending-requests">
          {pending.map((r) => {
            const t = ttl[r.id] ?? 3600;
            return (
              <li key={r.id} className="request">
                <div>
                  <p className="request-what"><strong>{r.principal}</strong> wants to {what(r)}{r.environment && <> in <strong>{r.environment}</strong></>}</p>
                  <p className="muted small">{r.reason ? `“${r.reason}”` : "No reason given"} · asked {when(r.created_at)}{r.manifest && <> · service definition {r.manifest}</>}</p>
                </div>
                <div className="request-actions">
                  <label className="sr-only" htmlFor={`ttl-${r.id}`}>Approval lasts</label>
                  <select id={`ttl-${r.id}`} value={t} onChange={(e) => setTtl((x) => ({ ...x, [r.id]: Number(e.target.value) }))}>
                    {TTL_CHOICES.map(([s, l]) => <option key={s} value={s}>for {l}</option>)}
                  </select>
                  <Confirm label="Approve" title="Approve this request?" confirmLabel="Approve" disabled={busy !== null}
                    consequence={<p><strong>{r.principal}</strong> will be able to {what(r)}{r.environment && <> in {r.environment}</>} for {TTL_CHOICES.find(([s]) => s === t)?.[1]}. Only this operation is approved{r.manifest ? ", and only while the service definition stays unchanged" : ""}. The agent still never receives a credential.</p>}
                    onConfirm={async () => { if (await run("a" + r.id, { cmd: "request_approve", id: r.id, ttl_secs: t }, "Approved.")) reload(); }} />
                  <button className="danger" disabled={busy !== null} onClick={async () => { if (await run("d" + r.id, { cmd: "request_deny", id: r.id }, "Denied.")) reload(); }}>Deny</button>
                </div>
              </li>
            );
          })}
        </ul>
      </State>

      <h2>Sessions</h2>
      <State loading={sessions.loading} error={sessions.error} empty={sessions.data?.length === 0 && <>No sessions yet. Issue one in a terminal with <code>aegis session create --agent &lt;name&gt;</code>: its token is a credential, so Studio never displays it.</>}>
        <table className="grid" data-testid="sessions">
          <thead><tr><th>Principal</th><th>Kind</th><th>Scope</th><th>Status</th><th>Expires</th><th /></tr></thead>
          <tbody>
            {sessions.data?.map((s) => (
              <tr key={s.id}>
                <td><strong>{s.principal}</strong><div className="muted small">{s.id}</div></td>
                <td>{s.kind}</td>
                <td>{scope(s)}</td>
                <td><Badge tone={s.status === "active" ? "seal" : "plain"}>{s.status}</Badge></td>
                <td>{when(s.expires_at)}</td>
                <td className="row-actions">{s.status === "active" && (
                  <Confirm label="Revoke" tone="danger" title={`Revoke ${s.principal}'s session?`} confirmLabel="Revoke now" disabled={busy !== null}
                    consequence={<p>Every request with this session fails from now on, including approvals already granted to it. Upstream credentials are not rotated by this.</p>}
                    onConfirm={async () => { if (await run("r" + s.id, { cmd: "session_revoke", id: s.id }, "Session revoked.")) reload(); }} />
                )}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>

      <h2>Approved run profiles</h2>
      <State loading={profiles.loading} error={profiles.error} empty={profiles.data?.length === 0 && "No profile is approved. Review one from its project page."}>
        <table className="grid" data-testid="approved-profiles">
          <thead><tr><th>Project / profile</th><th>Environment</th><th>Command</th><th>References</th><th>State</th><th /></tr></thead>
          <tbody>
            {profiles.data?.map((p) => (
              <tr key={p.id}>
                <td><strong>{p.project}</strong> / {p.profile}<div className="muted small">snapshot {p.sha256.slice(0, 12)}</div></td>
                <td>{p.environment}</td>
                <td><code>{p.command.join(" ")}</code></td>
                <td>{p.mapping.filter((m) => m.ref).length}</td>
                <td>{p.revoked_at ? <Badge>revoked</Badge> : <Badge tone="seal">active</Badge>}</td>
                <td className="row-actions">{!p.revoked_at && (
                  <Confirm label="Revoke" tone="danger" title="Revoke this approval?" confirmLabel="Revoke" disabled={busy !== null}
                    consequence={<p>Agents can no longer run <code>{p.command.join(" ")}</code> for {p.project}.</p>}
                    onConfirm={async () => { if (await run("p" + p.id, { cmd: "profile_revoke", id: p.id }, "Approval revoked.")) reload(); }} />
                )}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>

      {decided.length > 0 && (
        <>
          <h2>Recent decisions</h2>
          <table className="grid compact" data-testid="decided-requests">
            <thead><tr><th>Agent</th><th>Request</th><th>Decision</th><th>Expires</th></tr></thead>
            <tbody>
              {decided.map((r) => (
                <tr key={r.id}><td>{r.principal}</td><td>{what(r)}{r.environment ? ` in ${r.environment}` : ""}</td><td><Badge tone={r.status === "approved" ? "seal" : r.status === "denied" ? "risk" : "plain"}>{r.status}</Badge></td><td>{when(r.expires_at)}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Page>
  );
}
