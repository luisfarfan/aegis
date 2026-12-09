import type { Nav } from "../App";
import { Badge, Page, Ref, Severity, State, shortPath, useApi } from "../ui";

type F = { id: number; kind: string; severity: string; file?: string; project?: string; line?: number; detector?: string; name?: string; message: string };
type Report = {
  findings: F[];
  duplicates: { value_group: string; names: string[]; projects: string[]; locations: unknown[] }[];
  conflicts: { project: string; environment: string; name: string; distinct_values: number; files: string[] }[];
  name_collisions: { name: string; distinct_values: number; projects: string[] }[];
  broken_refs: { project: string; key: string; environment: string; ref: string }[];
  unencrypted_files: string[];
  shared_across_environments: { value_group: string; production: Place[]; non_production: Place[] }[];
  ref_duplicates: { value_group: string; refs: string[] }[];
};
type Place = { kind: "ref" | "file"; label: string; environment: string };

function PlaceLabel({ p }: { p: Place }) {
  return <><Ref>{p.kind === "file" ? shortPath(p.label) : p.label}</Ref> <span className="muted small">{p.environment}</span></>;
}
type Ev = { id: number; ts: string; actor_kind: string; actor: string; action: string; target?: string; outcome: string; details?: { via?: string } };
type Chain = { events: number; valid: boolean; first_broken_id?: number };

export function Security({ nav }: { param: string; nav: Nav }) {
  const r = useApi<Report>({ cmd: "security" });
  const audit = useApi<Ev[]>({ cmd: "audit" });
  const chain = useApi<Chain>({ cmd: "audit_verify" });
  return (
    <Page title="Security audit" lede="What could leak, what is copied, and what happened. Findings name files and lines, never values.">
      <State loading={r.loading} error={r.error}>
        {r.data && (
          <>
            <h2>Findings</h2>
            <p className="muted">Review them, import credentials or mark false positives from <button className="link" onClick={() => nav("discovery")}>Discovery</button>.</p>
            {r.data.findings.length === 0 ? <p className="notice">No open findings.</p> : (
              <table className="grid" data-testid="findings">
                <thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Variable</th></tr></thead>
                <tbody>
                  {r.data.findings.map((f) => (
                    <tr key={f.id}>
                      <td><Severity level={f.severity} /></td>
                      <td>{f.message}{f.detector && <div className="muted small">detector: {f.detector}</div>}</td>
                      <td><Ref>{shortPath(f.file ?? "")}{f.line ? `:${f.line}` : ""}</Ref></td>
                      <td>{f.name ? <button className="link" onClick={() => nav("secrets/var:" + f.name)}>{f.name}</button> : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <h2>The same value under different names</h2>
            {r.data.duplicates.length === 0 ? <p className="notice">No duplicated values.</p> : (
              <ul className="plain" data-testid="duplicates">
                {r.data.duplicates.map((d) => <li key={d.value_group}>{d.names.join(", ")} <span className="muted">in {d.projects.join(", ") || "unassigned files"} · {d.locations.length} places</span></li>)}
              </ul>
            )}
            <h2>The same value in production and outside it</h2>
            <p className="muted">Informational. A production credential that also works in development widens who can use it. AEGIS does not split or rotate it for you: decide per credential.</p>
            {r.data.shared_across_environments.length === 0 ? <p className="notice">No value is shared between production and other environments.</p> : (
              <ul className="plain" data-testid="shared-envs">
                {r.data.shared_across_environments.map((g) => (
                  <li key={g.value_group}>
                    <Badge tone="warn">shared</Badge>{" "}
                    {g.production.map((p, i) => <span key={"p" + i}><PlaceLabel p={p} />{" "}</span>)}
                    <span className="muted">also in</span>{" "}
                    {g.non_production.map((p, i) => <span key={"n" + i}><PlaceLabel p={p} />{" "}</span>)}
                  </li>
                ))}
              </ul>
            )}
            {r.data.ref_duplicates.length > 0 && (
              <>
                <h2>References holding the same value</h2>
                <ul className="plain" data-testid="ref-duplicates">{r.data.ref_duplicates.map((d) => <li key={d.value_group}>{d.refs.map((x) => <span key={x}><Ref>{x}</Ref>{" "}</span>)}</li>)}</ul>
              </>
            )}
            {r.data.conflicts.length > 0 && (
              <>
                <h2>Conflicting values for one name</h2>
                <ul className="plain">{r.data.conflicts.map((c, i) => <li key={i}><strong>{c.name}</strong> has {c.distinct_values} different values in {c.project} ({c.environment})</li>)}</ul>
              </>
            )}
            {r.data.broken_refs.length > 0 && (
              <>
                <h2>Manifest references that point nowhere</h2>
                <ul className="plain">{r.data.broken_refs.map((b, i) => <li key={i}>{b.project} · {b.key} ({b.environment}) → <Ref>{b.ref}</Ref></li>)}</ul>
              </>
            )}
            {r.data.unencrypted_files.length > 0 && (
              <>
                <h2>Credential files in plaintext</h2>
                <ul className="plain">{r.data.unencrypted_files.map((f) => <li key={f}><Ref>{shortPath(f)}</Ref></li>)}</ul>
              </>
            )}
          </>
        )}
      </State>
      <h2>Activity</h2>
      {chain.data && (
        <p className={`notice ${chain.data.valid ? "" : "notice-error"}`} data-testid="chain">
          {chain.data.valid ? `Audit log intact: ${chain.data.events} events, hash chain verified.` : `Audit log was modified near event ${chain.data.first_broken_id}.`}
        </p>
      )}
      <State loading={audit.loading} error={audit.error}>
        <table className="grid compact" data-testid="audit">
          <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Outcome</th></tr></thead>
          <tbody>
            {audit.data?.map((e) => (
              <tr key={e.id}>
                <td>{new Date(e.ts).toLocaleString()}</td>
                <td>{e.actor} <span className="muted">({e.actor_kind}{e.details?.via ? ` · ${e.details.via}` : ""})</span></td>
                <td>{e.action}</td>
                <td>{e.target ? <Ref>{e.target}</Ref> : "—"}</td>
                <td><Badge tone={e.outcome === "ok" ? "seal" : e.outcome === "denied" ? "risk" : "warn"}>{e.outcome}</Badge></td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
    </Page>
  );
}
