import { useEffect, useState } from "react";
import { type StudioMode, studioMode, transport } from "../api";
import type { Nav } from "../App";
import { Badge, Page, State, useApi } from "../ui";

type Check = { name: string; status: string; detail: string };
const LABELS: Record<string, string> = {
  home: "AEGIS home", vault: "Vault", identity: "Identity", registry: "Registry", audit_chain: "Audit log",
  agent_isolation: "Agent isolation", require_isolation: "Policy requires isolation", gateway: "Gateway", keychain: "Keychain",
};

export function Health(_: { param: string; nav: Nav }) {
  const doctor = useApi<Check[]>({ cmd: "doctor" });
  const iso = doctor.data?.find((c) => c.name === "agent_isolation");
  const [mode, setMode] = useState<StudioMode | null>(null);
  useEffect(() => { studioMode().then(setMode).catch(() => setMode(null)); }, []);
  return (
    <Page title="Isolation & health" lede="Whether agents can reach the vault, and whether the installation is sound.">
      <State loading={doctor.loading} error={doctor.error}>
        {iso && (
          <div className={`isolation isolation-${iso.status}`} data-testid="isolation">
            <h2>Agent isolation: {iso.status === "ok" ? "separate OS user" : "same OS user"}</h2>
            <p>{iso.detail}</p>
            {iso.status !== "ok" && (
              <p className="muted">In separate-user mode the vault belongs to a dedicated OS user and agents talk to it through the gateway socket. An agent then cannot read the identity, even with full access to your account. Setup: docs/isolation.md (needs an administrator to create the user).</p>
            )}
          </div>
        )}
        <h2>Checks</h2>
        <table className="grid" data-testid="doctor">
          <tbody>
            {doctor.data?.map((c) => (
              <tr key={c.name}>
                <td><Badge tone={c.status === "ok" ? "seal" : c.status === "fail" ? "risk" : "warn"}>{c.status}</Badge></td>
                <td>{LABELS[c.name] ?? c.name}</td>
                <td className="muted">{c.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      <h2>About</h2>
      <p className="muted" data-testid="studio-mode">
        AEGIS Studio, connected through the {transport}
        {mode?.mode === "owner" ? <> to the custodian's owner plane ({mode.socket}). Touch ID opens a 10-minute session; showing, copying or changing a value asks again.</> : <> to your own vault.</>}{" "}
        Studio returns a value only when you ask to show one; copies go to the clipboard without passing through this window. It never returns a session token or a provider credential.
      </p>
    </Page>
  );
}
