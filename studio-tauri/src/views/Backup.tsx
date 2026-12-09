import { useState } from "react";
import type { Nav } from "../App";
import { Badge, Confirm, Page, PathField, useAction, when } from "../ui";

type Manifest = { format: string; aegis_version: string; created_at: string; secrets: number; secret_versions: number; recipients: string[] };
type Check = { manifest: Manifest; readable_vault_files: number; vault_files: number };

export function Backup(_: { param: string; nav: Nav }) {
  const [dir, setDir] = useState("");
  const [file, setFile] = useState("");
  const [made, setMade] = useState<{ path: string; manifest: Manifest } | null>(null);
  const [check, setCheck] = useState<Check | null>(null);
  const { busy, run } = useAction();
  return (
    <Page title="Backup & recovery" lede="An encrypted copy of the vault and the registry. It is useless without your identity, so keep the two apart.">
      <h2>Create a backup</h2>
      <p className="muted">The backup is encrypted to this vault's identity (and any recovery key you add from the terminal). Agent sessions, approvals and profiles are not carried over: a restored vault starts with no agent access.</p>
      <div className="inline-form">
        <PathField id="bk-dir" label="Save into folder" value={dir} onChange={setDir} directory placeholder="/path/to/backups" />
        <div className="form-actions">
          <Confirm label="Create backup…" title="Create a backup?" confirmLabel="Create backup" disabled={!dir.trim() || busy !== null}
            consequence={<p>An encrypted file named <code>aegis-&lt;date&gt;.age</code> is written to <code>{dir}</code>. It contains every sealed value, encrypted; anyone with your identity can open it.</p>}
            onConfirm={async () => { const r = await run<{ path: string; manifest: Manifest }>("bk", { cmd: "backup_create", directory: dir.trim() }, (r) => `Backup written: ${r.manifest.secrets} secrets.`); if (r) { setMade(r); setFile(r.path); } }} />
        </div>
      </div>
      {made && (
        <p className="notice" data-testid="backup-made">Written to <code>{made.path}</code>: {made.manifest.secrets} secrets, {made.manifest.secret_versions} versions, format {made.manifest.format}.</p>
      )}

      <h2>Check a backup</h2>
      <p className="muted">Decrypts the backup in memory, checks every entry against its manifest and that every sealed file opens with this vault. Nothing is restored or written.</p>
      <div className="inline-form">
        <PathField id="bk-file" label="Backup file" value={file} onChange={setFile} directory={false} placeholder="/path/to/aegis-backup.age" />
        <div className="form-actions">
          <button disabled={!file.trim() || busy !== null} onClick={async () => { setCheck(null); const c = await run<Check>("vf", { cmd: "backup_verify", path: file.trim() }); if (c) setCheck(c); }}>Check backup</button>
        </div>
      </div>
      {check && (
        <div className={`notice ${check.readable_vault_files === check.vault_files ? "" : "notice-error"}`} data-testid="backup-check" role="status">
          <p><Badge tone={check.readable_vault_files === check.vault_files ? "seal" : "risk"}>{check.readable_vault_files === check.vault_files ? "intact" : "incomplete"}</Badge> {check.manifest.format} backup from {when(check.manifest.created_at)} (AEGIS {check.manifest.aegis_version}): {check.manifest.secrets} secrets, {check.manifest.secret_versions} versions. {check.readable_vault_files} of {check.vault_files} sealed files open with this vault.</p>
        </div>
      )}

      <h2>Recover on a new machine</h2>
      <ol className="steps-text">
        <li>Keep the identity export from <code>aegis key export</code> somewhere other than the backup, protected by its passphrase.</li>
        <li>On the new machine, in a terminal: <code>aegis restore --from &lt;backup&gt; --identity-export &lt;export&gt;</code>. Restore needs an empty AEGIS home and asks for the passphrase there, never in Studio.</li>
        <li>The restored vault gets a new identity. Export it again, review the restored policy, and issue new agent sessions.</li>
      </ol>
    </Page>
  );
}
