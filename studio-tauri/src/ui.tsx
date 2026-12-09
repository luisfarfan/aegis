import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { call, inTauri, pickPath, type Req } from "./api";

/** Load one request; reload when `deps` change. */
export function useApi<T>(req: Req | null, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(req !== null);
  const key = JSON.stringify(req);
  const load = useCallback(() => {
    if (!req) return;
    setLoading(true);
    call<T>(req)
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => setError(String(e?.message ?? e)))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, ...deps]);
  useEffect(load, [load]);
  return { data, error, loading, reload: load };
}

// ---------------------------------------------------------------- feedback

type Note = { id: number; tone: "ok" | "error"; text: string };
const NoteCtx = createContext<(tone: Note["tone"], text: string) => void>(() => {});
export const useNotify = () => useContext(NoteCtx);

/** Status messages from actions: announced politely, dismissed after a while. */
export function NotifyProvider({ children }: { children: ReactNode }) {
  const [notes, setNotes] = useState<Note[]>([]);
  const seq = useRef(0);
  const notify = useCallback((tone: Note["tone"], text: string) => {
    const id = ++seq.current;
    setNotes((n) => [...n.slice(-2), { id, tone, text }]);
    setTimeout(() => setNotes((n) => n.filter((x) => x.id !== id)), tone === "error" ? 9000 : 4500);
  }, []);
  return (
    <NoteCtx.Provider value={notify}>
      {children}
      <div className="notes" role="status" aria-live="polite" data-testid="notes">
        {notes.map((n) => (
          <p key={n.id} className={`note note-${n.tone}`}>{n.text}</p>
        ))}
      </div>
    </NoteCtx.Provider>
  );
}

/** Run an action with a busy flag and a status message; returns the result or null. */
export function useAction() {
  const notify = useNotify();
  const [busy, setBusy] = useState<string | null>(null);
  const run = async <T,>(key: string, req: Req, done?: string | ((t: T) => string)): Promise<T | null> => {
    setBusy(key);
    try {
      const r = await call<T>(req);
      if (done) notify("ok", typeof done === "function" ? done(r) : done);
      return r;
    } catch (e: any) {
      notify("error", String(e?.message ?? e));
      return null;
    } finally {
      setBusy(null);
    }
  };
  return { busy, run };
}

// ---------------------------------------------------------------- dialogs

/** A modal sheet. Focus moves into it; Escape and the backdrop close it. */
// Open sheets, innermost last: Escape closes only the one on top.
const openSheets: symbol[] = [];

export function Sheet({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  close.current = onClose;
  const titleId = useId();
  useEffect(() => {
    const me = Symbol();
    openSheets.push(me);
    const prev = document.activeElement as HTMLElement | null;
    const first = ref.current?.querySelector<HTMLElement>("input, select, textarea, button:not(.sheet-close)");
    (first ?? ref.current)?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && openSheets[openSheets.length - 1] === me) {
        e.stopPropagation();
        close.current();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      openSheets.splice(openSheets.indexOf(me), 1);
      prev?.focus?.();
    };
  }, []);
  return (
    <div className="backdrop" onMouseDown={(e) => e.target === e.currentTarget && close.current()}>
      <div className={`sheet ${wide ? "sheet-wide" : ""}`} role="dialog" aria-modal="true" aria-labelledby={titleId} ref={ref} tabIndex={-1}>
        <header className="sheet-head">
          <h2 id={titleId}>{title}</h2>
          <button className="ghost sheet-close" onClick={onClose} aria-label="Close">Close</button>
        </header>
        {children}
      </div>
    </div>
  );
}

/** A button that asks before acting. `consequence` says what will happen, in full. */
export function Confirm({ label, title, consequence, confirmLabel, tone = "plain", disabled, onConfirm }: {
  label: string;
  title: string;
  consequence: ReactNode;
  confirmLabel: string;
  tone?: "plain" | "danger";
  disabled?: boolean;
  onConfirm: () => void | Promise<unknown>;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button className={tone === "danger" ? "danger" : ""} disabled={disabled} onClick={() => setOpen(true)}>{label}</button>
      {open && (
        <Sheet title={title} onClose={() => setOpen(false)}>
          <div className="sheet-body">{consequence}</div>
          <footer className="sheet-foot">
            <button className="ghost" onClick={() => setOpen(false)}>Cancel</button>
            <button
              className={tone === "danger" ? "danger solid" : ""}
              onClick={async () => {
                await onConfirm();
                setOpen(false);
              }}
            >
              {confirmLabel}
            </button>
          </footer>
        </Sheet>
      )}
    </>
  );
}

// ---------------------------------------------------------------- inputs

export function Field({ label, hint, children, id }: { label: string; hint?: ReactNode; children: ReactNode; id: string }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children}
      {hint && <p className="field-hint" id={`${id}-hint`}>{hint}</p>}
    </div>
  );
}

/** Absolute path input; in the desktop app a native picker fills it. */
export function PathField({ id, label, value, onChange, directory, hint, placeholder }: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  directory: boolean;
  hint?: ReactNode;
  placeholder?: string;
}) {
  return (
    <Field id={id} label={label} hint={hint}>
      <div className="path-field">
        <input id={id} value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder ?? (directory ? "/path/to/your/code" : "/path/to/file")} spellCheck={false} aria-describedby={hint ? `${id}-hint` : undefined} />
        {inTauri && (
          <button type="button" className="ghost" onClick={async () => {
            const p = await pickPath({ directory, title: label });
            if (p) onChange(p);
          }}>Choose…</button>
        )}
      </div>
    </Field>
  );
}

// ---------------------------------------------------------------- display

/** The stand-in for every secret value: Studio never receives or renders values. */
export function Seal({ label = "value sealed" }: { label?: string }) {
  return <span className="seal" role="img" aria-label={label} title="Values never leave the vault in Studio" />;
}

export function Ref({ children }: { children: ReactNode }) {
  return <code className="ref">{children}</code>;
}

export function Page({ title, lede, actions, children }: { title: string; lede?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="page" aria-labelledby="page-title">
      <header className="page-head">
        <div>
          <h1 id="page-title">{title}</h1>
          {lede && <p className="lede">{lede}</p>}
        </div>
        {actions && <div className="page-actions">{actions}</div>}
      </header>
      {children}
    </section>
  );
}

export function State({ loading, error, empty, children }: { loading: boolean; error: string | null; empty?: ReactNode | false; children: ReactNode }) {
  if (error) return <p className="notice notice-error" role="alert">Could not load this: {error}</p>;
  if (loading) return <p className="notice" aria-busy="true">Loading…</p>;
  if (empty) return <div className="notice empty">{empty}</div>;
  return <>{children}</>;
}

export function Severity({ level }: { level: string }) {
  return <span className={`sev sev-${level}`}>{level}</span>;
}

export function Badge({ tone = "plain", children }: { tone?: "plain" | "seal" | "warn" | "risk"; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

/** Determinate when a total is known, else an indeterminate bar. */
export function Progress({ value, max, label }: { value: number; max: number; label: string }) {
  const pct = max > 0 ? Math.min(100, Math.round((value / max) * 100)) : null;
  return (
    <div className="progress" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={max || undefined} aria-valuenow={max ? value : undefined}>
      <div className={`progress-fill ${pct === null ? "indeterminate" : ""}`} style={pct === null ? undefined : { width: `${pct}%` }} />
    </div>
  );
}

/** Long lists show their first rows and say how many more there are. */
export function Clipped<T>({ items, limit = 8, render, testId }: { items: T[]; limit?: number; render: (t: T, i: number) => ReactNode; testId?: string }) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, limit);
  return (
    <>
      <ul className="plain" data-testid={testId}>{shown.map((t, i) => <li key={i}>{render(t, i)}</li>)}</ul>
      {items.length > limit && (
        <button className="ghost more" onClick={() => setAll(!all)} aria-expanded={all}>
          {all ? "Show fewer" : `Show all ${items.length}`}
        </button>
      )}
    </>
  );
}

/** Paths are shown relative to the user's home. */
export function shortPath(p: string): string {
  const home = p.match(/^\/(Users|home)\/[^/]+\//);
  return home ? "~/" + p.slice(home[0].length) : p;
}

export function when(ts?: string | null): string {
  return ts ? new Date(ts).toLocaleString() : "—";
}

export const TTL_CHOICES: [number, string][] = [
  [900, "15 minutes"],
  [3600, "1 hour"],
  [8 * 3600, "8 hours"],
  [86400, "1 day"],
];
