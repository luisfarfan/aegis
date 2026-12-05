import { useCallback, useEffect, useState, type ReactNode } from "react";
import { api, type Args } from "./api";

export function useApi<T>(cmd: string, args: Args = {}, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const load = useCallback(() => {
    setLoading(true);
    api<T>(cmd, args)
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e) => setError(String(e?.message ?? e)))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cmd, JSON.stringify(args), ...deps]);
  useEffect(load, [load]);
  return { data, error, loading, reload: load };
}

/** The stand-in for every secret value: Studio never receives or renders values. */
export function Seal({ label = "value sealed" }: { label?: string }) {
  return <span className="seal" role="img" aria-label={label} title="Values never leave the vault in Studio" />;
}

export function Ref({ children }: { children: ReactNode }) {
  return <code className="ref">{children}</code>;
}

export function Page({ title, lede, actions, children }: { title: string; lede?: string; actions?: ReactNode; children: ReactNode }) {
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

export function State({ loading, error, empty, children }: { loading: boolean; error: string | null; empty?: string | false; children: ReactNode }) {
  if (error) return <p className="notice notice-error" role="alert">Could not load this view: {error}</p>;
  if (loading) return <p className="notice" aria-busy="true">Loading…</p>;
  if (empty) return <p className="notice">{empty}</p>;
  return <>{children}</>;
}

export function Severity({ level }: { level: string }) {
  return <span className={`sev sev-${level}`}>{level}</span>;
}

export function Badge({ tone = "plain", children }: { tone?: "plain" | "seal" | "warn" | "risk"; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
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

/** Paths are shown relative to the lab/user root when they share a long common prefix. */
export function shortPath(p: string): string {
  const home = p.match(/^\/(Users|home)\/[^/]+\//);
  return home ? "~/" + p.slice(home[0].length) : p;
}
