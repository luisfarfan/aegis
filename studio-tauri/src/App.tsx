import { useEffect, useRef, useState, type JSX } from "react";
import { call } from "./api";
import { NotifyProvider, Ref, useApi } from "./ui";
import { Overview } from "./views/Overview";
import { Search, type Hit, openHit } from "./views/Search";
import { Discovery } from "./views/Discovery";
import { Projects } from "./views/Projects";
import { Secrets } from "./views/Secrets";
import { Graph } from "./views/Graph";
import { Providers } from "./views/Providers";
import { Agents } from "./views/Agents";
import { Policy } from "./views/Policy";
import { Security } from "./views/Security";
import { Backup } from "./views/Backup";
import { Health } from "./views/Health";
import { Onboarding } from "./views/Onboarding";

export type Nav = (route: string) => void;
type View = (p: { param: string; nav: Nav }) => JSX.Element;

const GROUPS: { label: string; routes: { id: string; label: string; view: View }[] }[] = [
  {
    label: "Inventory",
    routes: [
      { id: "overview", label: "Overview", view: Overview },
      { id: "search", label: "Search", view: Search },
      { id: "discovery", label: "Discovery", view: Discovery },
      { id: "projects", label: "Projects", view: Projects },
      { id: "secrets", label: "Secrets", view: Secrets },
      { id: "graph", label: "Dependency graph", view: Graph },
    ],
  },
  {
    label: "Access",
    routes: [
      { id: "agents", label: "Agents", view: Agents },
      { id: "policy", label: "Policy", view: Policy },
      { id: "providers", label: "Providers", view: Providers },
    ],
  },
  {
    label: "Safety",
    routes: [
      { id: "security", label: "Security audit", view: Security },
      { id: "backup", label: "Backup & recovery", view: Backup },
      { id: "health", label: "Isolation & health", view: Health },
    ],
  },
];
const ROUTES = GROUPS.flatMap((g) => g.routes);
const ALIASES: Record<string, string> = { sessions: "agents", settings: "health" };

function parse(): [string, string] {
  const h = decodeURIComponent(location.hash.replace(/^#\/?/, ""));
  const [r0, ...rest] = h.split("/");
  const r = ALIASES[r0] ?? r0;
  return [ROUTES.some((x) => x.id === r) ? r : "overview", rest.join("/")];
}

/** The search box on every page: names, refs, projects, providers and services. */
function CommandBar({ nav }: { nav: Nav }) {
  const [q, setQ] = useState("");
  const [hits, setHits] = useState<Hit[]>([]);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const typing = (e.target as HTMLElement)?.closest?.("input, textarea, select");
      if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && !typing)) {
        e.preventDefault();
        input.current?.focus();
        input.current?.select();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (q.trim().length < 2) {
      setHits([]);
      return;
    }
    const t = setTimeout(() => {
      call<Hit[]>({ cmd: "search", query: q })
        .then((h) => {
          setHits(h.slice(0, 8));
          setActive(0);
        })
        .catch(() => setHits([]));
    }, 140);
    return () => clearTimeout(t);
  }, [q]);
  const go = (h?: Hit) => {
    setOpen(false);
    if (h) openHit(h, nav);
    else if (q.trim()) nav("search/" + encodeURIComponent(q.trim()));
    input.current?.blur();
  };
  return (
    <div className="commandbar" role="search">
      <label htmlFor="cmdk" className="sr-only">Search everything</label>
      <input
        id="cmdk"
        ref={input}
        value={q}
        placeholder="Search variables, references, projects, providers…"
        autoComplete="off"
        spellCheck={false}
        role="combobox"
        aria-expanded={open && hits.length > 0}
        aria-controls="cmdk-list"
        aria-activedescendant={open && hits[active] ? `cmdk-${active}` : undefined}
        onChange={(e) => {
          setQ(e.target.value);
          setOpen(true);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 120)}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(a + 1, hits.length - 1)); }
          else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
          else if (e.key === "Enter") { e.preventDefault(); go(e.metaKey || e.ctrlKey ? undefined : hits[active]); }
          else if (e.key === "Escape") { setOpen(false); input.current?.blur(); }
        }}
      />
      <kbd className="cmdk-hint" aria-hidden="true">⌘K</kbd>
      {open && hits.length > 0 && (
        <ul className="cmdk-list" id="cmdk-list" role="listbox" data-testid="cmdk-results">
          {hits.map((h, i) => (
            <li key={i} id={`cmdk-${i}`} role="option" aria-selected={i === active} onMouseDown={(e) => { e.preventDefault(); go(h); }} onMouseEnter={() => setActive(i)}>
              <span className={`kind kind-${h.kind}`}>{h.kind}</span>
              <span className="cmdk-name">{h.kind === "secret" ? <Ref>{h.id}</Ref> : h.name.split(" ")[0]}</span>
              <span className="muted small">{[h.project, h.environment, h.provider].filter(Boolean).join(" · ")}</span>
            </li>
          ))}
          <li className="cmdk-all" role="option" aria-selected={false} onMouseDown={(e) => { e.preventDefault(); go(); }}>All results for “{q}”</li>
        </ul>
      )}
    </div>
  );
}

export function App() {
  const [[route, param], set] = useState(parse);
  const status = useApi<{ initialized: boolean }>({ cmd: "overview" });
  useEffect(() => {
    const on = () => set(parse());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const nav: Nav = (r) => (location.hash = "#/" + r);
  if (status.loading && !status.data) return <p className="boot" aria-busy="true">Opening AEGIS…</p>;
  if (status.data && status.data.initialized === false) {
    return (
      <NotifyProvider>
        <Onboarding onDone={() => { status.reload(); nav("overview"); }} />
      </NotifyProvider>
    );
  }
  const View = ROUTES.find((r) => r.id === route)!.view;
  return (
    <NotifyProvider>
      <div className="shell">
        <aside className="rail">
          <div className="mark">
            <span className="mark-glyph" aria-hidden="true" />
            <span className="mark-name">AEGIS Studio</span>
          </div>
          <nav aria-label="Sections">
            {GROUPS.map((g) => (
              <div key={g.label} className="rail-group">
                <p className="rail-label">{g.label}</p>
                <ul>
                  {g.routes.map((r) => (
                    <li key={r.id}>
                      <a href={`#/${r.id}`} aria-current={r.id === route ? "page" : undefined}>{r.label}</a>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>
          <p className="rail-foot">Values stay sealed. Studio shows names, places and relationships only.</p>
        </aside>
        <div className="workspace">
          <CommandBar nav={nav} />
          <main id="main">
            <View key={route + "/" + param} param={param} nav={nav} />
          </main>
        </div>
      </div>
    </NotifyProvider>
  );
}
