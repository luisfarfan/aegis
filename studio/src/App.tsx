import { useEffect, useState } from "react";
import { Overview } from "./views/Overview";
import { Search } from "./views/Search";
import { Projects } from "./views/Projects";
import { Secrets } from "./views/Secrets";
import { Graph } from "./views/Graph";
import { Providers } from "./views/Providers";
import { Sessions } from "./views/Sessions";
import { Security } from "./views/Security";
import { Settings } from "./views/Settings";

export type Nav = (route: string) => void;

const ROUTES = [
  { id: "overview", label: "Overview", view: Overview },
  { id: "search", label: "Search", view: Search },
  { id: "projects", label: "Projects", view: Projects },
  { id: "secrets", label: "Secrets", view: Secrets },
  { id: "graph", label: "Dependency graph", view: Graph },
  { id: "providers", label: "Providers", view: Providers },
  { id: "sessions", label: "Agent sessions", view: Sessions },
  { id: "security", label: "Security audit", view: Security },
  { id: "settings", label: "Settings", view: Settings },
] as const;

function parse(): [string, string] {
  const h = decodeURIComponent(location.hash.replace(/^#\/?/, ""));
  const [r, ...rest] = h.split("/");
  return [ROUTES.some((x) => x.id === r) ? r : "overview", rest.join("/")];
}

export function App() {
  const [[route, param], set] = useState(parse);
  useEffect(() => {
    const on = () => set(parse());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const nav: Nav = (r) => (location.hash = "#/" + r);
  const View = ROUTES.find((r) => r.id === route)!.view;
  return (
    <div className="shell">
      <aside className="rail">
        <div className="mark">
          <span className="mark-glyph" aria-hidden="true" />
          <span className="mark-name">AEGIS Studio</span>
        </div>
        <nav aria-label="Sections">
          <ul>
            {ROUTES.map((r) => (
              <li key={r.id}>
                <a href={`#/${r.id}`} aria-current={r.id === route ? "page" : undefined}>
                  {r.label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <p className="rail-foot">Values stay sealed. Studio shows names, places and relationships only.</p>
      </aside>
      <main id="main">
        <View param={param} nav={nav} />
      </main>
    </div>
  );
}
