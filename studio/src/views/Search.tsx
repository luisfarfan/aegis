import { useState } from "react";
import type { Nav } from "../App";
import { Badge, Page, Ref, State, useApi } from "../ui";

export type Hit = { kind: string; id: string; name: string; project?: string; environment?: string; provider?: string };
const KINDS = ["", "variable", "secret", "project", "provider", "service"];

export function openHit(h: Hit, nav: Nav) {
  if (h.kind === "secret") nav("secrets/" + h.id);
  else if (h.kind === "variable") nav("secrets/var:" + h.name.split(" ")[0]);
  else if (h.kind === "project") nav("projects/" + h.id);
  else if (h.kind === "provider") nav("providers");
  else if (h.kind === "service") nav("agents");
}

export function Search({ param, nav }: { param: string; nav: Nav }) {
  const [text, setText] = useState(param);
  const [kind, setKind] = useState("");
  const [query, setQuery] = useState(param);
  const { data, error, loading } = useApi<Hit[]>(query.trim() ? { cmd: "search", query, kind: kind || undefined } : null, [query, kind]);
  const counts = (data ?? []).reduce<Record<string, number>>((m, h) => ((m[h.kind] = (m[h.kind] ?? 0) + 1), m), {});
  return (
    <Page title="Search" lede="Every name AEGIS knows: variables in files, secret references, projects, providers and services. Search never looks at values.">
      <form
        className="searchbar"
        role="search"
        onSubmit={(e) => {
          e.preventDefault();
          setQuery(text);
          history.replaceState(null, "", "#/search/" + encodeURIComponent(text));
        }}
      >
        <label htmlFor="q" className="sr-only">Search the inventory</label>
        <input id="q" value={text} onChange={(e) => setText(e.target.value)} placeholder="DATABASE_URL, stripe, aegis://shop/…" autoFocus spellCheck={false} />
        <label htmlFor="kind" className="sr-only">Kind</label>
        <select id="kind" value={kind} onChange={(e) => setKind(e.target.value)}>
          {KINDS.map((k) => (
            <option key={k} value={k}>{k ? k[0].toUpperCase() + k.slice(1) + "s" : "Everything"}</option>
          ))}
        </select>
        <button type="submit">Search</button>
      </form>
      {query.trim() === "" ? (
        <div className="notice empty">
          <p>Type a name or part of one. Prefixes work: “stri” finds STRIPE_SECRET_KEY. Several words narrow the results: “proxima stripe”.</p>
          <p className="muted small">Press ⌘K anywhere to search without leaving the page.</p>
        </div>
      ) : (
        <State loading={loading} error={error} empty={data?.length === 0 && <>No matches for “{query}”. Names are indexed by the last scan: run one from <a href="#/discovery">Discovery</a> if the file is new.</>}>
          <p className="muted small" data-testid="search-summary">
            {data?.length} results{Object.keys(counts).length > 1 && ": " + Object.entries(counts).map(([k, n]) => `${n} ${k}${n === 1 ? "" : "s"}`).join(", ")}
          </p>
          <table className="grid" data-testid="search-results">
            <thead><tr><th>Kind</th><th>Name</th><th>Project</th><th>Environment</th><th>Source</th></tr></thead>
            <tbody>
              {data?.map((h, i) => (
                <tr key={i} tabIndex={0} onClick={() => openHit(h, nav)} onKeyDown={(e) => e.key === "Enter" && openHit(h, nav)} className="clickable">
                  <td><span className={`kind kind-${h.kind}`}>{h.kind}</span></td>
                  <td>{h.kind === "secret" ? <Ref>{h.id}</Ref> : h.name.split(" ")[0]}</td>
                  <td>{h.project || "—"}</td>
                  <td>{h.environment || "—"}</td>
                  <td>{h.provider ? <Badge>{h.provider}</Badge> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </State>
      )}
    </Page>
  );
}
