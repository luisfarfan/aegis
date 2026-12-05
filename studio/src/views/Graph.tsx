import { useEffect, useMemo, useState } from "react";
import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, type SimulationNodeDatum } from "d3-force";
import type { Nav } from "../App";
import { Page, State, useApi } from "../ui";

type N = { id: string; kind: string; label: string };
type E = { source: string; target: string; rel: string; confidence: string };
type G = { nodes: N[]; edges: E[]; truncated: boolean };
type SN = N & SimulationNodeDatum;

const W = 1000;
const H = 640;

export function Graph({ param, nav }: { param: string; nav: Nav }) {
  const [focus, setFocus] = useState(param);
  const { data, error, loading } = useApi<G>("graph", { focus: focus || undefined }, [focus]);
  const [pos, setPos] = useState<Map<string, { x: number; y: number }>>(new Map());
  const [hover, setHover] = useState<string | null>(null);

  const kinds = useMemo(() => [...new Set(data?.nodes.map((n) => n.kind) ?? [])].sort(), [data]);

  useEffect(() => {
    if (!data) return;
    const nodes: SN[] = data.nodes.map((n) => ({ ...n }));
    const links = data.edges.map((e) => ({ ...e }));
    const sim = forceSimulation(nodes)
      .force("link", forceLink<SN, any>(links).id((d) => d.id).distance(46).strength(0.6))
      .force("charge", forceManyBody().strength(-90))
      .force("center", forceCenter(W / 2, H / 2))
      .force("collide", forceCollide(14))
      .stop();
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const ticks = Math.min(300, 60 + nodes.length);
    if (reduce) {
      for (let i = 0; i < ticks; i++) sim.tick();
      setPos(new Map(nodes.map((n) => [n.id, { x: n.x!, y: n.y! }])));
      return;
    }
    let i = 0;
    let raf = 0;
    const step = () => {
      for (let k = 0; k < 6 && i < ticks; k++, i++) sim.tick();
      setPos(new Map(nodes.map((n) => [n.id, { x: n.x!, y: n.y! }])));
      if (i < ticks) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [data]);

  const neighbours = useMemo(() => {
    if (!hover || !data) return null;
    const s = new Set([hover]);
    data.edges.forEach((e) => {
      if (e.source === hover) s.add(e.target);
      if (e.target === hover) s.add(e.source);
    });
    return s;
  }, [hover, data]);

  const open = (n: N) => {
    if (n.kind === "secret") nav("secrets/" + n.id.replace(/^secret:/, ""));
    else setFocus(n.id);
  };

  return (
    <Page
      title="Dependency graph"
      lede="How projects, variable names, stored references and services connect. Dashed lines are inferred from code; solid lines are confirmed by files or manifests."
      actions={focus ? <button className="ghost" onClick={() => setFocus("")}>Show everything</button> : undefined}
    >
      <State loading={loading} error={error} empty={data?.nodes.length === 0 && "Nothing to draw yet. Scan a root first."}>
        <div className="graph-wrap">
          <ul className="legend" aria-label="Node kinds">
            {kinds.map((k) => <li key={k}><span className={`dot node-${k}`} aria-hidden="true" />{k}</li>)}
          </ul>
          <svg viewBox={`0 0 ${W} ${H}`} className="graph" role="img" aria-label={`Graph with ${data?.nodes.length ?? 0} nodes and ${data?.edges.length ?? 0} links`} data-testid="graph">
            <g>
              {data?.edges.map((e, i) => {
                const a = pos.get(e.source);
                const b = pos.get(e.target);
                if (!a || !b) return null;
                const dim = neighbours && !(neighbours.has(e.source) && neighbours.has(e.target));
                return <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={`edge rel-${e.rel} ${e.confidence === "inferred" ? "inferred" : ""} ${dim ? "dim" : ""}`} />;
              })}
            </g>
            <g>
              {data?.nodes.map((n) => {
                const p = pos.get(n.id);
                if (!p) return null;
                const dim = neighbours && !neighbours.has(n.id);
                return (
                  <g
                    key={n.id}
                    transform={`translate(${p.x},${p.y})`}
                    className={`node node-${n.kind} ${dim ? "dim" : ""}`}
                    tabIndex={0}
                    role="button"
                    aria-label={`${n.kind} ${n.label}`}
                    onMouseEnter={() => setHover(n.id)}
                    onMouseLeave={() => setHover(null)}
                    onFocus={() => setHover(n.id)}
                    onBlur={() => setHover(null)}
                    onClick={() => open(n)}
                    onKeyDown={(e) => e.key === "Enter" && open(n)}
                  >
                    <circle r={n.kind === "project" ? 9 : 6} />
                    {(n.kind === "project" || hover === n.id || (neighbours?.has(n.id) ?? false)) && <text x={12} y={4}>{n.label}</text>}
                  </g>
                );
              })}
            </g>
          </svg>
          {data?.truncated && <p className="notice">Showing the first {data.nodes.length} nodes. Pick a project or reference to focus on.</p>}
        </div>
      </State>
    </Page>
  );
}
