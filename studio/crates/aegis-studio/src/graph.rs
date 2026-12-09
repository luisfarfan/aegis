//! Force layout of the dependency graph, the same model Studio 2.1.0 used through d3-force:
//! links (distance 70, strength 0.5), many-body charge (−220), collision (radius 14) and
//! centering, with d3's alpha schedule. Pure and deterministic, so it runs on a background
//! thread and is tested without a window.

use serde_json::Value;

pub const LINK_DISTANCE: f32 = 70.0;
pub const LINK_STRENGTH: f32 = 0.5;
pub const CHARGE: f32 = -220.0;
pub const COLLIDE: f32 = 14.0;
/// A weak pull toward the centre (d3 `forceX`/`forceY`), so components that share no edge
/// stay in view instead of drifting apart under the charge.
pub const GRAVITY: f32 = 0.06;
const VELOCITY_DECAY: f32 = 0.4;
const ALPHA_MIN: f32 = 0.001;

#[derive(Clone, Debug)]
pub struct Node {
    pub id: String,
    pub kind: String,
    pub label: String,
}

#[derive(Clone, Debug)]
pub struct Edge {
    pub a: usize,
    pub b: usize,
    pub inferred: bool,
}

/// A laid-out graph: nodes, edges between node indexes, and a position per node.
#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub pos: Vec<(f32, f32)>,
    /// Neighbour indexes per node (for hover and keyboard focus).
    pub adj: Vec<Vec<usize>>,
}

impl Layout {
    /// The `graph` answer minus hidden kinds; edges whose ends are hidden are dropped.
    pub fn from_graph(v: &Value, hidden: &[String]) -> Layout {
        let empty = vec![];
        let nodes: Vec<Node> = v["nodes"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .filter_map(|n| {
                let s = |k: &str| n[k].as_str().unwrap_or("").to_string();
                let kind = s("kind");
                (!hidden.contains(&kind)).then(|| Node {
                    id: s("id"),
                    kind,
                    label: s("label"),
                })
            })
            .collect();
        let index: std::collections::HashMap<&str, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.as_str(), i))
            .collect();
        let edges: Vec<Edge> = v["edges"]
            .as_array()
            .unwrap_or(&empty)
            .iter()
            .filter_map(|e| {
                let a = *index.get(e["source"].as_str()?)?;
                let b = *index.get(e["target"].as_str()?)?;
                (a != b).then(|| Edge {
                    a,
                    b,
                    inferred: e["confidence"].as_str() == Some("inferred"),
                })
            })
            .collect();
        let mut adj = vec![vec![]; nodes.len()];
        for e in &edges {
            adj[e.a].push(e.b);
            adj[e.b].push(e.a);
        }
        let pos = (0..nodes.len()).map(initial).collect();
        Layout {
            nodes,
            edges,
            pos,
            adj,
        }
    }

    /// Run the simulation to rest (as many ticks as 2.1.0: 60 + n, at most 300).
    pub fn settle(&mut self) {
        let ticks = (60 + self.nodes.len()).min(300);
        let decay = 1.0 - ALPHA_MIN.powf(1.0 / 300.0);
        let mut alpha = 1.0f32;
        let mut vel = vec![(0.0f32, 0.0f32); self.nodes.len()];
        let degree: Vec<f32> = self.adj.iter().map(|a| a.len().max(1) as f32).collect();
        for _ in 0..ticks {
            alpha += (0.0 - alpha) * decay;
            self.link(&mut vel, &degree, alpha);
            self.charge(&mut vel, alpha);
            self.collide(&mut vel);
            for (p, v) in self.pos.iter().zip(vel.iter_mut()) {
                v.0 -= p.0 * GRAVITY * alpha;
                v.1 -= p.1 * GRAVITY * alpha;
            }
            for (p, v) in self.pos.iter_mut().zip(vel.iter_mut()) {
                v.0 *= 1.0 - VELOCITY_DECAY;
                v.1 *= 1.0 - VELOCITY_DECAY;
                p.0 += v.0;
                p.1 += v.1;
            }
            self.center();
        }
    }

    fn link(&self, vel: &mut [(f32, f32)], degree: &[f32], alpha: f32) {
        for e in &self.edges {
            let (s, t) = (e.a, e.b);
            let mut dx = self.pos[t].0 + vel[t].0 - self.pos[s].0 - vel[s].0;
            let mut dy = self.pos[t].1 + vel[t].1 - self.pos[s].1 - vel[s].1;
            if dx == 0.0 && dy == 0.0 {
                dx = jiggle(s + t);
                dy = jiggle(s * 31 + t);
            }
            let l = (dx * dx + dy * dy).sqrt();
            let k = (l - LINK_DISTANCE) / l * alpha * LINK_STRENGTH;
            let (fx, fy) = (dx * k, dy * k);
            let bias = degree[s] / (degree[s] + degree[t]);
            vel[t].0 -= fx * bias;
            vel[t].1 -= fy * bias;
            vel[s].0 += fx * (1.0 - bias);
            vel[s].1 += fy * (1.0 - bias);
        }
    }

    fn charge(&self, vel: &mut [(f32, f32)], alpha: f32) {
        let n = self.pos.len();
        for i in 0..n {
            for j in 0..n {
                if i == j {
                    continue;
                }
                let dx = self.pos[j].0 - self.pos[i].0;
                let dy = self.pos[j].1 - self.pos[i].1;
                let l = (dx * dx + dy * dy).max(1.0);
                let w = CHARGE * alpha / l;
                vel[i].0 += dx * w;
                vel[i].1 += dy * w;
            }
        }
    }

    fn collide(&self, vel: &mut [(f32, f32)]) {
        let n = self.pos.len();
        let r2 = COLLIDE * 2.0;
        for i in 0..n {
            for j in (i + 1)..n {
                let dx = self.pos[i].0 + vel[i].0 - self.pos[j].0 - vel[j].0;
                let dy = self.pos[i].1 + vel[i].1 - self.pos[j].1 - vel[j].1;
                let l2 = dx * dx + dy * dy;
                if l2 >= r2 * r2 {
                    continue;
                }
                let (dx, dy, l) = if l2 == 0.0 {
                    let (x, y) = (jiggle(i), jiggle(j + 7));
                    (x, y, (x * x + y * y).sqrt())
                } else {
                    (dx, dy, l2.sqrt())
                };
                let k = (r2 - l) / l * 0.5;
                vel[i].0 += dx * k * 0.5;
                vel[i].1 += dy * k * 0.5;
                vel[j].0 -= dx * k * 0.5;
                vel[j].1 -= dy * k * 0.5;
            }
        }
    }

    fn center(&mut self) {
        let n = self.pos.len() as f32;
        if n == 0.0 {
            return;
        }
        let (sx, sy) = self
            .pos
            .iter()
            .fold((0.0, 0.0), |a, p| (a.0 + p.0, a.1 + p.1));
        let (mx, my) = (sx / n, sy / n);
        for p in &mut self.pos {
            p.0 -= mx;
            p.1 -= my;
        }
    }

    /// The bounding box of all positions: (min x, min y, max x, max y).
    pub fn bounds(&self) -> (f32, f32, f32, f32) {
        if self.pos.is_empty() {
            return (-1.0, -1.0, 1.0, 1.0);
        }
        self.pos.iter().fold(
            (f32::MAX, f32::MAX, f32::MIN, f32::MIN),
            |(a, b, c, d), p| (a.min(p.0), b.min(p.1), c.max(p.0), d.max(p.1)),
        )
    }

    /// The node under a world point, if any (within `radius`).
    pub fn hit(&self, x: f32, y: f32, radius: f32) -> Option<usize> {
        let mut best: Option<(usize, f32)> = None;
        for (i, p) in self.pos.iter().enumerate() {
            let d = (p.0 - x).powi(2) + (p.1 - y).powi(2);
            if d <= radius * radius && best.is_none_or(|(_, b)| d < b) {
                best = Some((i, d));
            }
        }
        best.map(|(i, _)| i)
    }

    /// Node kinds present, sorted.
    pub fn kinds(v: &Value) -> Vec<String> {
        let mut k: Vec<String> = v["nodes"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|n| n["kind"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        k.sort();
        k.dedup();
        k
    }
}

/// d3's phyllotaxis start, so layouts are stable between runs.
fn initial(i: usize) -> (f32, f32) {
    let r = 10.0 * (0.5 + i as f32).sqrt();
    let a = i as f32 * std::f32::consts::PI * (3.0 - 5f32.sqrt());
    (r * a.cos(), r * a.sin())
}

/// A tiny deterministic nudge for coincident points.
fn jiggle(seed: usize) -> f32 {
    ((seed as f32 * 12.9898).sin() * 43758.547).fract() * 1e-3 + 1e-6
}

/// What clicking a node opens: a stored reference opens its page; anything else refocuses
/// the graph on it (as in 2.1.0).
pub fn open_target(n: &Node) -> String {
    match n.id.strip_prefix("secret:") {
        Some(r) if n.kind == "secret" => format!("secrets/{r}"),
        _ => format!("graph/{}", n.id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample(n: usize) -> Value {
        let nodes: Vec<Value> = (0..n)
            .map(|i| json!({ "id": format!("n{i}"), "kind": if i % 5 == 0 { "project" } else { "name" }, "label": format!("N{i}") }))
            .collect();
        let edges: Vec<Value> = (1..n)
            .map(|i| json!({ "source": format!("n{}", i / 3), "target": format!("n{i}"), "rel": "uses", "confidence": if i % 2 == 0 { "inferred" } else { "confirmed" } }))
            .collect();
        json!({ "nodes": nodes, "edges": edges, "truncated": false })
    }

    #[test]
    fn hidden_kinds_drop_nodes_and_their_edges() {
        let l = Layout::from_graph(&sample(20), &["project".into()]);
        assert!(l.nodes.iter().all(|n| n.kind != "project"));
        assert!(
            l.edges
                .iter()
                .all(|e| e.a < l.nodes.len() && e.b < l.nodes.len())
        );
        assert_eq!(Layout::kinds(&sample(20)), vec!["name", "project"]);
    }

    #[test]
    fn settles_deterministically_and_apart() {
        let mut a = Layout::from_graph(&sample(60), &[]);
        let mut b = a.clone();
        a.settle();
        b.settle();
        assert_eq!(a.pos, b.pos);
        assert!(a.pos.iter().all(|p| p.0.is_finite() && p.1.is_finite()));
        // Collision keeps nodes from sitting on each other.
        let mut close = 0;
        for i in 0..a.pos.len() {
            for j in (i + 1)..a.pos.len() {
                let d =
                    ((a.pos[i].0 - a.pos[j].0).powi(2) + (a.pos[i].1 - a.pos[j].1).powi(2)).sqrt();
                if d < COLLIDE {
                    close += 1;
                }
            }
        }
        assert_eq!(close, 0);
        // Linked nodes end near the link distance.
        let e = &a.edges[0];
        let d =
            ((a.pos[e.a].0 - a.pos[e.b].0).powi(2) + (a.pos[e.a].1 - a.pos[e.b].1).powi(2)).sqrt();
        assert!(d > 20.0 && d < 400.0, "{d}");
    }

    #[test]
    fn disconnected_components_stay_close() {
        // Two stars with no edge between them.
        let mut nodes = vec![];
        let mut edges = vec![];
        for c in 0..2 {
            for i in 0..10 {
                nodes.push(json!({ "id": format!("c{c}n{i}"), "kind": "name", "label": "" }));
                if i > 0 {
                    edges.push(json!({ "source": format!("c{c}n0"), "target": format!("c{c}n{i}"), "rel": "uses", "confidence": "confirmed" }));
                }
            }
        }
        let mut l = Layout::from_graph(&json!({ "nodes": nodes, "edges": edges }), &[]);
        l.settle();
        let (x0, y0, x1, y1) = l.bounds();
        assert!((x1 - x0).max(y1 - y0) < 900.0, "{:?}", l.bounds());
    }

    #[test]
    fn hit_and_targets() {
        let mut l = Layout::from_graph(&sample(5), &[]);
        l.settle();
        let p = l.pos[2];
        assert_eq!(l.hit(p.0 + 1.0, p.1, 6.0), Some(2));
        assert_eq!(l.hit(1e6, 1e6, 6.0), None);
        let s = Node {
            id: "secret:aegis://a/development/b".into(),
            kind: "secret".into(),
            label: "b".into(),
        };
        assert_eq!(open_target(&s), "secrets/aegis://a/development/b");
        let p = Node {
            id: "project:7".into(),
            kind: "project".into(),
            label: "p".into(),
        };
        assert_eq!(open_target(&p), "graph/project:7");
    }

    #[test]
    fn empty_graph() {
        let mut l = Layout::from_graph(&json!({}), &[]);
        l.settle();
        assert!(l.nodes.is_empty());
        assert_eq!(l.bounds(), (-1.0, -1.0, 1.0, 1.0));
    }

    /// `cargo test --release -p aegis-studio layout_time -- --ignored --nocapture`:
    /// layout time for the largest graph Studio draws (800 edges).
    #[test]
    #[ignore]
    fn layout_time() {
        let mut nodes = vec![];
        let mut edges = vec![];
        for i in 0..400 {
            nodes.push(json!({ "id": format!("n{i}"), "kind": "name", "label": "" }));
        }
        for i in 0..800 {
            let (a, b) = (i % 400, (i * 7 + 13) % 400);
            edges.push(json!({ "source": format!("n{a}"), "target": format!("n{b}"), "rel": "uses", "confidence": "confirmed" }));
        }
        let g = json!({ "nodes": nodes, "edges": edges });
        let mut times = vec![];
        for _ in 0..5 {
            let t = std::time::Instant::now();
            let mut l = Layout::from_graph(&g, &[]);
            l.settle();
            times.push(t.elapsed().as_secs_f64() * 1e3);
        }
        times.sort_by(f64::total_cmp);
        println!("{{\"graph_layout_800_edges_ms\":{:.1}}}", times[2]);
    }
}
