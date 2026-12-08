// Where each box and line of a route diagram goes (routesOf in src/shared/reach.ts):
// plain geometry, no DOM, so a test can check it. Requests go left to right: who
// sends them in the first column, the names in public DNS next, then each step,
// a load balancer's target groups between it and what they forward to. A line
// that skips columns (the internet straight to a server's own address) passes
// through each column it crosses in a gap of its own, so it never runs under a
// box, and the order of each column is chosen to cross as few lines as it can.

import type { RouteMap, RouteNode } from "./reach.ts";

export const ROUTE_SIZE = {
  /** A box's width, the same in every column so columns line up. */
  w: 180,
  /** Room between the sources and the next column: each source's lines are labelled where they leave it. */
  first: 112,
  /** Room between the other columns, where a line's label sits before the box it reaches. */
  gap: 68,
  /** Lines meet a box at least this far apart, so their labels don't overlap: a box grows to make room. */
  spacing: 18,
  /** Between two boxes of a column. */
  row: 14,
  /** Around the whole diagram. */
  pad: 6,
  /** Where a line that skips a column passes through it. */
  lane: 12,
  h: { source: 42, name: 44, more: 44, step: 58, group: 58 } satisfies Record<RouteNode["role"], number>,
};

export interface RouteBox {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
  col: number;
}

export interface RouteWire {
  from: string;
  to: string;
  /** The SVG path. */
  d: string;
  /** Where its label goes: a source's lines are labelled where they leave it (left-aligned at lx), the others just
   * before the box they reach (right-aligned at lx). ly is the line's height there. */
  at: "start" | "end";
  lx: number;
  ly: number;
}

/** Where a column starts. */
export const routeColumnX = (c: number): number => ROUTE_SIZE.pad + c * ROUTE_SIZE.w + (c > 0 ? ROUTE_SIZE.first + (c - 1) * ROUTE_SIZE.gap : 0);

export interface RouteLayout {
  width: number;
  height: number;
  boxes: RouteBox[];
  wires: RouteWire[];
}

/** Sources in the order the Map lists them: the internet, Cloudflare, tags, addresses nobody named. */
const SOURCE_ORDER = (n: RouteNode) => (n.source === "Internet" ? 0 : n.source === "Cloudflare" ? 1 : n.source === "Unknown" ? 3 : 2);
const ROLE_ORDER: Record<RouteNode["role"], number> = { source: 0, name: 1, more: 2, step: 3, group: 3 };

interface Slot {
  id: string;
  /** A point a line passes through, not a box. */
  lane: boolean;
  h: number;
  y: number;
}

export function layoutRoutes(m: Pick<RouteMap, "nodes" | "edges">): RouteLayout {
  const S = ROUTE_SIZE;
  const byId = new Map(m.nodes.map((n) => [n.id, n]));
  const edges = m.edges.filter((e) => byId.has(e.from) && byId.has(e.to) && e.from !== e.to);
  if (!m.nodes.length) return { width: 0, height: 0, boxes: [], wires: [] };

  // 1. Columns: sources first, every other box one column past the furthest box that leads to it.
  const preds = new Map<string, string[]>();
  const succs = new Map<string, string[]>();
  for (const e of edges) {
    preds.set(e.to, [...(preds.get(e.to) ?? []), e.from]);
    succs.set(e.from, [...(succs.get(e.from) ?? []), e.to]);
  }
  const col = new Map<string, number>();
  const waiting = new Map(m.nodes.map((n) => [n.id, (preds.get(n.id) ?? []).length]));
  const queue = m.nodes.filter((n) => !waiting.get(n.id)).map((n) => n.id);
  for (const id of queue) col.set(id, byId.get(id)!.role === "source" ? 0 : 1);
  while (queue.length) {
    const id = queue.shift()!;
    for (const next of succs.get(id) ?? []) {
      col.set(next, Math.max(col.get(next) ?? 1, col.get(id)! + 1));
      waiting.set(next, waiting.get(next)! - 1);
      if (waiting.get(next) === 0) queue.push(next);
    }
  }
  // A loop (two load balancers that forward to each other): what is left goes after everything else.
  let last = Math.max(0, ...col.values());
  for (const n of m.nodes) if (!col.has(n.id) || waiting.get(n.id)) col.set(n.id, Math.max(col.get(n.id) ?? 0, ++last));
  last = Math.max(...col.values());

  // 2. Each column's boxes, with a lane wherever a line crosses it without stopping.
  const layers: Slot[][] = Array.from({ length: last + 1 }, () => []);
  const slotOf = new Map<string, Slot>();
  for (const n of [...m.nodes].sort((a, b) => ROLE_ORDER[a.role] - ROLE_ORDER[b.role] || SOURCE_ORDER(a) - SOURCE_ORDER(b))) {
    const lines = Math.max((preds.get(n.id) ?? []).length, (succs.get(n.id) ?? []).length);
    const s: Slot = { id: n.id, lane: false, h: Math.max(S.h[n.role], 16 + lines * S.spacing), y: 0 };
    layers[col.get(n.id)!].push(s);
    slotOf.set(n.id, s);
  }
  /** Each line's points from the box it starts at to the box it ends at, lanes between. */
  const chains = edges.map((e) => {
    const ids = [e.from];
    for (let c = col.get(e.from)! + 1; c < col.get(e.to)!; c++) {
      const lane: Slot = { id: `${e.from}>${e.to}@${c}`, lane: true, h: 0, y: 0 };
      layers[c].push(lane);
      slotOf.set(lane.id, lane);
      ids.push(lane.id);
    }
    ids.push(e.to);
    return { e, ids };
  });
  const up = new Map<string, string[]>();
  const down = new Map<string, string[]>();
  for (const { ids } of chains)
    for (let i = 1; i < ids.length; i++) {
      down.set(ids[i - 1], [...(down.get(ids[i - 1]) ?? []), ids[i]]);
      up.set(ids[i], [...(up.get(ids[i]) ?? []), ids[i - 1]]);
    }

  // 3. Order each column by where what it joins sits, sweeping right and back, to cross as few lines as it can.
  const rank = new Map<string, number>();
  const renumber = (c: number) => layers[c].forEach((s, i) => rank.set(s.id, i));
  layers.forEach((_, c) => renumber(c));
  const centre = (ids: string[] | undefined) => (ids?.length ? ids.reduce((t, id) => t + rank.get(id)!, 0) / ids.length : null);
  for (let sweep = 0; sweep < 8; sweep++) {
    const right = sweep % 2 === 0;
    for (let k = 1; k <= last; k++) {
      const c = right ? k : last - k;
      const by = right ? up : down;
      const keyed = layers[c].map((s, i) => ({ s, at: centre(by.get(s.id)) ?? i }));
      keyed.sort((a, b) => a.at - b.at);
      layers[c] = keyed.map((k2) => k2.s);
      renumber(c);
    }
  }

  // 4. Heights: stack each column, then pull every box towards what it joins, never letting two overlap.
  const gapAfter = (s: Slot) => (s.lane ? S.lane : S.row);
  const place = (layer: Slot[], want: number[]) => {
    layer.forEach((s, i) => (s.y = want[i]));
    for (let i = 1; i < layer.length; i++) layer[i].y = Math.max(layer[i].y, layer[i - 1].y + layer[i - 1].h + gapAfter(layer[i - 1]));
    for (let i = layer.length - 2; i >= 0; i--) layer[i].y = Math.min(layer[i].y, layer[i + 1].y - layer[i].h - gapAfter(layer[i]));
    for (let i = 1; i < layer.length; i++) layer[i].y = Math.max(layer[i].y, layer[i - 1].y + layer[i - 1].h + gapAfter(layer[i - 1]));
  };
  for (const layer of layers) {
    let y = 0;
    for (const s of layer) {
      s.y = y;
      y += s.h + gapAfter(s);
    }
  }
  const mid = (id: string) => slotOf.get(id)!.y + slotOf.get(id)!.h / 2;
  for (let pass = 0; pass < 12; pass++) {
    const right = pass % 2 === 0;
    for (let k = 0; k <= last; k++) {
      const layer = layers[right ? k : last - k];
      const want = layer.map((s) => {
        const near = [...(up.get(s.id) ?? []), ...(down.get(s.id) ?? [])];
        return near.length ? near.reduce((t, id) => t + mid(id), 0) / near.length - s.h / 2 : s.y;
      });
      place(layer, want);
    }
  }
  const top = Math.min(...layers.flatMap((l) => l.map((s) => s.y)));
  for (const l of layers) for (const s of l) s.y += S.pad - top;

  // 5. Boxes and lines. Lines leave and reach a box at points spread along its side, in the order of where they go.
  const xOf = routeColumnX;
  const boxes: RouteBox[] = m.nodes.map((n) => {
    const s = slotOf.get(n.id)!;
    return { id: n.id, x: xOf(col.get(n.id)!), y: s.y, w: S.w, h: s.h, col: col.get(n.id)! };
  });
  const spread = (id: string, others: string[], key: (other: string) => number) => {
    const s = slotOf.get(id)!;
    const sorted = [...others].sort((a, b) => key(a) - key(b));
    const step = Math.min(S.spacing, (s.h - 16) / Math.max(1, sorted.length - 1));
    return new Map(sorted.map((o, i) => [o, s.y + s.h / 2 + (i - (sorted.length - 1) / 2) * step]));
  };
  const outAt = new Map<string, Map<string, number>>();
  const inAt = new Map<string, Map<string, number>>();
  for (const n of m.nodes) {
    outAt.set(n.id, spread(n.id, down.get(n.id) ?? [], mid));
    inAt.set(n.id, spread(n.id, up.get(n.id) ?? [], mid));
  }
  const curve = (a: [number, number], b: [number, number]) => {
    const dx = Math.max(24, Math.abs(b[0] - a[0]) / 2);
    return `C${a[0] + dx},${a[1]} ${b[0] - dx},${b[1]} ${b[0]},${b[1]}`;
  };
  const wires: RouteWire[] = chains.map(({ e, ids }) => {
    const pts: [number, number][] = [[xOf(col.get(e.from)!) + S.w, outAt.get(e.from)!.get(ids[1]) ?? mid(e.from)]];
    ids.slice(1, -1).forEach((id, i) => {
      const x = xOf(col.get(e.from)! + 1 + i);
      pts.push([x, mid(id)], [x + S.w, mid(id)]);
    });
    const end: [number, number] = [xOf(col.get(e.to)!), inAt.get(e.to)!.get(ids[ids.length - 2]) ?? mid(e.to)];
    pts.push(end);
    let d = `M${pts[0][0]},${pts[0][1]}`;
    for (let i = 1; i < pts.length; i++)
      d += pts[i][1] === pts[i - 1][1] && i % 2 === 0 && i < pts.length - 1 ? ` L${pts[i][0]},${pts[i][1]}` : ` ${curve(pts[i - 1], pts[i])}`;
    return byId.get(e.from)!.role === "source"
      ? { from: e.from, to: e.to, d, at: "start" as const, lx: pts[0][0] + 6, ly: pts[0][1] }
      : { from: e.from, to: e.to, d, at: "end" as const, lx: end[0] - 8, ly: end[1] };
  });

  const height = Math.max(...layers.flatMap((l) => l.map((s) => s.y + s.h))) + S.pad;
  return { width: xOf(last) + S.w + S.pad, height, boxes, wires };
}
