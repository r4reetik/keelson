// How the map (src/shared/map.ts) is drawn: which things show, which are folded
// into one box, and where every box, line and arrow goes.
//
// A request reads left to right, a column at a time: names, entry points, compute,
// data, code. Inside a column, things sit in the box of their account and region
// (or DNS zone), and many things of one kind fold into one box until it is opened,
// so an entity with hundreds of servers still reads at a glance. Who can reach a
// thing is drawn like a wiring diagram rather than as one arrow per thing: each
// source has a rail across the top, a line drops from it beside every column, and
// a short arrow leaves that line into each thing the source's addresses reach.
//
// It is plain geometry with no DOM, so the same map always draws the same picture
// and a test can check it.

import { MAP_COLUMNS, type MapColumn, type MapEdge, type MapNode, type MapSource, type MapView } from "./map.ts";
import type { ProviderId } from "./providers.ts";
import { haystack, holdsWords, searchWords } from "./search.ts";
import { emptyCounts, SEVERITIES, SEVERITY_WEIGHT, totalScored, type SeverityCounts } from "./severity.ts";

/** Sizes, in the map's own pixels (the canvas scales them). */
export const MAP_SIZE = {
  cellW: 224,
  cellH: 46,
  gap: 6,
  /** The strip above an opened group, which folds it again. */
  headH: 24,
  pad: 8,
  sectionTitle: 28,
  sectionGap: 14,
  /** Between columns: room for the lines that drop from the rails, and for arrows to bend. */
  gutter: 120,
  columnHead: 40,
  chipW: 200,
  chipH: 26,
  railStep: 32,
  /** A source's line beside a column: how far the nearest is from the column, and how far apart they are. */
  dropInset: 18,
  dropStep: 9,
} as const;

/** More things of one kind than this, in one box, fold into one until the group is opened. */
export const FOLD_OVER = 6;
/** Rails drawn: the internet, Cloudflare, addresses nobody named, and the tags that reach the most. The rest share one. */
export const MAX_TAG_RAILS = 4;
export const OTHER_TAGS = "Other known addresses";
/** The line the entity's NAT gateways and its other public addresses share. */
export const OWN_ADDRESSES = "Own addresses";

export interface MapFilter {
  /** Words: only things whose text holds every one, with what leads to and from them. */
  q: string;
  /** Only what this source reaches. */
  from: string | null;
  /** Only things with open findings or vulnerable images. */
  issues: boolean;
  /** Also hostnames that lead to nothing in the connected accounts. */
  outside: boolean;
}

/** A source's rail: which line it is, and what it stands for. The colour follows `slot`, which a filter never changes. */
export interface RailSource {
  label: string;
  kind: MapSource["kind"];
  /** Which of the tag colours it wears (0 to MAX_TAG_RAILS - 1); null for the built-in sources and the shared rail. */
  slot: number | null;
  reaches: number;
  /** The labels that share this rail, when it is the one for the rest of the tags or for the entity's own addresses. */
  folded: string[];
  /** Others may be behind some of the entity's own addresses it stands for. */
  shared?: true;
}

/** A box on the map: one thing, or every thing of one kind in a section, folded. */
export interface MapCell {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
  column: MapColumn;
  section: string;
  kind: string;
  /** The thing, or null for a folded group. */
  node: MapNode | null;
  /** The group's key when folded: open it with this. */
  group: string | null;
  members: MapNode[];
  findings: SeverityCounts;
  /** The rails that reach it, by rail index, with how many of its members each reaches. */
  reach: { rail: number; members: number }[];
}

export interface MapWire {
  id: string;
  from: string;
  to: string;
  kind: MapEdge["kind"];
  /** How many links it stands for, when either end is folded. */
  count: number;
  label: string | null;
  proxied: boolean;
  bypass: boolean;
  /** The SVG path, and where its label would sit. */
  d: string;
  mid: { x: number; y: number };
}

export interface MapRail {
  index: number;
  source: RailSource;
  chip: { x: number; y: number; w: number; h: number };
  /** The rail itself: a horizontal line at `y`, or none when nothing shown is reached. */
  y: number;
  x1: number;
  x2: number;
  /** One per column it reaches into: a vertical line from the rail, with an arrow into each thing. */
  drops: { x: number; y2: number; stubs: { cell: string; y: number; x2: number }[] }[];
}

export interface MapLayout {
  width: number;
  height: number;
  columns: { id: MapColumn; label: string; description: string; x: number; y: number; w: number; things: number }[];
  sections: { id: string; column: MapColumn; label: string; provider: ProviderId | null; x: number; y: number; w: number; h: number; things: number }[];
  /** The strip above each opened group. */
  heads: { group: string; label: string; x: number; y: number; w: number; h: number }[];
  cells: MapCell[];
  wires: MapWire[];
  rails: MapRail[];
  /** Things drawn, counting each member of a folded group. */
  things: number;
}

const isIssue = (n: MapNode) => totalScored(n.findings) > 0 || (n.vulns ? n.vulns.critical + n.vulns.high + n.vulns.exploited > 0 : false);

/** The text a thing on the map is found by. */
export const mapNodeText = (n: MapNode): (string | null)[] => [n.name, n.detail, n.kind, n.account, n.sectionLabel, n.exposure, ...n.facts];

/** The rails for a map, from every source on it: decided before any filter, so narrowing the map never repaints a line. */
export function railsOf(sources: MapSource[]): RailSource[] {
  const one = (kind: MapSource["kind"]) => sources.filter((s) => s.kind === kind);
  const tags = one("known").sort((a, b) => b.reaches - a.reaches || a.label.localeCompare(b.label));
  // The tags that reach the most get a line of their own, in alphabetical order, so a tag keeps its colour as counts change.
  const own = tags.slice(0, MAX_TAG_RAILS).sort((a, b) => a.label.localeCompare(b.label));
  const rest = tags.slice(MAX_TAG_RAILS);
  const plain = (s: MapSource, slot: number | null = null): RailSource => ({ label: s.label, kind: s.kind, slot, reaches: s.reaches, folded: [] });
  return [
    ...one("internet").map((s) => plain(s)),
    ...one("cloudflare").map((s) => plain(s)),
    ...own.map((s, i) => plain(s, i)),
    ...(rest.length
      ? [{ label: OTHER_TAGS, kind: "known" as const, slot: null, reaches: rest.reduce((n, s) => n + s.reaches, 0), folded: rest.map((s) => s.label) }]
      : []),
    ...ownRail(one("own")),
    ...one("unknown").map((s) => plain(s)),
  ];
}

/** The entity's own addresses on one line, whether they are NAT gateways' or not: none of it comes from outside. */
const ownRail = (own: MapSource[]): RailSource[] => {
  if (!own.length) return [];
  const shared = own.some((s) => s.shared) ? { shared: true as const } : {};
  const reaches = own.reduce((n, s) => n + s.reaches, 0);
  return [
    {
      label: own.length > 1 ? OWN_ADDRESSES : own[0].label,
      kind: "own",
      slot: null,
      reaches,
      folded: own.length > 1 ? own.map((s) => s.label) : [],
      ...shared,
    },
  ];
};

/** Which rail a source's label is drawn on. */
export function railIndex(rails: RailSource[], label: string): number {
  return rails.findIndex((r) => r.label === label || r.folded.includes(label));
}

/**
 * The things a filter leaves: what matches, with everything that leads to it and everything it leads to, so a match
 * is never drawn without its path. Null when nothing narrows the map.
 */
export function shownIds(view: MapView, filter: MapFilter): Set<string> | null {
  const words = searchWords(filter.q);
  const narrowed = words.length > 0 || !!filter.from || filter.issues;
  const base = view.nodes.filter((n) => filter.outside || !n.outside);
  if (!narrowed) return base.length === view.nodes.length ? null : new Set(base.map((n) => n.id));
  const keep = new Set(
    base
      .filter(
        (n) =>
          (!words.length || holdsWords(haystack(mapNodeText(n)), words)) &&
          (!filter.from || n.reach.some((r) => r.source === filter.from)) &&
          (!filter.issues || isIssue(n)),
      )
      .map((n) => n.id),
  );
  // With each match: what leads to it, and what it leads to. Each way starts from the matches alone, so something
  // that only shares a target with a match (another load balancer in front of the same server) stays out.
  const allowed = new Set(base.map((n) => n.id));
  const matched = [...keep];
  for (const [a, b] of [
    ["from", "to"],
    ["to", "from"],
  ] as const) {
    const next = new Map<string, string[]>();
    for (const e of view.edges) next.set(e[a], [...(next.get(e[a]) ?? []), e[b]]);
    const seen = new Set(matched);
    const walk = [...matched];
    for (let id = walk.pop(); id; id = walk.pop())
      for (const n of next.get(id) ?? [])
        if (!seen.has(n) && allowed.has(n)) {
          seen.add(n);
          keep.add(n);
          walk.push(n);
        }
  }
  return keep;
}

/** What matters most first: what the internet reaches, then the worst findings, then by name. */
function byImportance(a: MapNode, b: MapNode): number {
  const weight = (n: MapNode) =>
    SEVERITIES.reduce((s, k) => s + n.findings[k] * SEVERITY_WEIGHT[k], 0) + (n.vulns ? n.vulns.exploited * 10 + n.vulns.critical : 0);
  return Number(b.reach.length > 0) - Number(a.reach.length > 0) || weight(b) - weight(a) || a.name.localeCompare(b.name);
}

const sum = (list: SeverityCounts[]): SeverityCounts => {
  const out = emptyCounts();
  for (const c of list) for (const k of SEVERITIES) out[k] += c[k];
  return out;
};

export const groupKey = (section: string, column: MapColumn, kind: string) => `${column}|${section}|${kind}`;

/**
 * Lays the map out. `opened` are the groups shown thing by thing ("all" for every one); `shown` the things a filter
 * left (null for every one); `rails` come from `railsOf` on the whole map.
 */
export function layoutMap(view: MapView, rails: RailSource[], opened: ReadonlySet<string> | "all", shown: ReadonlySet<string> | null): MapLayout {
  const S = MAP_SIZE;
  const nodes = shown ? view.nodes.filter((n) => shown.has(n.id)) : view.nodes;
  const columnW = S.cellW + 2 * S.pad;
  const top = rails.length ? rails.length * S.railStep + 8 : 0;

  // Boxes, in a first order; the names and the code are put in order after everything else has a place.
  interface Slot {
    column: MapColumn;
    section: string;
    label: string;
    provider: ProviderId | null;
    kinds: Map<string, MapNode[]>;
  }
  const slots = new Map<string, Slot>();
  for (const n of nodes) {
    const key = `${n.column}|${n.section}`;
    let s = slots.get(key);
    if (!s)
      slots.set(
        key,
        (s = { column: n.column, section: n.section, label: n.sectionLabel, provider: n.column === "names" ? null : n.provider, kinds: new Map() }),
      );
    s.kinds.set(n.kind, [...(s.kinds.get(n.kind) ?? []), n]);
  }
  const cellOf = new Map<string, string>();
  interface Draft extends Omit<MapCell, "x" | "y" | "w" | "h"> {
    head: string | null;
  }
  const draftsOf = (s: Slot): Draft[] => {
    const out: Draft[] = [];
    for (const kind of [...s.kinds.keys()].sort()) {
      const members = s.kinds.get(kind)!.sort(byImportance);
      const group = groupKey(s.section, s.column, kind);
      const reachOf = (list: MapNode[]) => {
        const by = new Map<number, number>();
        for (const n of list) for (const i of new Set(n.reach.map((r) => railIndex(rails, r.source)))) if (i >= 0) by.set(i, (by.get(i) ?? 0) + 1);
        return [...by].map(([rail, count]) => ({ rail, members: count })).sort((a, b) => a.rail - b.rail);
      };
      const fold = members.length > FOLD_OVER && opened !== "all" && !opened.has(group);
      if (fold) {
        out.push({
          id: `group:${group}`,
          column: s.column,
          section: s.section,
          kind,
          node: null,
          group,
          members,
          findings: sum(members.map((m) => m.findings)),
          reach: reachOf(members),
          head: null,
        });
        for (const m of members) cellOf.set(m.id, `group:${group}`);
      } else
        members.forEach((m, i) => {
          out.push({
            id: m.id,
            column: s.column,
            section: s.section,
            kind,
            node: m,
            group: null,
            members: [m],
            findings: m.findings,
            reach: reachOf([m]),
            head: i === 0 && members.length > FOLD_OVER ? group : null,
          });
          cellOf.set(m.id, m.id);
        });
    }
    return out;
  };

  const drafts = new Map<string, Draft[]>();
  for (const [key, s] of slots) drafts.set(key, draftsOf(s));

  // Links between boxes: several between the same two (their members') are one line.
  const links = new Map<string, { from: string; to: string; kind: MapEdge["kind"]; count: number; labels: Set<string>; proxied: number; bypass: boolean }>();
  for (const e of view.edges) {
    const from = cellOf.get(e.from);
    const to = cellOf.get(e.to);
    if (!from || !to || from === to) continue;
    const key = `${from}>${to}>${e.kind}`;
    const l = links.get(key) ?? { from, to, kind: e.kind, count: 0, labels: new Set<string>(), proxied: 0, bypass: false };
    l.count++;
    if (e.label) l.labels.add(e.label);
    if (e.proxied) l.proxied++;
    if (e.bypass) l.bypass = true;
    links.set(key, l);
  }

  const order = MAP_COLUMNS.map((c) => c.id).filter((id) => [...slots.values()].some((s) => s.column === id));
  const columnX = new Map(order.map((id, i) => [id, i * (columnW + S.gutter)]));

  /** Places every box, given the order of each column's sections and of the boxes inside them. */
  const place = (sectionOrder: (a: Slot, b: Slot) => number, inSection: ((a: Draft, b: Draft) => number) | null) => {
    const cells: MapCell[] = [];
    const sections: MapLayout["sections"] = [];
    const heads: MapLayout["heads"] = [];
    let height = 0;
    for (const column of order) {
      const x = columnX.get(column)!;
      let y = top + S.columnHead;
      const mine = [...slots.values()].filter((s) => s.column === column).sort(sectionOrder);
      for (const s of mine) {
        const list = drafts.get(`${s.column}|${s.section}`)!;
        const ordered = inSection && (column === "names" || column === "code") ? [...list].sort(inSection) : list;
        const y0 = y;
        y += S.sectionTitle;
        let things = 0;
        // Opened groups keep their members together, whatever order the rest takes.
        const seenHead = new Set<string>();
        for (const d of ordered) {
          const headKey = list.find((o) => o.head && o.kind === d.kind)?.head ?? null;
          if (headKey && !seenHead.has(headKey)) {
            seenHead.add(headKey);
            heads.push({ group: headKey, label: d.kind, x: x + S.pad, y, w: S.cellW, h: S.headH });
            y += S.headH + S.gap;
          }
          const { head: _head, ...cell } = d;
          cells.push({ ...cell, x: x + S.pad, y, w: S.cellW, h: S.cellH });
          y += S.cellH + S.gap;
          things += d.members.length;
        }
        y += S.pad - S.gap;
        sections.push({ id: `${s.column}|${s.section}`, column, label: s.label, provider: s.provider, x, y: y0, w: columnW, h: y - y0, things });
        y += S.sectionGap;
      }
      height = Math.max(height, y - S.sectionGap);
    }
    return { cells, sections, heads, height };
  };

  // First pass: accounts in the order their things arrive, the busiest region first.
  const size = (s: Slot) => [...s.kinds.values()].reduce((n, l) => n + l.length, 0);
  const first = place((a, b) => (a.label === b.label ? 0 : size(b) - size(a) || a.label.localeCompare(b.label)), null);

  // Second pass: a name sits level with what it leads to, and a repository with what is built from it, so lines cross less.
  const centre = new Map(first.cells.map((c) => [c.id, c.y + c.h / 2]));
  const pull = new Map<string, number>();
  const pulled = (id: string, other: string) => {
    const y = centre.get(other);
    if (y != null) pull.set(id, pull.has(id) ? (pull.get(id)! + y) / 2 : y);
  };
  for (const l of links.values()) {
    pulled(l.from, l.to);
    pulled(l.to, l.from);
  }
  const level = (d: { id: string }) => pull.get(d.id) ?? Number.MAX_SAFE_INTEGER;
  const slotLevel = (s: Slot) => {
    if (s.column !== "names" && s.column !== "code") return null;
    const ys = drafts
      .get(`${s.column}|${s.section}`)!
      .map((d) => pull.get(d.id))
      .filter((y): y is number => y != null);
    return ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : Number.MAX_SAFE_INTEGER;
  };
  const { cells, sections, heads, height } = place(
    (a, b) => {
      const la = slotLevel(a);
      const lb = slotLevel(b);
      return la != null && lb != null
        ? la - lb || a.label.localeCompare(b.label)
        : a.label === b.label
          ? 0
          : size(b) - size(a) || a.label.localeCompare(b.label);
    },
    (a, b) => (a.kind === b.kind ? level(a) - level(b) : 0),
  );

  const at = new Map(cells.map((c) => [c.id, c]));
  const wires: MapWire[] = [];
  for (const [id, l] of links) {
    const a = at.get(l.from);
    const b = at.get(l.to);
    if (!a || !b) continue;
    const y1 = a.y + a.h / 2;
    const y2 = b.y + b.h / 2;
    let d: string;
    let mid: { x: number; y: number };
    if (b.x > a.x) {
      const x1 = a.x + a.w;
      const x2 = b.x;
      const bend = Math.max(48, (x2 - x1) / 2);
      d = `M${x1},${y1} C${x1 + bend},${y1} ${x2 - bend},${y2} ${x2},${y2}`;
      mid = { x: (x1 + x2) / 2, y: (y1 + y2) / 2 };
    } else {
      // To something in the same column, or back to the left: out of the right side and round into the other's right side.
      const x1 = a.x + a.w;
      const x2 = b.x + b.w;
      const out = Math.max(x1, x2) + 44;
      d = `M${x1},${y1} C${out},${y1} ${out},${y2} ${x2},${y2}`;
      mid = { x: out - 11, y: (y1 + y2) / 2 };
    }
    wires.push({
      id,
      from: l.from,
      to: l.to,
      kind: l.kind,
      count: l.count,
      label: l.labels.size ? [...l.labels].slice(0, 3).join(", ") : null,
      proxied: l.proxied > 0 && l.proxied === l.count,
      bypass: l.bypass,
      d,
      mid,
    });
  }

  // Rails: a chip and a line per source, a drop beside each column it reaches into, an arrow into each box.
  const laid: MapRail[] = rails.map((source, index) => {
    const y = index * S.railStep + S.chipH / 2;
    const drops: MapRail["drops"] = [];
    for (const column of order) {
      const reached = cells.filter((c) => c.column === column && c.reach.some((r) => r.rail === index));
      if (!reached.length) continue;
      const x = columnX.get(column)! - S.dropInset - index * S.dropStep;
      const stubs = reached.map((c) => {
        const mine = c.reach.map((r) => r.rail);
        const step = Math.min(7, (c.h - 16) / Math.max(1, mine.length));
        return { cell: c.id, y: c.y + 9 + mine.indexOf(index) * step, x2: c.x };
      });
      drops.push({ x, y2: Math.max(...stubs.map((s) => s.y)), stubs });
    }
    return {
      index,
      source,
      chip: { x: 0, y: index * S.railStep, w: S.chipW, h: S.chipH },
      y,
      x1: S.chipW,
      x2: drops.length ? Math.max(...drops.map((d) => d.x)) : S.chipW,
      drops,
    };
  });

  const columns = order.map((id) => {
    const c = MAP_COLUMNS.find((x) => x.id === id)!;
    return {
      id,
      label: c.label,
      description: c.description,
      x: columnX.get(id)!,
      y: top,
      w: columnW,
      things: sections.filter((s) => s.column === id).reduce((n, s) => n + s.things, 0),
    };
  });
  return {
    width: Math.max(order.length * (columnW + S.gutter) - S.gutter, S.chipW),
    height: Math.max(height, top),
    columns,
    sections,
    heads,
    cells,
    wires,
    rails: laid,
    things: nodes.length,
  };
}

/**
 * Everything on a path through a box: what leads to it, what it leads to, and the lines between them. With a rail,
 * everything that rail reaches instead.
 */
export function pathThrough(layout: MapLayout, focus: { cell: string } | { rail: number }): { cells: Set<string>; wires: Set<string>; rails: Set<number> } {
  const cells = new Set<string>();
  const wires = new Set<string>();
  const rails = new Set<number>();
  if ("rail" in focus) {
    rails.add(focus.rail);
    for (const c of layout.cells) if (c.reach.some((r) => r.rail === focus.rail)) cells.add(c.id);
    return { cells, wires, rails };
  }
  cells.add(focus.cell);
  for (const [a, b] of [
    ["from", "to"],
    ["to", "from"],
  ] as const) {
    const walk = [focus.cell];
    const seen = new Set(walk);
    for (let id = walk.pop(); id; id = walk.pop())
      for (const w of layout.wires)
        if (w[a] === id) {
          wires.add(w.id);
          cells.add(w[b]);
          if (!seen.has(w[b])) {
            seen.add(w[b]);
            walk.push(w[b]);
          }
        }
  }
  // Who reaches the thing itself, and anything on the way to it.
  const upstream = new Set([focus.cell]);
  const walk = [focus.cell];
  for (let id = walk.pop(); id; id = walk.pop())
    for (const w of layout.wires)
      if (w.to === id && !upstream.has(w.from)) {
        upstream.add(w.from);
        walk.push(w.from);
      }
  for (const c of layout.cells) if (upstream.has(c.id)) for (const r of c.reach) rails.add(r.rail);
  return { cells, wires, rails };
}
