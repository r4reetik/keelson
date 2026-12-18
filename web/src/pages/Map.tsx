// The map: one entity's infrastructure as a picture. Names on the left, then the
// load balancers and CDNs they lead to, what runs behind those, the data, and the
// repositories it is all built from, with a line for every hop. Across the top is
// who can reach things (the internet, Cloudflare, each tag of the known addresses,
// addresses nobody named), and a coloured arrow enters each thing a source's
// addresses reach. Pointing at a thing shows its open findings and what is known
// to be wrong with what it runs; picking it keeps that open beside the map.
//
// Kumo's Flow draws a sequence of steps, not a graph of many things leading to many
// others, so the canvas is the map's own, in Kumo's tokens and with Flow's look for
// a box. The geometry is src/shared/map-layout.ts. Nothing here is drawn again when
// the pointer moves: the path under the pointer is lit by setting attributes, and
// one card follows the pointer, so a map of hundreds of things stays light.

import { forwardRef, memo, useCallback, useEffect, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button, Link, Select, Switch, cn } from "@cloudflare/kumo";
import {
  ArrowSquareOutIcon,
  ArrowsInSimpleIcon,
  ArrowsOutSimpleIcon,
  BugIcon,
  CaretDownIcon,
  CaretRightIcon,
  CornersOutIcon,
  GlobeIcon,
  HouseLineIcon,
  MinusIcon,
  PlusIcon,
  QuestionIcon,
  ShieldWarningIcon,
  TagIcon,
  XIcon,
} from "@phosphor-icons/react";
import { useScopedApi } from "../shell.tsx";
import {
  ago,
  BUILT_IN,
  identityText,
  reachGraph,
  reachOf,
  type ReachGraph,
  layoutMap,
  MAP_SIZE,
  num,
  pathThrough,
  plural,
  railIndex,
  railsOf,
  SCORED_SEVERITIES,
  searchWords,
  setParams,
  SEVERITY_LABEL,
  shownIds,
  totalScored,
  useLocation,
  type Counts,
  type MapCell,
  type MapLayout,
  type MapNode,
  type MapReach,
  type MapResponse,
  type MapView,
  type MapWire,
  type RailSource,
} from "../lib.ts";
import { ListCard, NoRows, Page, PageState, ProviderIcon, SeverityBadge } from "../components/ui.tsx";
import { SearchBox } from "../components/search.tsx";
import { useReach, VerdictBadge } from "../components/reach.tsx";

const TITLE = "Map";
const DESCRIPTION = "One entity's infrastructure as a picture: what leads where, who each thing lets in, and what is wrong with it.";
const ALL = "all";
/** With a filter on and no more things left than this, every group is opened: what matched is what you came to see. */
const OPEN_UNDER = 150;
const MIN_ZOOM = 0.12;
const MAX_ZOOM = 2;
const MARGIN = 24;

const sourceColor = (r: Pick<RailSource, "kind" | "slot">): string =>
  r.kind === "internet"
    ? "var(--map-internet)"
    : r.kind === "cloudflare"
      ? "var(--map-cloudflare)"
      : r.kind === "unknown"
        ? "var(--map-unknown)"
        : r.slot == null
          ? "var(--map-other)"
          : `var(--map-tag-${r.slot})`;

/** A source as the map names it. */
const sourceName = (label: string): string => (label === BUILT_IN.internet ? "The internet" : label === BUILT_IN.unknown ? "Other addresses" : label);
/** What a source is, where its name alone doesn't say. */
const sourceHint = (r: RailSource): string =>
  r.kind === "internet"
    ? "anyone on the internet"
    : r.kind === "unknown"
      ? "public addresses nobody has named under Known addresses"
      : r.kind === "cloudflare"
        ? "Cloudflare's own address ranges"
        : r.kind === "own"
          ? `this entity's own NAT gateways, CI runners and other public addresses${r.shared ? ", some of which others may share" : ", not anyone outside"}`
          : `the addresses tagged ${r.label} under Known addresses`;

function SourceIcon({ kind }: { kind: RailSource["kind"] }) {
  if (kind === "internet") return <GlobeIcon size={13} className="shrink-0 text-kumo-subtle" />;
  if (kind === "unknown") return <QuestionIcon size={13} className="shrink-0 text-kumo-subtle" />;
  if (kind === "cloudflare") return <ProviderIcon provider="cloudflare" className="h-3 w-3" />;
  if (kind === "own") return <HouseLineIcon size={13} className="shrink-0 text-kumo-subtle" />;
  return <TagIcon size={13} className="shrink-0 text-kumo-subtle" />;
}

/** How a source's line is broken: addresses nobody named are dashed as well as amber, the entity's own are dotted as well as grey. */
const dashOf = (kind: RailSource["kind"]): string | undefined => (kind === "unknown" ? "5 3" : kind === "own" ? "1.5 3.5" : undefined);

/** A short stroke in a source's colour: the key to its line. */
function LineKey({ rail }: { rail: Pick<RailSource, "kind" | "slot"> }) {
  return (
    <svg width="16" height="8" aria-hidden className="shrink-0 self-center">
      <line x1="1" y1="4" x2="15" y2="4" stroke={sourceColor(rail)} strokeWidth="2" strokeLinecap="round" strokeDasharray={dashOf(rail.kind)} />
    </svg>
  );
}

const countsText = (c: Counts): string =>
  SCORED_SEVERITIES.filter((k) => c[k] > 0)
    .map((k) => `${num(c[k])} ${SEVERITY_LABEL[k].toLowerCase()}`)
    .join(", ");

const worstOf = (c: Counts) => SCORED_SEVERITIES.find((k) => c[k] > 0) ?? null;

/** What a line between two things says. */
function wireText(w: MapWire): string {
  const lead =
    w.kind === "dns" ? (w.label ?? "Leads to it") : w.kind === "route" ? (w.label ? `Forwards ${w.label}` : "Forwards to it") : (w.label ?? "Built from it");
  return [
    w.count > 1 ? `${num(w.count)} links` : "",
    lead,
    w.proxied ? "Through Cloudflare's proxy" : "",
    w.bypass
      ? "What it forwards to also answers anyone at an address of its own, so this step (a load balancer, or an API's custom domain) can be skipped"
      : "",
  ]
    .filter(Boolean)
    .join(". ");
}

/** How many of a folded group's things a source reaches, in words. */
function groupReach(cell: MapCell, rails: RailSource[]): string {
  if (!cell.reach.length) return cell.column === "names" ? "Open to see each name" : "Nothing outside reaches them";
  const first = cell.reach[0];
  const name = sourceName(rails[first.rail].label);
  return `${num(first.members)} reached from ${name === "The internet" ? "the internet" : name}`;
}

/* ---------------------------------------------------------------- the canvas */

interface CanvasHandle {
  zoom: (by: number) => void;
  fit: () => void;
  reveal: (cell: string) => void;
  /** Lights a path: the boxes, lines and rails on it. Null puts everything back. */
  paint: (path: ReturnType<typeof pathThrough> | null, picked: string | null) => void;
}

const Cell = memo(function Cell({
  cell,
  rails,
  onHover,
  onPick,
}: {
  cell: MapCell;
  rails: RailSource[];
  onHover: (cell: string | null, box: DOMRect | null) => void;
  onPick: (cell: MapCell) => void;
}) {
  const n = cell.node;
  const total = totalScored(cell.findings);
  const worst = worstOf(cell.findings);
  const vulns = cell.members.reduce((s, m) => s + (m.vulns ? m.vulns.exploited + m.vulns.critical + m.vulns.high : 0), 0);
  const exploited = cell.members.some((m) => (m.vulns?.exploited ?? 0) > 0);
  const tone =
    worst === "critical" || worst === "high"
      ? "bg-kumo-danger-tint text-kumo-danger"
      : worst === "medium"
        ? "bg-kumo-warning-tint text-kumo-warning"
        : "bg-kumo-tint text-kumo-subtle";
  const sub = n
    ? n.outside
      ? "Leads outside your accounts"
      : cell.column === "names"
        ? (n.facts[0] ?? "Hostname")
        : [n.kind, n.detail].filter(Boolean).join(" · ")
    : groupReach(cell, rails);
  return (
    <button
      type="button"
      data-dim
      data-cell={cell.id}
      aria-label={n ? `${n.kind} ${n.name}` : `${cell.members.length} of ${cell.kind}: open the group`}
      className={cn(
        "absolute flex cursor-pointer flex-col justify-center rounded-md bg-kumo-base px-2.5 text-left shadow-xs ring ring-kumo-line hover:ring-kumo-interact focus-visible:outline-2 focus-visible:outline-kumo-brand",
        n?.outside && "bg-kumo-recessed",
      )}
      style={{ left: cell.x, top: cell.y, width: cell.w, height: cell.h }}
      onPointerEnter={(e) => e.pointerType !== "touch" && onHover(cell.id, e.currentTarget.getBoundingClientRect())}
      onPointerLeave={() => onHover(null, null)}
      onFocus={(e) => onHover(cell.id, e.currentTarget.getBoundingClientRect())}
      onBlur={() => onHover(null, null)}
      onClick={() => onPick(cell)}
    >
      <span className="flex items-center gap-1.5">
        <span className="min-w-0 flex-1 truncate text-[13px] font-medium leading-5 text-kumo-default">
          {n ? (
            n.name
          ) : (
            <>
              <span className="tabular-nums">{num(cell.members.length)}</span> × {cell.kind}
            </>
          )}
        </span>
        {vulns > 0 && (
          <span
            className={cn(
              "inline-flex shrink-0 items-center gap-0.5 rounded px-1 text-[11px] leading-4 tabular-nums",
              exploited ? "bg-kumo-danger-tint text-kumo-danger" : "bg-kumo-tint text-kumo-subtle",
            )}
          >
            <BugIcon size={11} />
            {num(vulns)}
          </span>
        )}
        {total > 0 && (
          <span className={cn("inline-flex shrink-0 items-center gap-0.5 rounded px-1 text-[11px] leading-4 tabular-nums", tone)}>
            <ShieldWarningIcon size={11} />
            {num(total)}
          </span>
        )}
        {!n && <CaretRightIcon size={12} className="shrink-0 text-kumo-subtle" />}
      </span>
      <span className="truncate text-[11px] leading-4 text-kumo-subtle">{sub}</span>
    </button>
  );
});

const Wire = memo(function Wire({ w }: { w: MapWire }) {
  return (
    <g data-dim data-wire={w.id} className={w.bypass ? "text-kumo-danger" : "text-kumo-subtle"}>
      <path
        d={w.d}
        fill="none"
        stroke="currentColor"
        strokeWidth={w.count > 1 ? 2 : 1.5}
        strokeLinecap="round"
        strokeDasharray={w.kind === "built" ? "1 5" : w.proxied ? "7 4" : undefined}
        markerEnd={`url(#kmap-arrow-${w.bypass ? "danger" : "plain"})`}
      />
      {/* A wider stroke nobody sees, so the line can be pointed at. */}
      <path d={w.d} fill="none" stroke="transparent" strokeWidth={12} style={{ pointerEvents: "stroke" }}>
        <title>{wireText(w)}</title>
      </path>
    </g>
  );
});

function Arrow({ id, fill }: { id: string; fill: string }) {
  return (
    <marker id={id} viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">
      <path d="M0,0.6 L7.5,4 L0,7.4 z" fill={fill} />
    </marker>
  );
}

const Canvas = memo(
  forwardRef<
    CanvasHandle,
    {
      layout: MapLayout;
      rails: RailSource[];
      /** Fits the map again when it changes: another entity or view, not a group opening. */
      fitKey: string;
      from: string | null;
      onHover: (cell: string | null, box: DOMRect | null) => void;
      onRail: (rail: number | null) => void;
      onPick: (cell: MapCell) => void;
      onFold: (group: string) => void;
      onFrom: (label: string) => void;
      /** The map is being moved: the card that follows the pointer steps away. */
      onMove: () => void;
    }
  >(function Canvas({ layout, rails, fitKey, from, onHover, onRail, onPick, onFold, onFrom, onMove }, ref) {
    const frame = useRef<HTMLDivElement>(null);
    const stage = useRef<HTMLDivElement>(null);
    const view = useRef({ x: MARGIN, y: MARGIN, k: 1 });
    const size = useRef({ w: layout.width, h: layout.height });
    size.current = { w: layout.width, h: layout.height };
    const cells = useRef(layout.cells);
    cells.current = layout.cells;

    /** Draws the map where `view` says, never out of sight. Says whether it moved. */
    const apply = useCallback((): boolean => {
      const f = frame.current;
      const s = stage.current;
      if (!f || !s) return false;
      const v = view.current;
      const within = (at: number, room: number, taken: number) =>
        Math.max(Math.min(MARGIN, room - taken - MARGIN), Math.min(at, Math.max(MARGIN, room - taken - MARGIN)));
      v.x = within(v.x, f.clientWidth, size.current.w * v.k);
      v.y = within(v.y, f.clientHeight, size.current.h * v.k);
      const next = `translate(${v.x}px, ${v.y}px) scale(${v.k})`;
      if (s.style.transform === next) return false;
      s.style.transform = next;
      return true;
    }, []);

    const zoomAt = useCallback(
      (k: number, px: number, py: number) => {
        const v = view.current;
        const next = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, k));
        v.x = px - ((px - v.x) / v.k) * next;
        v.y = py - ((py - v.y) / v.k) * next;
        v.k = next;
        return apply();
      },
      [apply],
    );

    const fit = useCallback(
      (whole: boolean) => {
        const f = frame.current;
        if (!f) return;
        const wide = (f.clientWidth - 2 * MARGIN) / size.current.w;
        const tall = (f.clientHeight - 2 * MARGIN) / size.current.h;
        // To start with, as wide as the window allows while the names stay readable; "Fit" shows the whole of it.
        const k = whole ? Math.max(MIN_ZOOM, Math.min(wide, tall, 1)) : Math.max(0.6, Math.min(wide, 1));
        view.current = { k, x: Math.max(MARGIN, (f.clientWidth - size.current.w * k) / 2), y: MARGIN };
        apply();
      },
      [apply],
    );

    // biome-ignore lint/correctness/useExhaustiveDependencies: fitKey is the trigger; opening a group keeps the map where it is
    useLayoutEffect(() => fit(false), [fit, fitKey]);
    useLayoutEffect(() => void apply());

    useImperativeHandle(
      ref,
      () => ({
        zoom: (by) => {
          const f = frame.current;
          if (f) zoomAt(view.current.k * by, f.clientWidth / 2, f.clientHeight / 2);
        },
        fit: () => fit(true),
        reveal: (id) => {
          const f = frame.current;
          const c = cells.current.find((x) => x.id === id);
          if (!f || !c) return;
          const v = view.current;
          const left = c.x * v.k + v.x;
          const top = c.y * v.k + v.y;
          const w = c.w * v.k;
          const h = c.h * v.k;
          if (left < MARGIN || left + w > f.clientWidth - MARGIN) v.x += f.clientWidth / 2 - (left + w / 2);
          if (top < MARGIN || top + h > f.clientHeight - MARGIN) v.y += f.clientHeight / 2 - (top + h / 2);
          apply();
        },
        paint: (path, picked) => {
          const root = frame.current;
          if (!root) return;
          for (const el of root.querySelectorAll("[data-on]")) el.removeAttribute("data-on");
          for (const el of root.querySelectorAll("[data-picked]")) el.removeAttribute("data-picked");
          if (picked) for (const el of root.querySelectorAll<HTMLElement>("[data-cell]")) if (el.dataset.cell === picked) el.setAttribute("data-picked", "");
          if (!path) return root.removeAttribute("data-focus");
          root.setAttribute("data-focus", "");
          // A source's line down beside a column is lit when one of its arrows there is.
          const drops = new Set<string>();
          for (const el of root.querySelectorAll<HTMLElement | SVGElement>("[data-dim]")) {
            const d = el.dataset;
            if (d.drop != null) continue;
            const on =
              d.cell != null
                ? path.cells.has(d.cell)
                : d.wire != null
                  ? path.wires.has(d.wire)
                  : d.stub != null
                    ? path.cells.has(d.stub) && path.rails.has(Number(d.rail))
                    : path.rails.has(Number(d.rail));
            if (!on) continue;
            el.setAttribute("data-on", "");
            if (d.of) drops.add(d.of);
          }
          for (const el of root.querySelectorAll<SVGElement>("[data-drop]")) if (drops.has(el.dataset.drop!)) el.setAttribute("data-on", "");
        },
      }),
      [apply, fit, zoomAt],
    );

    // Two fingers or the wheel move the map; with Ctrl or ⌘ (a pinch, on a trackpad) they zoom about the pointer.
    // Where the map has nowhere left to go, the page scrolls as usual.
    useEffect(() => {
      const f = frame.current;
      if (!f) return;
      const wheel = (e: WheelEvent) => {
        let moved: boolean;
        if (e.ctrlKey || e.metaKey) {
          const box = f.getBoundingClientRect();
          // A pinch sends small steps and a wheel large ones: one notch is a step of about a third, not a leap to the limit.
          const step = Math.max(-30, Math.min(30, e.deltaY));
          moved = zoomAt(view.current.k * Math.exp(-step * 0.01), e.clientX - box.left, e.clientY - box.top);
        } else {
          view.current.x -= e.deltaX;
          view.current.y -= e.deltaY;
          moved = apply();
        }
        if (moved || e.ctrlKey || e.metaKey) {
          e.preventDefault();
          onMove();
        }
      };
      f.addEventListener("wheel", wheel, { passive: false });
      const resized = new ResizeObserver(() => void apply());
      resized.observe(f);
      return () => {
        f.removeEventListener("wheel", wheel);
        resized.disconnect();
      };
    }, [apply, zoomAt, onMove]);

    // Dragging anywhere moves the map; a press that doesn't move is a click on what is under it.
    const drag = useRef<{ id: number; x: number; y: number; moved: boolean } | null>(null);
    const dragged = useRef(false);
    return (
      <div
        ref={frame}
        className="keelson-map relative h-full w-full cursor-grab touch-none overflow-hidden bg-kumo-recessed select-none"
        onScroll={(e) => {
          // A box given focus must not scroll the frame under the map: the map moves instead.
          e.currentTarget.scrollLeft = 0;
          e.currentTarget.scrollTop = 0;
        }}
        onPointerDown={(e) => {
          if (e.button === 0) drag.current = { id: e.pointerId, x: e.clientX, y: e.clientY, moved: false };
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (!d || d.id !== e.pointerId) return;
          if (!d.moved && Math.hypot(e.clientX - d.x, e.clientY - d.y) < 5) return;
          if (!d.moved) {
            d.moved = true;
            dragged.current = true;
            e.currentTarget.setPointerCapture(e.pointerId);
            onMove();
          }
          view.current.x += e.clientX - d.x;
          view.current.y += e.clientY - d.y;
          d.x = e.clientX;
          d.y = e.clientY;
          apply();
        }}
        onPointerUp={() => {
          drag.current = null;
          // The click that ends a drag isn't a click on what the pointer happens to be over.
          setTimeout(() => {
            dragged.current = false;
          }, 0);
        }}
        onPointerCancel={() => {
          drag.current = null;
          dragged.current = false;
        }}
        onClickCapture={(e) => {
          if (!dragged.current) return;
          e.stopPropagation();
          e.preventDefault();
        }}
        onFocusCapture={(e) => {
          const id = (e.target as HTMLElement).dataset?.cell;
          if (!id || !(e.target as HTMLElement).matches(":focus-visible")) return;
          const f = frame.current!;
          const c = cells.current.find((x) => x.id === id);
          const v = view.current;
          if (!c) return;
          // Tabbing to a box off the edge brings it just into view.
          const left = c.x * v.k + v.x;
          const top = c.y * v.k + v.y;
          if (left < MARGIN) v.x += MARGIN - left;
          else if (left + c.w * v.k > f.clientWidth - MARGIN) v.x -= left + c.w * v.k - (f.clientWidth - MARGIN);
          if (top < MARGIN) v.y += MARGIN - top;
          else if (top + c.h * v.k > f.clientHeight - MARGIN) v.y -= top + c.h * v.k - (f.clientHeight - MARGIN);
          apply();
        }}
      >
        <div ref={stage} className="absolute top-0 left-0 origin-top-left" style={{ width: layout.width, height: layout.height }}>
          {layout.sections.map((s) => (
            <div key={s.id} className="absolute rounded-lg bg-kumo-base/50 ring ring-kumo-hairline" style={{ left: s.x, top: s.y, width: s.w, height: s.h }}>
              <div className="flex items-center gap-1.5 px-2 text-[11px] text-kumo-subtle" style={{ height: MAP_SIZE.sectionTitle }}>
                {s.provider && <ProviderIcon provider={s.provider} className="h-3 w-3" />}
                <span className="min-w-0 flex-1 truncate" title={s.label}>
                  {s.label}
                </span>
                <span className="tabular-nums">{num(s.things)}</span>
              </div>
            </div>
          ))}

          <svg className="pointer-events-none absolute top-0 left-0 overflow-visible" width={layout.width} height={layout.height} aria-hidden>
            <defs>
              <Arrow id="kmap-arrow-plain" fill="var(--text-color-kumo-subtle)" />
              <Arrow id="kmap-arrow-danger" fill="var(--text-color-kumo-danger)" />
              {layout.rails.map((r) => (
                <Arrow key={r.index} id={`kmap-arrow-rail-${r.index}`} fill={sourceColor(r.source)} />
              ))}
            </defs>
            {layout.wires.map((w) => (
              <Wire key={w.id} w={w} />
            ))}
            {layout.rails.map((r) => {
              const dash = dashOf(r.source.kind);
              return (
                <g key={r.index} style={{ color: sourceColor(r.source) }} stroke="currentColor" strokeWidth={1.75} fill="none">
                  {r.drops.length > 0 && <line data-dim data-rail={r.index} x1={r.x1} y1={r.y} x2={r.x2} y2={r.y} strokeDasharray={dash} />}
                  {r.drops.map((d) => (
                    <g key={d.x} data-dim data-drop={`${r.index}|${d.x}`}>
                      <line x1={d.x} y1={r.y} x2={d.x} y2={d.y2} strokeDasharray={dash} />
                      <circle cx={d.x} cy={r.y} r={2.5} fill="currentColor" stroke="none" />
                    </g>
                  ))}
                  {r.drops.flatMap((d) =>
                    d.stubs.map((s) => (
                      <line
                        key={`${d.x}|${s.cell}`}
                        data-dim
                        data-stub={s.cell}
                        data-rail={r.index}
                        data-of={`${r.index}|${d.x}`}
                        x1={d.x}
                        y1={s.y}
                        x2={s.x2 - 1}
                        y2={s.y}
                        markerEnd={`url(#kmap-arrow-rail-${r.index})`}
                      />
                    )),
                  )}
                </g>
              );
            })}
          </svg>

          {layout.rails.map((r) => {
            const pressed = from != null && (r.source.label === from || r.source.folded.includes(from));
            const one = r.source.folded.length === 0;
            return (
              <button
                key={r.index}
                type="button"
                data-dim
                data-rail={r.index}
                aria-pressed={pressed}
                title={
                  one
                    ? `${plural(r.source.reaches, "thing")} can be reached from ${sourceHint(r.source)}. Click to show only those.`
                    : `${r.source.folded.join(", ")}: pick one under Reachable from to show only what it reaches.`
                }
                className={cn(
                  "absolute flex cursor-pointer items-center gap-1.5 rounded-full bg-kumo-base px-2.5 text-xs text-kumo-default shadow-xs ring ring-kumo-line hover:ring-kumo-interact",
                  pressed && "ring-2 ring-kumo-brand",
                )}
                style={{ left: r.chip.x, top: r.chip.y, width: r.chip.w, height: r.chip.h }}
                onPointerEnter={(e) => e.pointerType !== "touch" && onRail(r.index)}
                onPointerLeave={() => onRail(null)}
                onFocus={() => onRail(r.index)}
                onBlur={() => onRail(null)}
                onClick={() => one && onFrom(r.source.label)}
              >
                <LineKey rail={r.source} />
                <SourceIcon kind={r.source.kind} />
                <span className="min-w-0 flex-1 truncate text-left">{sourceName(r.source.label)}</span>
                <span className="tabular-nums text-kumo-subtle">{num(r.source.reaches)}</span>
              </button>
            );
          })}

          {layout.columns.map((c) => (
            <div key={c.id} className="absolute flex items-baseline gap-2 px-2" style={{ left: c.x, top: c.y + 10, width: c.w }} title={c.description}>
              <span className="text-sm font-semibold text-kumo-default">{c.label}</span>
              <span className="text-xs tabular-nums text-kumo-subtle">{num(c.things)}</span>
            </div>
          ))}

          {layout.heads.map((h) => (
            <button
              key={h.group}
              type="button"
              title="Fold these back into one box"
              className="absolute flex cursor-pointer items-center gap-1 rounded px-1.5 text-[11px] text-kumo-subtle hover:bg-kumo-tint hover:text-kumo-default"
              style={{ left: h.x, top: h.y, width: h.w, height: h.h }}
              onClick={() => onFold(h.group)}
            >
              <CaretDownIcon size={11} className="shrink-0" />
              <span className="min-w-0 flex-1 truncate text-left">{h.label}</span>
              <span>Fold</span>
            </button>
          ))}

          {layout.cells.map((c) => (
            <Cell key={c.id} cell={c} rails={rails} onHover={onHover} onPick={onPick} />
          ))}
        </div>
      </div>
    );
  }),
);

/* -------------------------------------------------- what a thing has to say */

function Heading({ children }: { children: ReactNode }) {
  return <div className="mb-1 text-xs font-medium tracking-wide text-kumo-subtle uppercase">{children}</div>;
}

/** Who a thing lets in: each source with its line's key, and the ports or ranges that let it in. */
function Reach({ reach, rails, most }: { reach: MapReach[]; rails: RailSource[]; most: number }) {
  return (
    <ul className="m-0 flex list-none flex-col gap-1 p-0">
      {reach.map((r) => {
        const rail = rails[railIndex(rails, r.source)];
        return (
          <li key={r.source} className="flex items-baseline gap-2">
            {rail && <LineKey rail={rail} />}
            <span className="shrink-0 text-kumo-default">{sourceName(r.source)}</span>
            {r.how.length > 0 && (
              <span className="min-w-0 font-mono text-xs break-words text-kumo-subtle">
                {r.how.slice(0, most).join(", ")}
                {r.how.length > most ? ` +${num(r.how.length - most)}` : ""}
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function vulnsText(n: MapNode): string | null {
  const v = n.vulns;
  if (!v?.images) return null;
  if (!v.scanned) return `Runs ${plural(v.images, "image")}, not scanned yet`;
  const found = [
    v.exploited ? `${num(v.exploited)} known to be exploited` : "",
    v.critical ? `${num(v.critical)} critical` : "",
    v.high ? `${num(v.high)} high` : "",
  ].filter(Boolean);
  const of = v.scanned === v.images ? plural(v.images, "image") : `${num(v.scanned)} of ${plural(v.images, "image")} scanned`;
  return found.length
    ? `${of}: ${found.join(", ")} ${v.exploited + v.critical + v.high === 1 ? "vulnerability" : "vulnerabilities"}`
    : `${of}: no critical or high vulnerabilities`;
}

/** The card that follows the pointer: enough to know what the thing is and what is wrong, with the rest a click away. */
function CardBody({ cell, rails }: { cell: MapCell; rails: RailSource[] }) {
  const n = cell.node;
  const total = totalScored(cell.findings);
  if (!n) {
    const worst = cell.members.filter((m) => totalScored(m.findings) > 0).slice(0, 4);
    return (
      <>
        <div className="font-medium text-kumo-default">
          {num(cell.members.length)} × {cell.kind}
        </div>
        <div className="text-xs text-kumo-subtle">{cell.members[0].sectionLabel}</div>
        {cell.reach.length > 0 && (
          <ul className="m-0 mt-2 flex list-none flex-col gap-1 p-0">
            {cell.reach.map((r) => (
              <li key={r.rail} className="flex items-baseline gap-2">
                <LineKey rail={rails[r.rail]} />
                <span className="text-kumo-default">{sourceName(rails[r.rail].label)}</span>
                <span className="text-xs text-kumo-subtle tabular-nums">reaches {num(r.members)}</span>
              </li>
            ))}
          </ul>
        )}
        {total > 0 && (
          <div className="mt-2">
            <div className="text-kumo-default">
              {plural(total, "open finding")}: {countsText(cell.findings)}
            </div>
            {worst.length > 0 && <div className="mt-0.5 truncate text-xs text-kumo-subtle">Most on {worst.map((m) => m.name).join(", ")}</div>}
          </div>
        )}
        <div className="mt-2 text-xs text-kumo-subtle">Click to open the group</div>
      </>
    );
  }
  const vulns = vulnsText(n);
  return (
    <>
      <div className="font-medium break-words text-kumo-default">{n.name}</div>
      <div className="text-xs text-kumo-subtle">{[n.kind, n.detail, n.column === "names" ? null : n.sectionLabel].filter(Boolean).join(" · ")}</div>
      {n.outside && (
        <div className="mt-2 text-kumo-subtle">Leads to nothing in the connected accounts: another company's service, or a record left behind.</div>
      )}
      {n.reach.length > 0 ? (
        <div className="mt-2">
          <Heading>Who can reach it</Heading>
          <Reach reach={n.reach} rails={rails} most={4} />
        </div>
      ) : (
        n.column !== "names" && n.column !== "code" && <div className="mt-2 text-kumo-subtle">Nothing outside reaches it directly.</div>
      )}
      {total > 0 && (
        <div className="mt-2">
          <Heading>
            {plural(total, "open finding")}: {countsText(n.findings)}
          </Heading>
          <ul className="m-0 flex list-none flex-col gap-1 p-0">
            {n.top.slice(0, 3).map((f) => (
              <li key={f.fingerprint} className="flex items-baseline gap-2">
                <span className="w-14 shrink-0 text-xs text-kumo-subtle">{SEVERITY_LABEL[f.severity]}</span>
                <span className="min-w-0 text-kumo-default">{f.title}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {vulns && <div className="mt-2 text-kumo-default">{vulns}</div>}
      <div className="mt-2 text-xs text-kumo-subtle">Click for everything about it</div>
    </>
  );
}

function HoverCard({
  cell,
  rails,
  at,
}: {
  cell: MapCell;
  rails: RailSource[];
  at: { left: number; right: number; top: number; room: { w: number; h: number } };
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    // Beside the box, on whichever side has room, and never off the bottom.
    let left = at.right + 12;
    if (left + el.offsetWidth > at.room.w - 8) left = at.left - el.offsetWidth - 12;
    setPos({ left: Math.max(8, left), top: Math.max(8, Math.min(at.top, at.room.h - el.offsetHeight - 8)) });
  }, [at]);
  return (
    <div
      ref={ref}
      role="tooltip"
      className="keelson-map-key pointer-events-none absolute z-20 w-80 rounded-lg bg-kumo-base p-3 text-sm shadow-lg ring ring-kumo-line"
      style={{ left: pos?.left ?? 0, top: pos?.top ?? 0, visibility: pos ? "visible" : "hidden" }}
    >
      <CardBody cell={cell} rails={rails} />
    </div>
  );
}

/** Everything about the thing that was picked, beside the map: what the card says and all it leaves out. */
function Details({
  node,
  layout,
  rails,
  graph,
  entity,
  close,
  go,
}: {
  node: MapNode;
  layout: MapLayout;
  rails: RailSource[];
  /** The whole map's lines, for the thing's paths. */
  graph: ReachGraph;
  entity: { id: number; name: string };
  close: () => void;
  /** Picks another box: a thing, or a folded group, which opens. */
  go: (cell: MapCell) => void;
}) {
  const mine = layout.cells.find((c) => c.members.some((m) => m.id === node.id));
  const at = new Map(layout.cells.map((c) => [c.id, c]));
  const nameOf = (c: MapCell | undefined) => (c ? (c.node ? c.node.name : `${num(c.members.length)} × ${c.kind}`) : "");
  const into = layout.wires.filter((w) => w.to === mine?.id);
  const out = layout.wires.filter((w) => w.from === mine?.id);
  const total = totalScored(node.findings);
  const vulns = vulnsText(node);
  const openReach = useReach();
  const reached = useMemo(() => reachOf(graph, node.id), [graph, node.id]);
  const hop = (w: MapWire, other: string) => {
    const c = at.get(other);
    return (
      <li key={w.id} className="flex flex-col">
        <Link variant="plain" render={<button type="button" className="text-left" onClick={() => c && go(c)} />}>
          {nameOf(c)}
        </Link>
        <span className="text-xs text-kumo-subtle">{wireText(w)}</span>
      </li>
    );
  };
  return (
    <aside
      className="keelson-map-key absolute top-0 right-0 bottom-0 z-10 flex w-full flex-col overflow-y-auto border-l border-kumo-hairline bg-kumo-base text-sm sm:w-[23rem]"
      aria-label={`About ${node.name}`}
    >
      <div className="flex items-start gap-2 border-b border-kumo-hairline p-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5 text-xs text-kumo-subtle">
            {node.provider && <ProviderIcon provider={node.provider} className="h-3 w-3" />}
            <span>{node.kind}</span>
          </div>
          <div className="font-medium break-words text-kumo-default">{node.name}</div>
          <div className="text-xs break-words text-kumo-subtle">
            {[node.detail, node.column === "names" ? `In ${node.sectionLabel}` : node.sectionLabel].filter(Boolean).join(" · ")}
          </div>
        </div>
        <Button variant="ghost" size="sm" shape="square" aria-label="Close" icon={<XIcon />} onClick={close} />
      </div>
      <div className="flex flex-col gap-4 p-3">
        {node.outside && (
          <p className="m-0 text-kumo-subtle">It leads to nothing in the connected accounts: another company's service, or a record left behind.</p>
        )}
        {node.column !== "names" && node.column !== "code" && (
          <div>
            <Heading>Who can reach it</Heading>
            {node.reach.length > 0 ? (
              <Reach reach={node.reach} rails={rails} most={60} />
            ) : (
              <p className="m-0 text-kumo-subtle">
                {into.length ? "Nothing outside reaches it directly, only what leads to it." : "Nothing outside reaches it, as far as its scan shows."}
              </p>
            )}
            {node.exposure && <p className="m-0 mt-1.5 text-xs text-kumo-subtle">{node.exposure}</p>}
          </div>
        )}
        {reached && reached.verdict !== "none" && (
          <div>
            <Heading>How it is reached</Heading>
            <div className="flex flex-col items-start gap-1.5">
              <VerdictBadge verdict={reached.verdict} />
              <p className="m-0 text-kumo-default">{reached.summary}</p>
              {reached.routes.edges.length > 0 && (
                <Link
                  variant="plain"
                  render={
                    <button
                      type="button"
                      className="text-left"
                      onClick={() =>
                        openReach({
                          title: node.name,
                          description: `${node.kind}${node.column === "names" ? "" : ` · ${node.sectionLabel}`}: every route a request takes through it, from who can send one to what it forwards to.`,
                          data: { entityId: entity.id, entity: entity.name, things: [reached], more: 0, note: null },
                        })
                      }
                    />
                  }
                >
                  {reached.routes.routes.length
                    ? `Every route, drawn (${num(reached.routes.routes.length + reached.routes.more)})`
                    : node.column === "names"
                      ? "Where it leads, drawn"
                      : "What it forwards to, drawn"}
                </Link>
              )}
            </div>
          </div>
        )}
        {into.length > 0 && (
          <div>
            <Heading>Reached through</Heading>
            <ul className="m-0 flex list-none flex-col gap-1.5 p-0">{into.map((w) => hop(w, w.from))}</ul>
          </div>
        )}
        {out.length > 0 && (
          <div>
            <Heading>{node.column === "names" ? "Leads to" : "Goes on to"}</Heading>
            <ul className="m-0 flex list-none flex-col gap-1.5 p-0">{out.map((w) => hop(w, w.to))}</ul>
          </div>
        )}
        <div>
          <Heading>Open findings</Heading>
          {total > 0 ? (
            <>
              <ul className="m-0 flex list-none flex-col gap-2 p-0">
                {node.top.map((f) => (
                  <li key={f.fingerprint} className="flex flex-col items-start gap-0.5">
                    <SeverityBadge severity={f.severity} />
                    <Link variant="plain" href={`/findings/${f.fingerprint}`}>
                      {f.title}
                    </Link>
                  </li>
                ))}
              </ul>
              {node.findingsHref && (
                <p className="m-0 mt-2">
                  <Link href={node.findingsHref}>
                    {total > node.top.length ? `All ${num(total)} in Findings` : "Open in Findings"} ({countsText(node.findings)})
                  </Link>
                </p>
              )}
            </>
          ) : (
            <p className="m-0 text-kumo-subtle">None.</p>
          )}
        </div>
        {vulns && (
          <div>
            <Heading>What it runs</Heading>
            <p className="m-0 text-kumo-default">{vulns}</p>
          </div>
        )}
        {node.identity && (
          <div>
            <Heading>Runs as</Heading>
            <p className="m-0 text-kumo-default">
              {node.identity.kind} {node.identity.name}, which {identityText(node.identity)}
              {node.identity.limit ? `, limited by ${node.identity.limit}` : ""}.
            </p>
            <Link href={`/attack-paths?scope=${encodeURIComponent(`e:${entity.id}`)}&thing=${encodeURIComponent(node.id)}`}>Its attack paths</Link>
          </div>
        )}
        {node.facts.length > 0 && (
          <div>
            <Heading>About it</Heading>
            <ul className="m-0 flex list-none flex-col gap-1 p-0 text-kumo-default">
              {node.facts.map((f) => (
                <li key={f} className="break-words">
                  {f}
                </li>
              ))}
            </ul>
          </div>
        )}
        {(node.page || node.link) && (
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {node.page && <Link href={node.page}>Its page in Keelson</Link>}
            {node.link && (
              <Link href={node.link} target="_blank" rel="noreferrer">
                <span className="inline-flex items-center gap-1 align-middle">
                  Open where it lives <ArrowSquareOutIcon size={13} />
                </span>
              </Link>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}

/** What the lines mean. A source's colour is named by its chip on the map itself. */
function Legend() {
  const sample = (dash: string | undefined, tone: string, label: string) => (
    <span className="inline-flex items-center gap-1.5">
      <svg width="26" height="8" aria-hidden className={tone}>
        <line x1="1" y1="4" x2="20" y2="4" stroke="currentColor" strokeWidth="1.5" strokeDasharray={dash} strokeLinecap="round" />
        <path d="M19,1 L25,4 L19,7 z" fill="currentColor" />
      </svg>
      {label}
    </span>
  );
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      {sample(undefined, "text-kumo-subtle", "Leads or forwards to")}
      {sample("7 4", "text-kumo-subtle", "Through Cloudflare's proxy")}
      {sample(undefined, "text-kumo-danger", "Can be reached past what is in front of it")}
      {sample("1 5", "text-kumo-subtle", "Built from")}
    </div>
  );
}

/* ---------------------------------------------------------------------- page */

export function MapPage() {
  const { params } = useLocation();
  const entity = params.get("entity");
  const { data, error, loading, reload } = useScopedApi<MapResponse>(`/api/map${entity ? `?entity=${encodeURIComponent(entity)}` : ""}`, null, { keep: "map" });
  if (error || !data?.scan || !data.map) {
    return <PageState title={TITLE} description={DESCRIPTION} error={error} loading={!data && loading} empty={!!data} retry={reload} />;
  }
  return <MapBody key={data.entityId} data={data} view={data.map} busy={loading} />;
}

function MapBody({ data, view, busy }: { data: MapResponse; view: MapView; busy: boolean }) {
  const { params } = useLocation();
  const q = params.get("q") || "";
  const from = params.get("from");
  const issues = params.get("issues") === "1";
  const outside = params.get("outside") === "1";
  const [opened, setOpened] = useState<ReadonlySet<string> | "all">(() => new Set());
  const [picked, setPicked] = useState<string | null>(null);
  const [hover, setHover] = useState<{ cell: string; left: number; right: number; top: number; room: { w: number; h: number } } | null>(null);
  const [rail, setRail] = useState<number | null>(null);
  const canvas = useRef<CanvasHandle>(null);
  const room = useRef<HTMLDivElement>(null);

  // The lines' colours are decided from the whole map, so a filter never repaints one.
  const rails = useMemo(() => railsOf(view.sources), [view.sources]);
  // Paths follow every line of the map, whatever the filters show.
  const graph = useMemo(() => reachGraph(view), [view]);
  const entity = useMemo(
    () => ({ id: data.entityId ?? 0, name: data.entities.find((e) => e.id === data.entityId)?.name ?? "" }),
    [data.entityId, data.entities],
  );
  const source = from && view.sources.some((s) => s.label === from) ? from : null;
  const shown = useMemo(() => shownIds(view, { q, from: source, issues, outside }), [view, q, source, issues, outside]);
  const narrowed = searchWords(q).length > 0 || !!source || issues;
  const layout = useMemo(
    () => layoutMap(view, rails, narrowed && (shown?.size ?? view.nodes.length) <= OPEN_UNDER ? "all" : opened, shown),
    [view, rails, opened, shown, narrowed],
  );
  const elsewhere = useMemo(() => view.nodes.filter((n) => n.outside).length, [view.nodes]);
  const node = picked ? (view.nodes.find((n) => n.id === picked) ?? null) : null;
  const pickedCell = node ? (layout.cells.find((c) => c.members.some((m) => m.id === node.id))?.id ?? null) : null;

  // What is lit: what the pointer is on, else what was picked.
  useLayoutEffect(() => {
    const focus = hover ? { cell: hover.cell } : rail != null ? { rail } : pickedCell ? { cell: pickedCell } : null;
    canvas.current?.paint(focus ? pathThrough(layout, focus) : null, pickedCell);
  }, [layout, hover, rail, pickedCell]);

  const onHover = useCallback((cell: string | null, box: DOMRect | null) => {
    const r = room.current?.getBoundingClientRect();
    setHover(cell && box && r ? { cell, left: box.left - r.left, right: box.right - r.left, top: box.top - r.top, room: { w: r.width, h: r.height } } : null);
  }, []);
  const onMove = useCallback(() => setHover(null), []);
  const onPick = useCallback((cell: MapCell) => {
    if (cell.node) return setPicked((was) => (was === cell.node!.id ? null : cell.node!.id));
    setHover(null);
    setOpened((was) => (was === "all" ? was : new Set([...was, cell.group!])));
  }, []);
  const onFold = useCallback(
    (group: string) =>
      setOpened((was) => {
        // "All open" becomes every group but this one.
        const next = new Set(was === "all" ? layout.heads.map((h) => h.group) : was);
        next.delete(group);
        return next;
      }),
    [layout.heads],
  );
  const onFrom = useCallback((label: string) => setParams({ from: new URL(location.href).searchParams.get("from") === label ? null : label }), []);
  const go = useCallback(
    (cell: MapCell) => {
      onPick(cell);
      canvas.current?.reveal(cell.id);
    },
    [onPick],
  );

  const hovered = hover ? layout.cells.find((c) => c.id === hover.cell) : null;
  const pick = (key: string, value: string | null) => setParams({ [key]: value });
  const allOpen = opened === "all";

  return (
    <Page title={TITLE} description={DESCRIPTION}>
      <ListCard
        toolbar={
          <>
            {data.entities.length > 1 && (
              <Select
                aria-label="Entity"
                className="min-w-36 flex-1 sm:w-48 sm:flex-none"
                value={String(data.entityId)}
                onValueChange={(v) => pick("entity", String(v))}
                items={Object.fromEntries(data.entities.map((e) => [String(e.id), e.name]))}
              />
            )}
            <SearchBox placeholder="Search the map" value={q} onChange={(term) => pick("q", term || null)} busy={busy} />
            {view.sources.length > 0 && (
              <Select
                aria-label="Reachable from"
                className="min-w-36 flex-1 sm:w-60 sm:flex-none"
                value={source ?? ALL}
                onValueChange={(v) => pick("from", v === ALL ? null : String(v))}
                items={{
                  [ALL]: "Reachable from: all",
                  ...Object.fromEntries(view.sources.map((s) => [s.label, `Reachable from: ${sourceName(s.label)}`])),
                }}
              />
            )}
            <span className="inline-flex items-center gap-2 text-sm text-kumo-subtle">
              <Switch aria-label="Only things with open findings" checked={issues} onCheckedChange={(v: boolean) => pick("issues", v ? "1" : null)} />
              <span aria-hidden>With open findings</span>
            </span>
            {elsewhere > 0 && (
              <span className="inline-flex items-center gap-2 text-sm text-kumo-subtle">
                <Switch
                  aria-label="Also names that lead outside the connected accounts"
                  checked={outside}
                  onCheckedChange={(v: boolean) => pick("outside", v ? "1" : null)}
                />
                <span aria-hidden>Names that lead elsewhere ({num(elsewhere)})</span>
              </span>
            )}
          </>
        }
        footer={
          <>
            <Legend />
            <span>
              {plural(layout.things, "thing")}, scanned {ago(data.scan?.oldestFinishedAt)}
            </span>
          </>
        }
      >
        <div ref={room} className={cn("relative h-[calc(100dvh-21rem)] min-h-[26rem] overflow-hidden", busy && "opacity-70")}>
          {layout.cells.length ? (
            <Canvas
              ref={canvas}
              layout={layout}
              rails={rails}
              fitKey={`${data.entityId}|${data.scan?.id}`}
              from={source}
              onHover={onHover}
              onRail={setRail}
              onPick={onPick}
              onFold={onFold}
              onFrom={onFrom}
              onMove={onMove}
            />
          ) : (
            <NoRows>
              {narrowed
                ? "Nothing on the map matches. Clear the search or the filters to see all of it."
                : elsewhere > 0
                  ? `The latest scans found only ${plural(elsewhere, "name")} that ${elsewhere === 1 ? "leads" : "lead"} outside the connected accounts. Turn on Names that lead elsewhere to see ${elsewhere === 1 ? "it" : "them"}.`
                  : "Nothing to draw yet: the latest scans found no names, servers, load balancers, data or repositories."}
            </NoRows>
          )}
          {layout.cells.length > 0 && (
            <div className="absolute bottom-3 left-3 z-10 flex items-center gap-1 rounded-lg bg-kumo-base p-1 shadow-xs ring ring-kumo-line">
              <Button
                variant="ghost"
                size="sm"
                shape="square"
                aria-label={allOpen ? "Fold large groups" : "Open every group"}
                title={allOpen ? "Fold every large group back into one box" : "Open every group, so each thing has a box of its own"}
                icon={allOpen ? <ArrowsInSimpleIcon /> : <ArrowsOutSimpleIcon />}
                onClick={() => setOpened(allOpen ? new Set() : "all")}
              />
              <Button
                variant="ghost"
                size="sm"
                shape="square"
                aria-label="Zoom out"
                title="Zoom out"
                icon={<MinusIcon />}
                onClick={() => canvas.current?.zoom(1 / 1.25)}
              />
              <Button
                variant="ghost"
                size="sm"
                shape="square"
                aria-label="Zoom in"
                title="Zoom in"
                icon={<PlusIcon />}
                onClick={() => canvas.current?.zoom(1.25)}
              />
              <Button
                variant="ghost"
                size="sm"
                shape="square"
                aria-label="Fit the whole map"
                title="Fit the whole map"
                icon={<CornersOutIcon />}
                onClick={() => canvas.current?.fit()}
              />
            </div>
          )}
          {hovered && hover && <HoverCard cell={hovered} rails={rails} at={hover} />}
          {node && <Details node={node} layout={layout} rails={rails} graph={graph} entity={entity} close={() => setPicked(null)} go={go} />}
        </div>
      </ListCard>
      {view.notes.length > 0 && (
        <div className="flex flex-col gap-1 text-sm text-kumo-subtle">
          {view.notes.map((n) => (
            <p key={n} className="m-0 max-w-4xl">
              {n}
            </p>
          ))}
        </div>
      )}
    </Page>
  );
}
