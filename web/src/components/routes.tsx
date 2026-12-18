// Every route through a thing as a picture (routesOf in src/shared/reach.ts, laid
// out by src/shared/route-layout.ts): who sends the request on the left, the
// names in public DNS, each load balancer, target group and step, to the thing and
// on to what it forwards to, with every route listed under it. Pointing at a box
// or a route lights the routes through it, so one picture answers "how is this
// reached" at a glance and each way can still be followed one by one.
//
// Lines and boxes look like the Map's (web/src/pages/Map.tsx): a source's line in
// its colour, Cloudflare's proxy dashed, a way past a load balancer or Cloudflare
// in red.

import { memo, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Badge, Link, cn } from "@cloudflare/kumo";
import { ArrowSquareOutIcon, BugIcon, GlobeIcon, HouseLineIcon, QuestionIcon, ShieldWarningIcon, TagIcon, WarningIcon } from "@phosphor-icons/react";
import {
  BUILT_IN,
  isOwnLabel,
  OWN_LABELS,
  dashboardName,
  layoutRoutes,
  num,
  plural,
  ROUTE_SIZE,
  SCORED_SEVERITIES,
  SEVERITY_LABEL,
  totalScored,
  type ReachRoute,
  type RouteEdge,
  type RouteMap,
  type RouteNode,
  type SeverityCounts,
} from "../lib.ts";
import { ProviderIcon } from "./ui.tsx";
import { MoreLink, namesList } from "./full-list.tsx";

/** Routes listed before "Show every route". */
const FIRST_ROUTES = 6;
/** Smaller than this, a diagram scrolls instead of shrinking further. */
const MIN_SCALE = 0.72;
const BUILT_INS: string[] = [BUILT_IN.internet, BUILT_IN.cloudflare, BUILT_IN.unknown, ...Object.values(OWN_LABELS)];

/** Each source's colour, as the Map gives it: tags in alphabetical order take the first few tag colours, and the entity's own addresses the neutral one. */
function colours(nodes: RouteNode[]): (source: string | null) => string {
  const tags = [...new Set(nodes.flatMap((n) => (n.role === "source" && n.source && !BUILT_INS.includes(n.source) ? [n.source] : [])))].sort();
  return (s) => {
    if (s === BUILT_IN.internet) return "var(--map-internet)";
    if (s === BUILT_IN.cloudflare) return "var(--map-cloudflare)";
    if (s === BUILT_IN.unknown) return "var(--map-unknown)";
    const i = s ? tags.indexOf(s) : -1;
    return i >= 0 && i < 4 ? `var(--map-tag-${i})` : "var(--map-other)";
  };
}

const PLAIN = "var(--text-color-kumo-subtle)";
const DANGER = "var(--text-color-kumo-danger)";

function wireColour(e: RouteEdge, colour: (s: string | null) => string): string {
  if (e.style === "skips") return DANGER;
  return e.source ? colour(e.source) : PLAIN;
}

function SourceIcon({ source }: { source: string | null }) {
  if (source === BUILT_IN.internet) return <GlobeIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />;
  if (source === BUILT_IN.unknown) return <QuestionIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />;
  if (source === BUILT_IN.cloudflare) return <ProviderIcon provider="cloudflare" className="h-3.5 w-3.5" />;
  if (source && isOwnLabel(source)) return <HouseLineIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />;
  return <TagIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />;
}

const countsText = (c: SeverityCounts): string =>
  SCORED_SEVERITIES.filter((k) => c[k] > 0)
    .map((k) => `${num(c[k])} ${SEVERITY_LABEL[k].toLowerCase()}`)
    .join(", ");

/** Open findings and image vulnerabilities, as the Map's boxes show them. */
function Marks({ n }: { n: RouteNode }) {
  const total = n.findings ? totalScored(n.findings) : 0;
  const worst = n.findings ? SCORED_SEVERITIES.find((k) => n.findings![k] > 0) : undefined;
  const vulns = n.vulns ? n.vulns.exploited + n.vulns.critical + n.vulns.high : 0;
  const tone =
    worst === "critical" || worst === "high"
      ? "bg-kumo-danger-tint text-kumo-danger"
      : worst === "medium"
        ? "bg-kumo-warning-tint text-kumo-warning"
        : "bg-kumo-tint text-kumo-subtle";
  const chip = "inline-flex shrink-0 items-center gap-0.5 rounded px-1 text-[11px] leading-4 tabular-nums";
  return (
    <>
      {vulns > 0 && (
        <span
          className={cn(chip, n.vulns!.exploited ? "bg-kumo-danger-tint text-kumo-danger" : "bg-kumo-tint text-kumo-subtle")}
          title={`Its images: ${plural(vulns, "critical or high vulnerability", "critical or high vulnerabilities")}${n.vulns!.exploited ? `, ${num(n.vulns!.exploited)} known to be exploited` : ""}`}
        >
          <BugIcon size={11} aria-hidden />
          {num(vulns)}
        </span>
      )}
      {total > 0 &&
        (n.findingsHref ? (
          <Link variant="plain" href={n.findingsHref} className={cn(chip, tone)} title={`${plural(total, "open finding")}: ${countsText(n.findings!)}`}>
            <ShieldWarningIcon size={11} aria-hidden />
            {num(total)}
          </Link>
        ) : (
          <span className={cn(chip, tone)} title={`${plural(total, "open finding")}: ${countsText(n.findings!)}`}>
            <ShieldWarningIcon size={11} aria-hidden />
            {num(total)}
          </span>
        ))}
    </>
  );
}

const Box = memo(function Box({
  n,
  box,
  colour,
  dim,
  proxied,
  said,
  onLight,
}: {
  n: RouteNode;
  box: { x: number; y: number; w: number; h: number };
  colour: (s: string | null) => string;
  dim: boolean;
  proxied: boolean;
  /** What every line from a source says, said once in its box instead. */
  said: string | null;
  onLight: (id: string | null) => void;
}) {
  const sub =
    n.role === "group" ? (n.lines[0] ?? n.sub) : n.role === "name" && proxied ? "Hostname · proxied by Cloudflare" : said ? `${n.sub} · ${said}` : n.sub;
  return (
    <div
      tabIndex={-1}
      className={cn(
        "absolute flex flex-col justify-center rounded-md px-2.5 text-left shadow-xs ring transition-opacity",
        n.focus ? "bg-kumo-base ring-2 ring-kumo-brand" : n.role === "group" ? "bg-kumo-elevated ring-kumo-line" : "bg-kumo-base ring-kumo-line",
        n.role === "more" && "ring-dashed",
        dim && "opacity-30",
      )}
      style={{
        left: box.x,
        top: box.y,
        width: box.w,
        height: box.h,
        ...(n.role === "source" ? { boxShadow: `inset 3px 0 0 ${colour(n.source)}` } : {}),
      }}
      title={n.role === "group" ? [`Target group ${n.name}`, ...n.lines].join("\n") : [n.name, n.sub].filter(Boolean).join("\n")}
      onPointerEnter={(e) => e.pointerType !== "touch" && onLight(n.id)}
      onPointerLeave={() => onLight(null)}
    >
      <span className="flex min-w-0 items-center gap-1.5">
        {n.role === "source" ? (
          <SourceIcon source={n.source} />
        ) : n.role === "group" ? null : n.provider ? (
          <ProviderIcon provider={n.provider} className="h-3.5 w-3.5 shrink-0" />
        ) : null}
        {n.role === "group" && <span className="shrink-0 text-[11px] text-kumo-subtle">Target group</span>}
        <span className={cn("min-w-0 flex-1 truncate text-[13px] leading-5 font-medium text-kumo-default", n.role === "name" && "font-mono text-xs")}>
          {n.role === "more" ? (
            <MoreLink list={() => namesList(n.sub ?? "Names", ["name", "names"], n.lines)}>{n.name}</MoreLink>
          ) : n.page ? (
            <Link variant="plain" href={n.page}>
              {n.name}
            </Link>
          ) : (
            n.name
          )}
        </span>
        {n.link && (
          <Link
            href={n.link}
            target="_blank"
            rel="noopener noreferrer"
            className="shrink-0"
            title={`Open in the ${dashboardName(n.link)}`}
            aria-label={`Open ${n.name} in the ${dashboardName(n.link)}`}
          >
            <ArrowSquareOutIcon size={12} />
          </Link>
        )}
      </span>
      <span className="flex min-w-0 items-center gap-1.5">
        {sub && <span className="min-w-0 flex-1 truncate text-[11px] leading-4 text-kumo-subtle">{sub}</span>}
        <Marks n={n} />
      </span>
    </div>
  );
});

/** What a route goes through, in a line of names. */
function RouteSteps({ r, byId }: { r: ReachRoute; byId: Map<string, RouteNode> }) {
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5">
      {r.nodes.map((id, i) => {
        const n = byId.get(id);
        if (!n) return null;
        return (
          <span key={id} className="inline-flex min-w-0 items-center gap-1.5">
            {i > 0 && (
              <span className="text-kumo-subtle" aria-hidden>
                →
              </span>
            )}
            <span className={cn("break-all", n.focus ? "font-medium text-kumo-default" : "text-kumo-default", n.role === "name" && "font-mono text-xs")}>
              {n.role === "group" ? `target group ${n.name}` : n.name}
            </span>
          </span>
        );
      })}
    </span>
  );
}

/** A short stroke in a line's style, for the key under the diagram. */
function Stroke({ colour, dash }: { colour: string; dash?: string }) {
  return (
    <svg width="22" height="8" aria-hidden className="shrink-0 self-center">
      <line x1="1" y1="4" x2="21" y2="4" stroke={colour} strokeWidth="2" strokeLinecap="round" strokeDasharray={dash} />
    </svg>
  );
}

/** The diagram and the list of every route, for one thing. */
export function RoutesView({ routes }: { routes: RouteMap }) {
  const uid = useId().replace(/:/g, "");
  const layout = useMemo(() => layoutRoutes(routes), [routes]);
  const byId = useMemo(() => new Map(routes.nodes.map((n) => [n.id, n])), [routes]);
  const colour = useMemo(() => colours(routes.nodes), [routes]);
  const proxiedNames = useMemo(() => new Set(routes.edges.filter((e) => e.style === "proxied").map((e) => e.from)), [routes]);
  // A source whose lines all say the same ("80 HTTP, 443 HTTPS") says it once, in its box.
  const said = useMemo(() => {
    const labels = new Map<string, Set<string>>();
    for (const e of routes.edges) if (e.label && byId.get(e.from)?.role === "source") labels.set(e.from, (labels.get(e.from) ?? new Set()).add(e.label));
    return new Map([...labels].filter(([, l]) => l.size === 1).map(([id, l]) => [id, [...l][0]]));
  }, [routes, byId]);
  const [lit, setLit] = useState<{ node: string } | { route: number } | null>(null);
  const [all, setAll] = useState(false);

  // Lit: the routes through what is pointed at, and every box and line they take.
  const shown = useMemo(() => {
    if (!lit) return null;
    const picked = "route" in lit ? [routes.routes[lit.route]].filter(Boolean) : routes.routes.filter((r) => r.nodes.includes(lit.node));
    const nodes = new Set<string>("node" in lit ? [lit.node] : []);
    const wires = new Set<string>();
    for (const r of picked)
      r.nodes.forEach((id, i) => {
        nodes.add(id);
        if (i) wires.add(`${r.nodes[i - 1]}>${id}`);
      });
    // A box no route passes through (a name nobody outside can use) still lights its own lines.
    if ("node" in lit && !picked.length) for (const e of routes.edges) if (e.from === lit.node || e.to === lit.node) wires.add(`${e.from}>${e.to}`);
    return { nodes, wires, routes: new Set(picked) };
  }, [lit, routes]);

  // The diagram shrinks to the space it has, down to a size that still reads, and scrolls past that.
  const frame = useRef<HTMLDivElement>(null);
  const [room, setRoom] = useState<number | null>(null);
  useLayoutEffect(() => {
    const el = frame.current;
    if (!el) return;
    // The room inside the frame's padding.
    const measure = () => {
      const css = getComputedStyle(el);
      setRoom(el.clientWidth - Number.parseFloat(css.paddingLeft) - Number.parseFloat(css.paddingRight));
    };
    measure();
    const watch = new ResizeObserver(measure);
    watch.observe(el);
    return () => watch.disconnect();
  }, []);
  const scale = room && layout.width > room ? Math.max(MIN_SCALE, room / layout.width) : 1;

  const edgeOf = useMemo(() => new Map(routes.edges.map((e) => [`${e.from}>${e.to}`, e])), [routes]);
  const strokes = useMemo(() => [...new Set(routes.edges.map((e) => wireColour(e, colour)))], [routes, colour]);
  const list = all ? routes.routes : routes.routes.slice(0, FIRST_ROUTES);
  const styles = new Set(routes.edges.map((e) => e.style));
  const total = routes.routes.length + routes.more;

  if (!routes.edges.length) return null;
  return (
    <div className="keelson-routes flex flex-col gap-3">
      <div ref={frame} className="overflow-x-auto rounded-lg bg-kumo-recessed p-3 ring ring-kumo-hairline">
        <div style={{ width: layout.width * scale, height: layout.height * scale }}>
          <div
            className="relative origin-top-left"
            style={{ width: layout.width, height: layout.height, transform: scale === 1 ? undefined : `scale(${scale})` }}
          >
            <svg width={layout.width} height={layout.height} className="absolute top-0 left-0 overflow-visible" aria-hidden>
              <defs>
                {strokes.map((c, i) => (
                  <marker
                    key={c}
                    id={`${uid}-a${i}`}
                    viewBox="0 0 8 8"
                    refX="7.5"
                    refY="4"
                    markerWidth="7"
                    markerHeight="7"
                    markerUnits="userSpaceOnUse"
                    orient="auto"
                  >
                    <path d="M0,0.6 L7.5,4 L0,7.4 z" fill={c} />
                  </marker>
                ))}
              </defs>
              {layout.wires.map((w) => {
                const e = edgeOf.get(`${w.from}>${w.to}`)!;
                const c = wireColour(e, colour);
                const on = !shown || shown.wires.has(`${w.from}>${w.to}`);
                return (
                  <g key={`${w.from}>${w.to}`} className="transition-opacity" opacity={on ? (e.style === "idle" ? 0.55 : 1) : 0.15}>
                    <path
                      d={w.d}
                      fill="none"
                      stroke={c}
                      strokeWidth={shown && on ? 2.25 : 1.5}
                      strokeLinecap="round"
                      strokeDasharray={e.style === "proxied" ? "7 4" : e.style === "idle" ? "2 4" : undefined}
                      markerEnd={`url(#${uid}-a${strokes.indexOf(c)})`}
                    />
                    <path d={w.d} fill="none" stroke="transparent" strokeWidth={12} style={{ pointerEvents: "stroke" }}>
                      <title>{e.title ?? e.label ?? ""}</title>
                    </path>
                  </g>
                );
              })}
            </svg>
            {layout.wires.map((w) => {
              const e = edgeOf.get(`${w.from}>${w.to}`)!;
              if (!e.label || said.has(w.from)) return null;
              const on = !shown || shown.wires.has(`${w.from}>${w.to}`);
              return (
                <span
                  key={`l:${w.from}>${w.to}`}
                  title={e.title ?? e.label}
                  className={cn(
                    "absolute truncate rounded bg-kumo-recessed px-1 font-mono text-[10px] leading-4 text-kumo-subtle transition-opacity",
                    !on && "opacity-20",
                  )}
                  style={{
                    left: w.lx,
                    top: w.ly - 8,
                    maxWidth: (w.at === "start" ? ROUTE_SIZE.first : ROUTE_SIZE.gap) - 16,
                    transform: w.at === "end" ? "translateX(-100%)" : undefined,
                  }}
                >
                  {e.label}
                </span>
              );
            })}
            {layout.boxes.map((b) => (
              <Box
                key={b.id}
                n={byId.get(b.id)!}
                box={b}
                colour={colour}
                dim={!!shown && !shown.nodes.has(b.id)}
                proxied={proxiedNames.has(b.id)}
                said={said.get(b.id) ?? null}
                onLight={(id) => setLit(id ? { node: id } : null)}
              />
            ))}
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-kumo-subtle">
        <span className="inline-flex items-center gap-1.5">
          <Stroke colour={PLAIN} /> Leads or forwards to
        </span>
        {styles.has("proxied") && (
          <span className="inline-flex items-center gap-1.5">
            <Stroke colour={PLAIN} dash="7 4" /> Through Cloudflare's proxy
          </span>
        )}
        {styles.has("skips") && (
          <span className="inline-flex items-center gap-1.5">
            <Stroke colour={DANGER} /> Skips Cloudflare, a load balancer or an API's custom domain
          </span>
        )}
        {styles.has("idle") && (
          <span className="inline-flex items-center gap-1.5">
            <Stroke colour={PLAIN} dash="2 4" /> Leads there, but nobody outside can connect
          </span>
        )}
        <span>A line from a source is in its colour. Point at a box or a route to light the routes through it.</span>
      </div>

      {routes.routes.length > 0 && (
        <div>
          <div className="mb-1.5 text-xs font-medium tracking-wide text-kumo-subtle uppercase">{total === 1 ? "The route" : `${num(total)} routes`}</div>
          <ol className="m-0 flex list-none flex-col gap-1 p-0">
            {list.map((r, i) => (
              <li
                key={r.nodes.join(">")}
                className={cn(
                  "flex flex-wrap items-start gap-x-2 gap-y-1 rounded-md px-2 py-1.5 text-sm ring ring-kumo-hairline transition-opacity",
                  shown && !shown.routes.has(r) && "opacity-40",
                )}
                onPointerEnter={(e) => e.pointerType !== "touch" && setLit({ route: routes.routes.indexOf(r) })}
                onPointerLeave={() => setLit(null)}
              >
                <span className="w-6 shrink-0 text-xs text-kumo-subtle tabular-nums">{i + 1}</span>
                <span className="shrink-0">
                  {r.open ? (
                    <Badge variant="orange" icon={<GlobeIcon weight="fill" />}>
                      Anyone
                    </Badge>
                  ) : (
                    <Badge variant={r.own ? "neutral" : "warning"}>{r.own ? "Own addresses" : "Some addresses"}</Badge>
                  )}
                </span>
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <RouteSteps r={r} byId={byId} />
                  {r.warning && (
                    <span className="inline-flex items-start gap-1 text-xs text-kumo-danger">
                      <WarningIcon size={13} weight="fill" className="mt-0.5 shrink-0" aria-hidden />
                      {r.warning}
                    </span>
                  )}
                </div>
              </li>
            ))}
          </ol>
          {routes.routes.length > FIRST_ROUTES && (
            <Link variant="plain" render={<button type="button" className="mt-2 text-left text-sm" onClick={() => setAll(!all)} />}>
              {all ? "Show the first few" : `Show every route (${num(routes.routes.length)})`}
            </Link>
          )}
          {routes.more > 0 && (
            <p className="m-0 mt-1 text-xs text-kumo-subtle">{plural(routes.more, "more route")} past the limits aren't listed or drawn here.</p>
          )}
        </div>
      )}
    </div>
  );
}
