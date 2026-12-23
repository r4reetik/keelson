// Attack paths outside their own page. A path's chain, one box per step from who
// sends the request to what the role reaches, drawn the same on the Attack paths
// page and the Overview. A way in on a step is a link: pointing at it (or moving
// focus to it) shows what it is made of, the vulnerabilities by ID with the package
// and the version that fixes each and the image or server they are in, and a click
// goes to those vulnerabilities in that image, or to the finding. `WaysIn` says
// the same in full, with a link for every image, vulnerability and finding. The
// other way round, an image's page lists the paths it is a way in on. And
// "Part of N attack paths": on a finding that is a way in (an exploited or critical
// vulnerability, an open admin port, an open API route, a stored credential,
// IMDSv1), the paths it starts, each with its rating and title, linking to the
// Attack paths page narrowed to that thing. Worked out by the server from the
// latest scans and current triage (GET /api/attack-paths/finding); hidden when
// there are none.

import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Badge, Link, cn } from "@cloudflare/kumo";
import { ArrowRightIcon, GlobeIcon, IdentificationBadgeIcon, KeyIcon, QuestionIcon, TagIcon } from "@phosphor-icons/react";
import {
  EPSS_CREDIT,
  exploitationText,
  FOOTHOLD_TEXT,
  footholdHref,
  foundImageHref,
  foundText,
  likelyExploited,
  plural,
  publicExploitText,
  useApi,
  type AttackChain,
  type AttackStep,
  type FindingPathsResponse,
  type Foothold,
  type FootholdVuln,
  type StepFoothold,
} from "../lib.ts";
import { Card, ProviderIcon, SeverityBadge } from "./ui.tsx";

/** The icon a step of the chain wears. */
function StepIcon({ s }: { s: AttackStep }) {
  if (s.role === "source")
    return s.name === "The internet" ? (
      <GlobeIcon size={14} className="shrink-0 text-kumo-warning" aria-hidden />
    ) : s.name === "Addresses nobody named" ? (
      <QuestionIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />
    ) : (
      <TagIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />
    );
  if (s.role === "identity") return <IdentificationBadgeIcon size={14} className="shrink-0 text-kumo-subtle" aria-hidden />;
  if (s.role === "impact") return <KeyIcon size={14} className="shrink-0 text-kumo-danger" aria-hidden />;
  return s.provider ? <ProviderIcon provider={s.provider} className="h-3.5 w-3.5" /> : null;
}

/**
 * One vulnerability: its ID, the package it is in and the version that fixes it, and how likely it is to be exploited
 * where the scan knew (a public exploit, FIRST's EPSS), as text: the card it is also drawn in holds no control.
 */
function VulnLine({ v, kind, linked }: { v: FootholdVuln; kind: Foothold["kind"]; linked?: boolean }) {
  const likely = exploitationText(v);
  return (
    <li className="flex flex-wrap items-baseline gap-x-1.5">
      {linked && v.url ? (
        <Link href={v.url} target="_blank" rel="noreferrer" className="font-mono text-xs">
          {v.id}
        </Link>
      ) : (
        <span className="font-mono text-xs text-kumo-default">{v.id}</span>
      )}
      <span className="text-xs text-kumo-subtle [overflow-wrap:anywhere]">
        {v.severity} · {v.pkg} {v.version}
        {v.fixedIn ? `, fixed in ${v.fixedIn}` : ""}
        {v.kev && kind !== "exploited" ? " · attackers are exploiting it" : ""}
        {likely && (
          <span title={v.epss != null ? `${EPSS_CREDIT}: the chance of exploitation in the next 30 days` : undefined}>
            {" · "}
            <span className={likelyExploited(v) ? "text-kumo-default" : undefined}>{likely}</span>
          </span>
        )}
      </span>
    </li>
  );
}

/** What the ways in of one badge are made of, for the card a pointer or the keyboard brings up: nothing in it is a control. */
function CardBody({ holds }: { holds: Foothold[] }) {
  const kind = holds[0].kind;
  const first = holds[0];
  return (
    <>
      <div className="font-medium text-kumo-default">{FOOTHOLD_TEXT[kind].short}</div>
      <ul className="m-0 mt-2 flex list-none flex-col gap-2.5 p-0">
        {holds.map((f) => {
          const found = (f.found ?? []).filter((x) => x.total > 0);
          return (
            <li key={f.fingerprint} className="flex flex-col gap-1">
              {found.length ? (
                found.map((x) => (
                  <div key={x.image ?? x.name} className="flex flex-col gap-1">
                    <div className="text-xs text-kumo-subtle">
                      <span className="font-mono text-kumo-default [overflow-wrap:anywhere]">{x.name}</span> · {foundText(kind, x.total)}
                      {x.total > x.vulns.length ? `, the worst ${x.vulns.length} here` : ""}
                    </div>
                    <ul className="m-0 flex list-none flex-col gap-0.5 p-0">
                      {x.vulns.map((v) => (
                        <VulnLine key={v.id} v={v} kind={kind} />
                      ))}
                    </ul>
                  </div>
                ))
              ) : (
                <>
                  <div className="text-xs text-kumo-default [overflow-wrap:anywhere]">
                    {f.title}
                    {f.on ? ` (on ${f.on})` : ""}
                  </div>
                  {f.detail && <div className="line-clamp-4 text-xs text-kumo-subtle [overflow-wrap:anywhere]">{f.detail}</div>}
                </>
              )}
            </li>
          );
        })}
      </ul>
      <div className="mt-2 text-xs text-kumo-subtle">
        {first.found?.some((x) => x.image)
          ? kind === "credential"
            ? "Click for the image"
            : `Click for ${holds.length > 1 || first.found.length > 1 ? "the first image's" : "them"} on the Images page`
          : `Click for the finding${holds.length > 1 ? " (the first of them)" : ""}`}
      </div>
    </>
  );
}

/** The card, beside the badge it explains: under it where there is room, else over it, and never off the window. */
function FootholdCard({ id, holds, box }: { id: string; holds: Foothold[]; box: DOMRect }) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const below = box.bottom + 6;
    const top = below + el.offsetHeight > window.innerHeight - 8 && box.top - 6 - el.offsetHeight >= 8 ? box.top - 6 - el.offsetHeight : below;
    setPos({ left: Math.max(8, Math.min(box.left, window.innerWidth - el.offsetWidth - 8)), top });
  }, [box]);
  return createPortal(
    <div
      ref={ref}
      id={id}
      role="tooltip"
      className="pointer-events-none fixed z-50 w-96 max-w-[calc(100vw-1rem)] rounded-lg bg-kumo-base p-3 text-sm shadow-lg ring ring-kumo-line"
      style={{ left: pos?.left ?? 0, top: pos?.top ?? 0, visibility: pos ? "visible" : "hidden" }}
    >
      <CardBody holds={holds} />
    </div>,
    document.body,
  );
}

/** Kumo's badge keeps to one line however narrow its place is, and runs out of it; in a step's box a long label wraps. */
const FITS = "max-w-full whitespace-normal";

/**
 * The chain, one box per step, with arrows between: wraps on a narrow screen. With the path's ways in, each badge is a
 * link to what it stands for and shows it on hover and on focus; one card for the chain, drawn only while it shows.
 */
export function AttackChainSteps({ steps, footholds }: { steps: AttackStep[]; footholds?: Foothold[] }) {
  const [shown, setShown] = useState<{ badge: string; holds: Foothold[]; box: DOMRect } | null>(null);
  const id = useId();
  // A card stays where its badge was: when anything scrolls, it goes.
  useEffect(() => {
    if (!shown) return;
    const hide = () => setShown(null);
    window.addEventListener("scroll", hide, true);
    return () => window.removeEventListener("scroll", hide, true);
  }, [shown]);
  const holdsOf = (b: StepFoothold) => b.of.flatMap((n) => (footholds?.[n] ? [footholds[n]] : []));
  return (
    <ol className="m-0 flex list-none flex-wrap items-stretch gap-y-2 p-0" aria-label="The path, step by step">
      {steps.map((s, i) => (
        <li key={`${s.role}${i}`} className="flex max-w-full min-w-0 items-center">
          {i > 0 && <ArrowRightIcon size={14} className="mx-1.5 shrink-0 text-kumo-subtle" aria-hidden />}
          <span
            className={cn(
              // The surface and edge "How it is reached" gives its boxes, so a step keeps its outline on a row that is pointed at.
              "flex max-w-72 min-w-0 flex-col rounded-md bg-kumo-base px-2.5 py-1.5 ring ring-kumo-line",
              s.role === "thing" && "ring-kumo-danger",
              s.role === "impact" && "bg-kumo-tint",
            )}
          >
            <span className="inline-flex min-w-0 items-center gap-1.5 text-sm text-kumo-default" title={s.sub ? `${s.name}: ${s.sub}` : s.name}>
              <StepIcon s={s} />
              <span className="truncate">{s.name}</span>
            </span>
            {s.sub && (
              <span className="truncate text-xs text-kumo-subtle" title={s.sub}>
                {s.sub}
              </span>
            )}
            {s.footholds.length > 0 && (
              <span className="mt-1 flex min-w-0 flex-wrap gap-1">
                {s.footholds.map((b) => {
                  const holds = holdsOf(b);
                  if (!holds.length)
                    return (
                      <Badge key={b.kind} variant="error" className={FITS}>
                        {b.label}
                      </Badge>
                    );
                  const badge = `${i}:${b.kind}`;
                  const show = (e: { currentTarget: Element }) => setShown({ badge, holds, box: e.currentTarget.getBoundingClientRect() });
                  return (
                    <Link
                      key={b.kind}
                      variant="plain"
                      href={footholdHref(holds[0])}
                      // Above a row that is a link of its own (the Overview's), so the badge takes its own click.
                      className="relative z-[1] inline-flex max-w-full rounded-full hover:ring-2 hover:ring-kumo-danger focus-visible:ring-2 focus-visible:ring-kumo-danger"
                      aria-describedby={shown?.badge === badge ? id : undefined}
                      onPointerEnter={(e) => e.pointerType !== "touch" && show(e)}
                      onPointerLeave={() => setShown(null)}
                      onFocus={show}
                      onBlur={() => setShown(null)}
                    >
                      <Badge variant="error" className={FITS}>
                        {b.label}
                      </Badge>
                    </Link>
                  );
                })}
              </span>
            )}
          </span>
        </li>
      ))}
      {shown && <FootholdCard id={id} holds={shown.holds} box={shown.box} />}
    </ol>
  );
}

/**
 * A path's ways in, in full: each finding, and for one that is a vulnerability the image or server it is in, the worst
 * of them by ID with the package and the version that fixes each, and a link to all of them in that image.
 */
export function WaysIn({ footholds }: { footholds: Foothold[] }) {
  const scored = footholds.some((f) => f.found?.some((x) => x.vulns.some((v) => v.epss != null)));
  return (
    <ul className="m-0 flex list-none flex-col gap-2 p-0">
      {footholds.map((f) => (
        <li key={f.fingerprint} className="flex flex-col gap-1">
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={f.severity} />
            <Link variant="plain" href={`/findings/${f.fingerprint}`}>
              {f.title}
            </Link>
            <span className="text-xs text-kumo-subtle">
              {f.checkId} · {FOOTHOLD_TEXT[f.kind].short}
              {f.on ? ` · on ${f.on}` : ""}
              {/* Where a public exploit is what makes the way in count as sure in the path's rating. */}
              {f.kind === "vulnerable" && f.exploit && (
                <span title={f.confidence === "confirmed" ? SURE_HINT : undefined}>
                  {" · "}
                  <span className="text-kumo-default">{publicExploitText(f.exploit)}</span>
                </span>
              )}
            </span>
          </span>
          {(f.found ?? []).map((x) => (
            <div key={x.image ?? x.name} className="flex flex-col gap-0.5 border-l border-kumo-hairline pl-3">
              <span className="flex flex-wrap items-baseline gap-x-2 text-xs text-kumo-subtle">
                {x.image ? (
                  <Link href={foundImageHref(x)} className="font-mono text-xs [overflow-wrap:anywhere]">
                    {x.name}
                  </Link>
                ) : (
                  <span className="font-mono text-kumo-default [overflow-wrap:anywhere]">{x.name}</span>
                )}
                {x.total > 0 && <span>{foundText(f.kind, x.total)}</span>}
                {x.image && x.total > 0 && (
                  <Link href={footholdHref({ ...f, found: [x] })} className="text-xs">
                    {x.total > x.vulns.length ? `See all ${x.total} in this image` : "See them in this image"}
                  </Link>
                )}
              </span>
              {x.vulns.length > 0 && (
                <ul className="m-0 flex list-none flex-col gap-0.5 p-0">
                  {x.vulns.map((v) => (
                    <VulnLine key={v.id} v={v} kind={f.kind} linked />
                  ))}
                </ul>
              )}
            </div>
          ))}
          {/* Without vulnerabilities to name, what the finding itself says it found. */}
          {!f.found?.some((x) => x.total > 0) && f.detail && (
            <span className="border-l border-kumo-hairline pl-3 text-xs text-kumo-subtle [overflow-wrap:anywhere]">{f.detail}</span>
          )}
        </li>
      ))}
      {scored && (
        <li className="text-xs text-kumo-subtle">
          {EPSS_CREDIT}: the chance of exploitation in the next 30 days. A path's rating counts a public exploit, never the score.
        </li>
      )}
    </ul>
  );
}

/** Why a way in names a public exploit: it is the one thing about how likely a vulnerability is to be exploited that a rating reads. */
const SURE_HINT =
  "A public exploit exists for a vulnerability the scan confirmed, so this way in counts as sure in the path's rating, as one attackers already exploit does.";

/** A path on the Attack paths page, in its own entity's view: where a finding's or an image's page links it. */
const pathHref = (p: AttackChain) => `/attack-paths?scope=${encodeURIComponent(`e:${p.entityId}`)}&thing=${encodeURIComponent(p.key)}`;

/**
 * The attack paths one image is a way in on, for its page: into each thing that runs it, with the chain and what the
 * way in is. Nothing when it is on none (GET /api/attack-paths/image).
 */
export function ImageAttackPaths({ image }: { image: string }) {
  const { data } = useApi<FindingPathsResponse>(`/api/attack-paths/image?id=${encodeURIComponent(image)}`);
  if (!data?.paths.length) return null;
  return (
    <Card
      title={`A way in on ${plural(data.paths.length, "attack path")}`}
      description="What someone who gets in through this image can do next, through the role each workload that runs it runs as. It doesn't change a finding's severity."
    >
      <ul className="m-0 flex list-none flex-col gap-4 p-0">
        {data.paths.map((p) => (
          <li key={p.key} className="flex flex-col gap-2">
            <span className="flex items-start gap-2">
              <span className="shrink-0">
                <SeverityBadge severity={p.rating} />
              </span>
              <Link variant="plain" href={pathHref(p)} className="min-w-0 text-sm text-pretty">
                {p.title}
              </Link>
            </span>
            <AttackChainSteps steps={p.steps} footholds={p.footholds} />
          </li>
        ))}
      </ul>
    </Card>
  );
}

/** "Part of N attack paths" on a finding's view, when the finding is a way in on any. */
export function AttackPathsSection({ fingerprint }: { fingerprint: string }) {
  const { data } = useApi<FindingPathsResponse>(`/api/attack-paths/finding?fp=${encodeURIComponent(fingerprint)}`);
  if (!data?.paths.length) return null;
  return (
    <div>
      <div className="mb-1 text-xs font-medium uppercase tracking-wide text-kumo-subtle">Part of {plural(data.paths.length, "attack path")}</div>
      <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
        {data.paths.map((p) => (
          <li key={p.key} className="flex items-start gap-2">
            <span className="shrink-0">
              <SeverityBadge severity={p.rating} />
            </span>
            <Link variant="plain" href={pathHref(p)} className="min-w-0 text-pretty">
              {p.title}
            </Link>
          </li>
        ))}
      </ul>
      <p className="m-0 mt-1.5 text-kumo-subtle">
        What this finding lets someone do, through the role the thing runs as. It doesn't change the finding's severity.
      </p>
    </div>
  );
}
