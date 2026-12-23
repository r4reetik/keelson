// Shared building blocks composed from Kumo components.
//
// Layout rules, taken from the Cloudflare dashboard (Kumo's ResourceListPage
// block). Every page goes through these components so spacing comes from one place:
//  - Page: the window's whole width, p-6 / md:p-8 / lg:px-10 lg:py-9; sections stack with gap-6.
//  - Header: text-3xl semibold title, text-lg subtle description, actions top-right.
//  - Card: the header strip holds a title and actions only, so every strip has the
//    same height; descriptions and forms go in the body; actions go in the footer.
//  - ListCard: one card = toolbar, table (compact header), footer.
//  - Grids only hold peers of equal height (stat tiles, charts). Everything else
//    stacks full width.
//  - A layout that puts something of a set width beside text (a page's actions, a
//    setting's control, the top bar) asks for its own width (@container, "@2xl:"),
//    not the window's ("md:"): the sidebar takes 16rem of the window while it is open,
//    so at a tablet's width "md:" sees room that isn't there.

import { forwardRef, useEffect, useSyncExternalStore, type ReactNode } from "react";
import { Badge, Banner, Button, Dialog, Empty, LayerCard, Loader, Meter, cn, type LinkComponentProps } from "@cloudflare/kumo";
import {
  AddressBookIcon,
  ArrowsLeftRightIcon,
  BuildingsIcon,
  CheckCircleIcon,
  CheckIcon,
  DatabaseIcon,
  IdentificationCardIcon,
  InfoIcon,
  ListChecksIcon,
  MapPinIcon,
  MinusCircleIcon,
  SealCheckIcon,
  ShieldWarningIcon,
  SquaresFourIcon,
  StackIcon,
  WarningCircleIcon,
  WarningDiamondIcon,
  WarningIcon,
  WarningOctagonIcon,
  XCircleIcon,
  XIcon,
} from "@phosphor-icons/react";
import {
  link,
  PLATFORMS,
  PROVIDER_INFO,
  PROVIDERS,
  providerList,
  SEVERITY_LABEL,
  STATUS_LABEL,
  type ProviderId,
  type Severity,
  type TriageStatus,
  type Coverage,
  type InstallKind,
  unreadableSentence,
  coverageNeed,
} from "../lib.ts";

/**
 * What Kumo's Link renders (through LinkProvider in App.tsx): an in-app href ("/findings…") routes without a reload
 * and carries the current scope; anything else is a plain link.
 */
export const AppLink = forwardRef<HTMLAnchorElement, LinkComponentProps>(function AppLink({ href, onClick, ...props }, ref) {
  const app = href?.startsWith("/") && !props.target ? link(href) : null;
  return (
    <a
      ref={ref}
      {...props}
      href={app?.href ?? href}
      onClick={(e) => {
        onClick?.(e);
        app?.onClick(e);
      }}
    />
  );
});
import { useShell } from "../shell.tsx";

/**
 * A page: its title, a line saying what it is for, its actions and its cards, across the whole width of the window, so
 * tables keep their columns on a wide screen. Only the description is held to a reading width.
 */
export function Page({ title, description, actions, children }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex w-full min-w-0 flex-col gap-6 p-6 md:p-8 lg:px-10 lg:py-9">
      <div className="@container">
        <header className="flex flex-col gap-4 @2xl:flex-row @2xl:items-start @2xl:justify-between">
          <div className="min-w-0">
            <h1 className="m-0 text-3xl font-semibold text-kumo-default [overflow-wrap:anywhere]">{title}</h1>
            {description && <p className="mt-1.5 max-w-3xl text-lg leading-normal text-pretty text-kumo-subtle [overflow-wrap:anywhere]">{description}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2 @2xl:shrink-0">{actions}</div>}
        </header>
      </div>
      {children}
    </div>
  );
}

/**
 * Where a multi-step flow is: done steps get a check, the current one is marked, later ones wait. Kumo has no stepper,
 * so this is a plain ordered list in Kumo's tokens.
 */
export function Steps({ steps, current }: { steps: string[]; current: number }) {
  return (
    <>
      {/* On phones the whole row doesn't fit: one line says where you are. */}
      <p className="m-0 text-sm text-kumo-subtle sm:hidden">
        Step {current + 1} of {steps.length}: <span className="font-medium text-kumo-default">{steps[current]}</span>
      </p>
      <ol className="m-0 hidden list-none flex-wrap items-center gap-x-3 gap-y-2 p-0 text-sm sm:flex" aria-label="Steps">
        {steps.map((label, i) => {
          const state = i < current ? "done" : i === current ? "current" : "next";
          return (
            <li key={label} className="flex items-center gap-3" aria-current={state === "current" ? "step" : undefined}>
              {i > 0 && <span aria-hidden className={cn("h-px w-6 sm:w-10", i <= current ? "bg-kumo-brand" : "bg-kumo-line")} />}
              <span className="inline-flex items-center gap-2">
                <span
                  className={cn(
                    "flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold",
                    state === "next" ? "bg-kumo-recessed text-kumo-subtle" : "bg-kumo-brand text-white",
                  )}
                >
                  {state === "done" ? <CheckIcon weight="bold" aria-hidden /> : i + 1}
                </span>
                <span className={state === "next" ? "text-kumo-subtle" : "font-medium text-kumo-default"}>
                  {label}
                  {state === "done" && <span className="sr-only"> (done)</span>}
                </span>
              </span>
            </li>
          );
        })}
      </ol>
    </>
  );
}

/**
 * A card's title strip. When it is too narrow for everything, an `Aside` among the actions is cut short first, then
 * the title; a button never is, and nothing leaves the strip.
 */
function TitleStrip({ title, actions }: { title?: ReactNode; actions?: ReactNode }) {
  return (
    <LayerCard.Secondary className="flex h-12 shrink-0 items-center gap-2 py-0">
      <span className="mr-auto min-w-0 truncate pr-1">{title}</span>
      {/* "contents": the actions share the strip's own row, so an Aside gets what the title and the buttons leave. */}
      {actions && <div className="contents [&>*]:shrink-0">{actions}</div>}
    </LayerCard.Secondary>
  );
}

/** Equal-height peers: stat tiles (4 across) or charts (2 across). */
export function Row({ cols = 4, children }: { cols?: 2 | 3 | 4; children: ReactNode }) {
  const grid = { 2: "lg:grid-cols-2", 3: "md:grid-cols-3", 4: "sm:grid-cols-2 xl:grid-cols-4" }[cols];
  return <div className={cn("grid grid-cols-1 gap-4", grid)}>{children}</div>;
}

export function Card({
  title,
  actions,
  description,
  footer,
  flush,
  fill,
  className,
  children,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  description?: ReactNode;
  footer?: ReactNode;
  flush?: boolean;
  /** The body takes the height the card is given (a dashboard's grid gives one), instead of its content's. */
  fill?: boolean;
  className?: string;
  children: ReactNode;
}) {
  return (
    <LayerCard className={cn("min-w-0", className)}>
      {(title || actions) && <TitleStrip title={title} actions={actions} />}
      <LayerCard.Primary className={cn(flush && "overflow-hidden p-0", fill && "min-h-0 flex-1")}>
        {description && <p className={cn("text-sm text-kumo-subtle", flush ? "px-4 pt-4" : "mb-4")}>{description}</p>}
        {children}
        {footer && (
          <div className={cn("flex flex-wrap items-center justify-end gap-2 border-t border-kumo-hairline px-4 py-3", !flush && "-mx-4 -mb-4 mt-4")}>
            {footer}
          </div>
        )}
      </LayerCard.Primary>
    </LayerCard>
  );
}

/**
 * A table's card: optional title strip (same as Card), toolbar row, table, footer row.
 * Without a title it is a single surface, as on list pages where the page title names it.
 */
export function ListCard({
  title,
  actions,
  toolbar,
  footer,
  children,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  toolbar?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
}) {
  const body = (
    <>
      {/* Kumo's Select is as wide as the name it shows, inside a grid of its own: both are held to the toolbar's width. */}
      {toolbar && (
        <div className="flex flex-wrap items-center gap-2 border-b border-kumo-hairline bg-kumo-base p-3 [&>*]:max-w-full [&>*]:grid-cols-[minmax(0,1fr)] [&_[role=combobox]]:max-w-full">
          {toolbar}
        </div>
      )}
      <div className="overflow-x-auto bg-kumo-base">{children}</div>
      {footer && (
        // px-3 matches the toolbar and Kumo's table cells, so the footer's text starts on the same line as the rows'.
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-kumo-hairline bg-kumo-base px-3 py-2.5 text-sm text-kumo-subtle">
          {footer}
        </div>
      )}
    </>
  );
  if (!title) return <LayerCard className="min-w-0 overflow-hidden p-0">{body}</LayerCard>;
  return (
    <LayerCard className="min-w-0">
      <TitleStrip title={title} actions={actions} />
      <LayerCard.Primary className="overflow-hidden p-0">{body}</LayerCard.Primary>
    </LayerCard>
  );
}

/** Secondary text for the right side of a card's title strip: it has only the room the title and the buttons leave, and is hidden on narrow screens. */
export function Aside({ children }: { children: ReactNode }) {
  return <span className="hidden min-w-0 grow basis-0 truncate text-right text-sm font-normal text-kumo-subtle md:inline">{children}</span>;
}

/**
 * Settings pattern: title and description on the left, the control on the right, or
 * under them where the card is too narrow for both.
 * Fields fill the control column; toggles and read-only values sit at its end.
 */
export function SettingRow({ title, description, end, children }: { title: ReactNode; description?: ReactNode; end?: boolean; children: ReactNode }) {
  return (
    <div className="@container py-4 first:pt-0 last:pb-0">
      <div className="grid grid-cols-1 gap-3 @min-[40rem]:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] @min-[40rem]:gap-8">
        <div className="min-w-0">
          <div className="text-base font-medium text-kumo-default">{title}</div>
          {description && <p className="mt-1 text-sm text-kumo-subtle [overflow-wrap:anywhere]">{description}</p>}
        </div>
        <div className={cn("min-w-0", end ? "flex items-start @min-[40rem]:justify-end" : "grid content-start [&>*]:w-full")}>{children}</div>
      </div>
    </div>
  );
}

/**
 * Form fields side by side. Fields align to the top of their row, so labels and
 * controls share one line and any description sits below it. Controls shrink to
 * their column (date inputs otherwise keep a wider intrinsic width and overflow).
 */
export function FormGrid({ cols = 2, children }: { cols?: 2 | 4; children: ReactNode }) {
  return (
    <div
      className={cn(
        "grid items-start gap-x-4 gap-y-4 [&>*]:min-w-0 [&_input]:min-w-0",
        cols === 4 ? "grid-cols-2 sm:grid-cols-4" : "grid-cols-1 sm:grid-cols-2",
      )}
    >
      {children}
    </div>
  );
}

export function SettingRows({ children }: { children: ReactNode }) {
  return <div className="divide-y divide-kumo-hairline">{children}</div>;
}

/** A number in a tile: its label, the value, a note under it. A dashboard's number widget is one too, with its menu. */
export function Stat({
  label,
  value,
  note,
  onClick,
  hint,
  actions,
  children,
  className,
}: {
  label: string;
  /** Left out while there is no value to show (a dashboard's number that is loading or can't be drawn). */
  value?: ReactNode;
  note?: ReactNode;
  onClick?: () => void;
  hint?: string;
  /** Controls at the end of the label's line, such as a dashboard widget's menu. Not with onClick. */
  actions?: ReactNode;
  /** Below the note: what else the tile says, such as why there is no value. */
  children?: ReactNode;
  className?: string;
}) {
  const body = (
    <LayerCard className={cn("flex h-full flex-col gap-1 p-4", onClick && "transition-shadow group-hover:ring-kumo-line", className)}>
      <div className="flex h-5 items-center gap-1.5 text-sm text-kumo-subtle">
        {actions ? <span className="min-w-0 truncate">{label}</span> : label}
        {/* A title, not a Tooltip: the tile is a button when it leads somewhere, and a Tooltip's trigger would be a button inside it. */}
        {hint && (
          <span className="inline-flex" title={hint}>
            <InfoIcon className="text-kumo-subtle" aria-label={hint} />
          </span>
        )}
        {actions && <div className="relative z-1 -my-1.5 ml-auto flex shrink-0 items-center gap-1">{actions}</div>}
      </div>
      {value !== undefined && <div className="text-2xl font-semibold text-kumo-default tabular-nums">{value}</div>}
      {note && <div className="text-sm text-kumo-subtle">{note}</div>}
      {children}
    </LayerCard>
  );
  return onClick ? (
    <button type="button" onClick={onClick} className="group h-full rounded-lg text-left">
      {body}
    </button>
  ) : (
    body
  );
}

/** A 0-100 score as a meter, colored by band (the number is always shown, so color isn't the only signal). */
export function ScoreMeter({ label, value, note }: { label: string; value: number; note?: ReactNode }) {
  // Kumo draws the indicator as a gradient, so the stops are what change its color.
  const band =
    value < 50
      ? "from-kumo-danger via-kumo-danger to-kumo-danger"
      : value < 80
        ? "from-kumo-warning via-kumo-warning to-kumo-warning"
        : "from-kumo-success via-kumo-success to-kumo-success";
  return (
    <div className="flex flex-col gap-1">
      <Meter label={label} value={Math.max(value, 1)} customValue={`${Math.round(value)}`} indicatorClassName={band} />
      {note && <span className="text-sm text-kumo-subtle">{note}</span>}
    </div>
  );
}

/** Plain list of rows inside a card body (label left, value right). */
export function KeyValue({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-8 gap-y-2 text-sm sm:grid-cols-[max-content_minmax(0,1fr)]">
      {items.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-kumo-subtle">{k}</dt>
          <dd className="min-w-0 text-kumo-default [overflow-wrap:anywhere]">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

// Strength follows severity: solid red, solid orange, yellow tint, outline.
const SEV_BADGE: Record<Severity, { variant: "red" | "orange" | "warning" | "outline" | "secondary"; icon: ReactNode }> = {
  critical: { variant: "red", icon: <WarningOctagonIcon weight="fill" /> },
  high: { variant: "orange", icon: <WarningDiamondIcon weight="fill" /> },
  medium: { variant: "warning", icon: <WarningIcon weight="fill" /> },
  low: { variant: "outline", icon: <InfoIcon /> },
  info: { variant: "secondary", icon: <InfoIcon /> },
};

/** Severity is always icon + label, never color alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEV_BADGE[severity] || SEV_BADGE.info;
  return (
    <Badge variant={s.variant} icon={s.icon}>
      {SEVERITY_LABEL[severity]}
    </Badge>
  );
}

export function StatusBadge({ status, overdue }: { status: TriageStatus; overdue?: boolean }) {
  if (overdue && (status === "open" || status === "in_progress"))
    return (
      <Badge variant="error" appearance="dot">
        Overdue
      </Badge>
    );
  const variant = status === "open" ? "neutral" : status === "in_progress" ? "warning" : "success";
  return (
    <Badge variant={variant} appearance="dot">
      {STATUS_LABEL[status]}
    </Badge>
  );
}

/**
 * Shown only when it adds information: "Confirmed" (a live probe confirmed it) or
 * "Likely" (a heuristic). Findings read straight from configuration carry no badge.
 */
export function ConfidenceBadge({ confidence }: { confidence: "confirmed" | "likely" | null | undefined }) {
  // The hint is a `title`, not a Kumo Tooltip: this badge is on every row of a list, and a Tooltip mounts a component per row.
  if (confidence === "confirmed")
    return (
      <span className="inline-flex shrink-0" title="Confirmed by a live check of the hostname, or reported by the platform itself">
        <Badge variant="teal-subtle" icon={<CheckCircleIcon weight="fill" />}>
          Confirmed
        </Badge>
      </span>
    );
  if (confidence === "likely")
    return (
      <span className="inline-flex shrink-0" title="Based on a name pattern or sampled traffic. Confirm before acting.">
        <Badge variant="outline">Likely</Badge>
      </span>
    );
  return null;
}

/**
 * Which platform an account is on: the platform's own monochrome mark (as published by Simple Icons, from each
 * platform's brand page), drawn in the text colour so it sits with the rest of the UI. Used only to say which
 * platform something is on; Keelson isn't affiliated with them. One per provider in src/shared/providers.ts.
 */
const PROVIDER_GLYPH: Record<ProviderId, string> = {
  cloudflare:
    "M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727",
  vercel: "m12 1.608 12 20.784H0Z",
  alibaba:
    "M3.996 4.517h5.291L8.01 6.324 4.153 7.506a1.668 1.668 0 0 0-1.165 1.601v5.786a1.668 1.668 0 0 0 1.165 1.6l3.857 1.183 1.277 1.807H3.996A3.996 3.996 0 0 1 0 15.487V8.513a3.996 3.996 0 0 1 3.996-3.996m16.008 0h-5.291l1.277 1.807 3.857 1.182c.715.227 1.17.889 1.165 1.601v5.786a1.668 1.668 0 0 1-1.165 1.6l-3.857 1.183-1.277 1.807h5.291A3.996 3.996 0 0 0 24 15.487V8.513a3.996 3.996 0 0 0-3.996-3.996m-4.007 8.345H8.002v-1.804h7.995Z",
  gcp: "M12.19 2.38a9.344 9.344 0 0 0-9.234 6.893c.053-.02-.055.013 0 0-3.875 2.551-3.922 8.11-.247 10.941l.006-.007-.007.03a6.717 6.717 0 0 0 4.077 1.356h5.173l.03.03h5.192c6.687.053 9.376-8.605 3.835-12.35a9.365 9.365 0 0 0-2.821-4.552l-.043.043.006-.05A9.344 9.344 0 0 0 12.19 2.38zm-.358 4.146c1.244-.04 2.518.368 3.486 1.15a5.186 5.186 0 0 1 1.862 4.078v.518c3.53-.07 3.53 5.262 0 5.193h-5.193l-.008.009v-.04H6.785a2.59 2.59 0 0 1-1.067-.23h.001a2.597 2.597 0 1 1 3.437-3.437l3.013-3.012A6.747 6.747 0 0 0 8.11 8.24c.018-.01.04-.026.054-.023a5.186 5.186 0 0 1 3.67-1.69z",
  // Simple Icons has no mark for Workspace itself: Google's own G stands for it.
  googleworkspace:
    "M12.48 10.92v3.28h7.84c-.24 1.84-.853 3.187-1.787 4.133-1.147 1.147-2.933 2.4-6.053 2.4-4.827 0-8.6-3.893-8.6-8.72s3.773-8.72 8.6-8.72c2.6 0 4.507 1.027 5.907 2.347l2.307-2.307C18.747 1.44 16.133 0 12.48 0 5.867 0 .307 5.387.307 12s5.56 12 12.173 12c3.573 0 6.267-1.173 8.373-3.36 2.16-2.16 2.84-5.213 2.84-7.667 0-.76-.053-1.467-.173-2.053H12.48z",
  github:
    "M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12",
  gitlab:
    "m23.6004 9.5927-.0337-.0862L20.3.9814a.851.851 0 0 0-.3362-.405.8748.8748 0 0 0-.9997.0539.8748.8748 0 0 0-.29.4399l-2.2055 6.748H7.5375l-2.2057-6.748a.8573.8573 0 0 0-.29-.4412.8748.8748 0 0 0-.9997-.0537.8585.8585 0 0 0-.3362.4049L.4332 9.5015l-.0325.0862a6.0657 6.0657 0 0 0 2.0119 7.0105l.0113.0087.03.0213 4.976 3.7264 2.462 1.8633 1.4995 1.1321a1.0085 1.0085 0 0 0 1.2197 0l1.4995-1.1321 2.4619-1.8633 5.006-3.7489.0125-.01a6.0682 6.0682 0 0 0 2.0094-7.003z",
  gitea:
    "M4.209 4.603c-.247 0-.525.02-.84.088-.333.07-1.28.283-2.054 1.027C-.403 7.25.035 9.685.089 10.052c.065.446.263 1.687 1.21 2.768 1.749 2.141 5.513 2.092 5.513 2.092s.462 1.103 1.168 2.119c.955 1.263 1.936 2.248 2.89 2.367 2.406 0 7.212-.004 7.212-.004s.458.004 1.08-.394c.535-.324 1.013-.893 1.013-.893s.492-.527 1.18-1.73c.21-.37.385-.729.538-1.068 0 0 2.107-4.471 2.107-8.823-.042-1.318-.367-1.55-.443-1.627-.156-.156-.366-.153-.366-.153s-4.475.252-6.792.306c-.508.011-1.012.023-1.512.027v4.474l-.634-.301c0-1.39-.004-4.17-.004-4.17-1.107.016-3.405-.084-3.405-.084s-5.399-.27-5.987-.324c-.187-.011-.401-.032-.648-.032zm.354 1.832h.111s.271 2.269.6 3.597C5.549 11.147 6.22 13 6.22 13s-.996-.119-1.641-.348c-.99-.324-1.409-.714-1.409-.714s-.73-.511-1.096-1.52C1.444 8.73 2.021 7.7 2.021 7.7s.32-.859 1.47-1.145c.395-.106.863-.12 1.072-.12zm8.33 2.554c.26.003.509.127.509.127l.868.422-.529 1.075a.686.686 0 0 0-.614.359.685.685 0 0 0 .072.756l-.939 1.924a.69.69 0 0 0-.66.527.687.687 0 0 0 .347.763.686.686 0 0 0 .867-.206.688.688 0 0 0-.069-.882l.916-1.874a.667.667 0 0 0 .237-.02.657.657 0 0 0 .271-.137 8.826 8.826 0 0 1 1.016.512.761.761 0 0 1 .286.282c.073.21-.073.569-.073.569-.087.29-.702 1.55-.702 1.55a.692.692 0 0 0-.676.477.681.681 0 1 0 1.157-.252c.073-.141.141-.282.214-.431.19-.397.515-1.16.515-1.16.035-.066.218-.394.103-.814-.095-.435-.48-.638-.48-.638-.467-.301-1.116-.58-1.116-.58s0-.156-.042-.27a.688.688 0 0 0-.148-.241l.516-1.062 2.89 1.401s.48.218.583.619c.073.282-.019.534-.069.657-.24.587-2.1 4.317-2.1 4.317s-.232.554-.748.588a1.065 1.065 0 0 1-.393-.045l-.202-.08-4.31-2.1s-.417-.218-.49-.596c-.083-.31.104-.691.104-.691l2.073-4.272s.183-.37.466-.497a.855.855 0 0 1 .35-.077z",
  // Not a platform with a mark of its own: a plain globe, for the internet as Sonar sees it.
  internet:
    "M12 1a11 11 0 1 1 0 22a11 11 0 1 1 0-22Zm0 1.5a9.5 9.5 0 1 0 0 19a9.5 9.5 0 1 0 0-19ZM12 1a5 11 0 1 1 0 22a5 11 0 1 1 0-22Zm0 1.5a3.5 9.5 0 1 0 0 19a3.5 9.5 0 1 0 0-19ZM1.5 11.25h21v1.5h-21Z",
  aws: "M6.763 10.036c0 .296.032.535.088.71.064.176.144.368.256.576.04.063.056.127.056.183 0 .08-.048.16-.152.24l-.503.335a.383.383 0 0 1-.208.072c-.08 0-.16-.04-.239-.112a2.47 2.47 0 0 1-.287-.375 6.18 6.18 0 0 1-.248-.471c-.622.734-1.405 1.101-2.347 1.101-.67 0-1.205-.191-1.596-.574-.391-.384-.59-.894-.59-1.533 0-.678.239-1.23.726-1.644.487-.415 1.133-.623 1.955-.623.272 0 .551.024.846.064.296.04.6.104.918.176v-.583c0-.607-.127-1.03-.375-1.277-.255-.248-.686-.367-1.3-.367-.28 0-.568.031-.863.103-.295.072-.583.16-.862.272a2.287 2.287 0 0 1-.28.104.488.488 0 0 1-.127.023c-.112 0-.168-.08-.168-.247v-.391c0-.128.016-.224.056-.28a.597.597 0 0 1 .224-.167c.279-.144.614-.264 1.005-.36a4.84 4.84 0 0 1 1.246-.151c.95 0 1.644.216 2.091.647.439.43.662 1.085.662 1.963v2.586zm-3.24 1.214c.263 0 .534-.048.822-.144.287-.096.543-.271.758-.51.128-.152.224-.32.272-.512.047-.191.08-.423.08-.694v-.335a6.66 6.66 0 0 0-.735-.136 6.02 6.02 0 0 0-.75-.048c-.535 0-.926.104-1.19.32-.263.215-.39.518-.39.917 0 .375.095.655.295.846.191.2.47.296.838.296zm6.41.862c-.144 0-.24-.024-.304-.08-.064-.048-.12-.16-.168-.311L7.586 5.55a1.398 1.398 0 0 1-.072-.32c0-.128.064-.2.191-.2h.783c.151 0 .255.025.31.08.065.048.113.16.16.312l1.342 5.284 1.245-5.284c.04-.16.088-.264.151-.312a.549.549 0 0 1 .32-.08h.638c.152 0 .256.025.32.08.063.048.12.16.151.312l1.261 5.348 1.381-5.348c.048-.16.104-.264.16-.312a.52.52 0 0 1 .311-.08h.743c.127 0 .2.065.2.2 0 .04-.009.08-.017.128a1.137 1.137 0 0 1-.056.2l-1.923 6.17c-.048.16-.104.263-.168.311a.51.51 0 0 1-.303.08h-.687c-.151 0-.255-.024-.32-.08-.063-.056-.119-.16-.15-.32l-1.238-5.148-1.23 5.14c-.04.16-.087.264-.15.32-.065.056-.177.08-.32.08zm10.256.215c-.415 0-.83-.048-1.229-.143-.399-.096-.71-.2-.918-.32-.128-.071-.215-.151-.247-.223a.563.563 0 0 1-.048-.224v-.407c0-.167.064-.247.183-.247.048 0 .096.008.144.024.048.016.12.048.2.08.271.12.566.215.878.279.319.064.63.096.95.096.502 0 .894-.088 1.165-.264a.86.86 0 0 0 .415-.758.777.777 0 0 0-.215-.559c-.144-.151-.416-.287-.807-.415l-1.157-.36c-.583-.183-1.014-.454-1.277-.813a1.902 1.902 0 0 1-.4-1.158c0-.335.073-.63.216-.886.144-.255.335-.479.575-.654.24-.184.51-.32.83-.415.32-.096.655-.136 1.006-.136.175 0 .359.008.535.032.183.024.35.056.518.088.16.04.312.08.455.127.144.048.256.096.336.144a.69.69 0 0 1 .24.2.43.43 0 0 1 .071.263v.375c0 .168-.064.256-.184.256a.83.83 0 0 1-.303-.096 3.652 3.652 0 0 0-1.532-.311c-.455 0-.815.071-1.062.223-.248.152-.375.383-.375.71 0 .224.08.416.24.567.159.152.454.304.877.44l1.134.358c.574.184.99.44 1.237.767.247.327.367.702.367 1.117 0 .343-.072.655-.207.926-.144.272-.336.511-.583.703-.248.2-.543.343-.886.447-.36.111-.734.167-1.142.167zM21.698 16.207c-2.626 1.94-6.442 2.969-9.722 2.969-4.598 0-8.74-1.7-11.87-4.526-.247-.223-.024-.527.272-.351 3.384 1.963 7.559 3.153 11.877 3.153 2.914 0 6.114-.607 9.06-1.852.439-.2.814.287.383.607zM22.792 14.961c-.336-.43-2.22-.207-3.074-.103-.255.032-.295-.192-.063-.36 1.5-1.053 3.967-.75 4.254-.399.287.36-.08 2.826-1.485 4.007-.215.184-.423.088-.327-.151.32-.79 1.03-2.57.695-2.994z",
};

export function ProviderIcon({ provider, className = "h-4 w-4" }: { provider: ProviderId; className?: string }) {
  const label = PROVIDER_INFO[provider].label;
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" role="img" aria-label={label} className={`shrink-0 text-kumo-subtle ${className}`}>
      <path d={PROVIDER_GLYPH[provider]} />
    </svg>
  );
}

/**
 * The words Keelson uses, widest first, each with the icon it carries elsewhere in the app. Shown where accounts
 * are managed, so the picker in the top bar, the columns in Findings and the SQL pages make sense.
 */
export function Terms() {
  const each = (fn: (p: ProviderId) => string, list: readonly ProviderId[] = PROVIDERS) => {
    const parts = list.map(fn);
    return parts.length < 2 ? parts.join("") : `${parts.slice(0, -1).join(", ")} or ${parts[parts.length - 1]}`;
  };
  const terms: [typeof StackIcon, string, string][] = [
    [BuildingsIcon, "Entity", "A company, legal entity or team. It owns accounts on any platform, and has its own email domains and alerts."],
    [StackIcon, "Platform", `Where accounts live: ${providerList()}. Each has its own icon, shown wherever platforms mix.`],
    [
      IdentificationCardIcon,
      "Account",
      `One ${each((p) => `${PROVIDER_INFO[p].label} ${PROVIDER_INFO[p].account}`, PLATFORMS)}, scanned with its own credential. Sonar adds one more per entity, which looks at it from the internet.`,
    ],
    [MapPinIcon, "Location", `Where in an account something is: a ${each((p) => `${PROVIDER_INFO[p].label} ${PROVIDER_INFO[p].resource}`)}.`],
    [ListChecksIcon, "Check", "A rule Keelson tests on every resource it applies to. A check that compares platforms shows both icons, joined by arrows."],
    [ShieldWarningIcon, "Finding", "One resource failing one check. Findings are what you triage: assign, fix, or accept."],
    [
      SealCheckIcon,
      "Control",
      "One requirement of a compliance framework, such as ISO 27001 or PCI DSS. Keelson indicates whether it's met from the checks behind it.",
    ],
    [
      AddressBookIcon,
      "Known address",
      "An address range you name with tags, such as a partner's or a zero trust service's. Findings say whose addresses a rule lets in by them.",
    ],
    [DatabaseIcon, "Query", "A question in SQL about the accounts in view. A saved query can be private or shared."],
    [SquaresFourIcon, "Dashboard", "Numbers, tables and charts from queries, run in the view you pick. Not a platform's own dashboard."],
  ];
  return (
    <Card
      title="Words Keelson uses"
      description="An entity holds accounts; an account is on one platform and has locations; checks run on what is there, each failure is a finding, and checks indicate how controls stand. Queries and dashboards ask about the accounts in view."
    >
      <dl className="grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2 xl:grid-cols-3">
        {terms.map(([Icon, term, text]) => (
          <div key={term} className="flex gap-3">
            <Icon className="mt-0.5 h-4 w-4 shrink-0 text-kumo-subtle" aria-hidden />
            <div className="min-w-0">
              <dt className="text-sm font-medium text-kumo-default">{term}</dt>
              <dd className="m-0 text-sm text-kumo-subtle">{text}</dd>
            </div>
          </div>
        ))}
      </dl>
    </Card>
  );
}

/**
 * Which platform a finding, check or group of findings is from. A check that compares platforms shows both sides
 * joined by arrows ("AWS compared with Cloudflare"), so a correlation is recognisable at a glance.
 *
 * In a view with one platform a plain mark would repeat what the top bar already says, so it is left out;
 * a correlation is always shown. `always` keeps it anyway, and `label` writes the names next to the glyphs.
 */
export function PlatformMark({
  provider,
  spans = [],
  always,
  label,
  className = "h-3.5 w-3.5",
}: {
  provider: ProviderId | ProviderId[];
  spans?: ProviderId[];
  always?: boolean;
  label?: boolean;
  className?: string;
}) {
  const { mixed } = useShell();
  const from = Array.isArray(provider) ? provider : [provider];
  if (!from.length || (!spans.length && !mixed && !always)) return null;
  const text = spans.length ? `${providerList(from)} compared with ${providerList(spans)}` : providerList(from);
  return (
    <span
      className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-kumo-subtle"
      title={spans.length ? `Compares platforms: ${text}` : `From ${text}`}
    >
      {from.map((p) => (
        <ProviderIcon key={p} provider={p} className={className} />
      ))}
      {spans.length > 0 && (
        <>
          <ArrowsLeftRightIcon className="h-3 w-3 text-kumo-inactive" aria-hidden />
          {spans.map((p) => (
            <ProviderIcon key={p} provider={p} className={className} />
          ))}
        </>
      )}
      {label && <span className="text-xs">{text}</span>}
    </span>
  );
}

/** An account name with its provider's glyph, for tables that mix providers. */
export function AccountName({ name, provider, showProvider = true }: { name: ReactNode; provider: ProviderId; showProvider?: boolean }) {
  if (!showProvider) return <>{name}</>;
  return (
    <span className="inline-flex max-w-full min-w-0 items-center gap-1.5" title={`${PROVIDER_INFO[provider].label} ${PROVIDER_INFO[provider].account}`}>
      <ProviderIcon provider={provider} className="h-3.5 w-3.5" />
      <span className="truncate">{name}</span>
    </span>
  );
}

export function ReopenedBadge() {
  return (
    <span className="inline-flex shrink-0" title="This was fixed once and has come back">
      <Badge variant="purple">Reopened</Badge>
    </span>
  );
}

/** Small monospace tag for check IDs and sources. */
export function Tag({ children, info }: { children: ReactNode; info?: boolean }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 shrink-0 items-center rounded px-1.5 font-mono text-xs",
        info ? "bg-kumo-info-tint text-kumo-info" : "bg-kumo-recessed text-kumo-subtle",
      )}
    >
      {children}
    </span>
  );
}

/** Tri-state cell for settings grids: on, off, or not applicable. */
export function Flag({
  value,
  on = "On",
  off = "Off",
  na = "n/a",
  warn,
}: {
  value: boolean | null | undefined;
  on?: string;
  off?: string;
  na?: string;
  warn?: boolean;
}) {
  if (value == null)
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-kumo-inactive">
        <MinusCircleIcon />
        {na}
      </span>
    );
  if (value)
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-kumo-default">
        <CheckCircleIcon weight="fill" className="text-kumo-success" />
        {on}
      </span>
    );
  return warn ? (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-kumo-default">
      <WarningCircleIcon weight="fill" className="text-kumo-warning" />
      {off}
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-kumo-default">
      <XCircleIcon weight="fill" className="text-kumo-danger" />
      {off}
    </span>
  );
}

/** Shown inside a card or table when it has no rows. */
export function NoRows({ children }: { children: ReactNode }) {
  return <p className="px-4 py-8 text-center text-sm text-kumo-subtle">{children}</p>;
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-24 text-sm text-kumo-subtle">
      <Loader /> {label}…
    </div>
  );
}

export function ErrorState({ error, retry }: { error: Error; retry?: () => void }) {
  return (
    <Banner
      variant="error"
      icon={<WarningCircleIcon weight="fill" />}
      title="Couldn't load this page"
      description={error.message}
      action={retry && <Banner.Action onClick={retry}>Try again</Banner.Action>}
    />
  );
}

export function NoScan({ action }: { action?: ReactNode }) {
  return (
    <LayerCard className="py-10">
      <Empty
        icon={<WarningCircleIcon size={40} className="text-kumo-inactive" />}
        title="No scan yet"
        description="Run the first scan to see your account's posture. It reads configuration only and takes under a minute for most accounts."
        contents={action}
      />
    </LayerCard>
  );
}

/**
 * Why a page has no data although a scan exists: its source couldn't be read.
 * Names the permission to add, from the scan's coverage.
 */
/** One unreadable source in a page's banner: what failed, and what it needs unless that is already what failed. */
export function GapLine({ c, install }: { c: Coverage; install: InstallKind }) {
  const need = coverageNeed(c, install);
  return (
    <>
      {c.label}: {c.message ?? `needs ${need}.`}
      {c.message && need && <span className="text-kumo-subtle"> Needs: {need}.</span>}
    </>
  );
}

export function unreadableText(coverage: Coverage[] | undefined, key: string, what: string, install?: InstallKind): string {
  const c = coverage?.find((x) => x.key === key && !x.ok);
  if (!c) return `No ${what} in the latest scan.`;
  // A scanner that isn't installed is worded for how Keelson runs (`install`), and never blamed on the credential.
  return unreadableSentence(c, install);
}

/** Page wrapper for the loading, error and no-scan states so they sit in the same frame as the content. */
export function PageState({
  title,
  description,
  actions,
  error,
  loading,
  empty,
  retry,
  emptyAction,
  emptyText,
}: {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  error: Error | null;
  loading: boolean;
  empty: boolean;
  retry?: () => void;
  emptyAction?: ReactNode;
  /** Shown instead of "No scan yet" when the page is empty for another reason. */
  emptyText?: ReactNode;
}) {
  return (
    <Page title={title} description={description} actions={actions}>
      {error ? (
        <ErrorState error={error} retry={retry} />
      ) : loading ? (
        <Loading />
      ) : empty ? (
        emptyText ? (
          <NoRows>{emptyText}</NoRows>
        ) : (
          <NoScan action={emptyAction} />
        )
      ) : null}
    </Page>
  );
}

/** Title row of a dialog, with the close button. */
export function DialogHeader({ title, description }: { title: string; description?: ReactNode }) {
  return (
    <div className="mb-4 flex items-start justify-between gap-4">
      <div className="min-w-0">
        <Dialog.Title className="text-lg font-semibold text-kumo-default">{title}</Dialog.Title>
        {description && <Dialog.Description className="mt-1 text-sm text-kumo-subtle">{description}</Dialog.Description>}
      </div>
      <Dialog.Close aria-label="Close" render={(p) => <Button {...p} variant="ghost" size="sm" shape="square" icon={<XIcon />} aria-label="Close" />} />
    </div>
  );
}

// ── A page's own name ───────────────────────────────────────────────────────────

/**
 * Names pages give themselves once their data says it (a dashboard's title), by path. The breadcrumb and the tab's
 * title read it in place of the route's label; it is forgotten when the page goes away, so a stale name never shows.
 */
const pageNames = new Map<string, string>();
const nameListeners = new Set<() => void>();
const watchNames = (cb: () => void) => {
  nameListeners.add(cb);
  return () => {
    nameListeners.delete(cb);
  };
};
const namesChanged = () => nameListeners.forEach((l) => l());

/** Tells the breadcrumb and the tab's title what the page at `path` is called, while it is shown. */
export function usePageName(path: string, name: string | null | undefined): void {
  useEffect(() => {
    if (!name) return;
    pageNames.set(path, name);
    namesChanged();
    return () => {
      if (pageNames.get(path) !== name) return;
      pageNames.delete(path);
      namesChanged();
    };
  }, [path, name]);
}

/** The name the page at `path` gave itself, or null. */
export function usePageNameFor(path: string): string | null {
  return useSyncExternalStore(watchNames, () => pageNames.get(path) ?? null);
}
