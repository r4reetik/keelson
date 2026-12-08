// Attack paths outside their own page. A path's chain, one box per step from who
// sends the request to what the role reaches, drawn the same on the Attack paths
// page and the Overview. And "Part of N attack paths": on a finding that is a way in
// (an exploited or critical vulnerability, an open admin port, an open API route, a
// stored credential, IMDSv1), the paths it starts, each with its rating and title,
// linking to the Attack paths page narrowed to that thing. Worked out by the server
// from the latest scans and current triage (GET /api/attack-paths/finding); hidden
// when there are none.

import { Badge, Link, cn } from "@cloudflare/kumo";
import { ArrowRightIcon, GlobeIcon, IdentificationBadgeIcon, KeyIcon, QuestionIcon, TagIcon } from "@phosphor-icons/react";
import { plural, useApi, type AttackStep, type FindingPathsResponse } from "../lib.ts";
import { ProviderIcon, SeverityBadge } from "./ui.tsx";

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

/** The chain, one box per step, with arrows between: wraps on a narrow screen. */
export function AttackChainSteps({ steps }: { steps: AttackStep[] }) {
  return (
    <ol className="m-0 flex list-none flex-wrap items-stretch gap-y-2 p-0" aria-label="The path, step by step">
      {steps.map((s, i) => (
        <li key={`${s.role}${i}`} className="flex items-center">
          {i > 0 && <ArrowRightIcon size={14} className="mx-1.5 shrink-0 text-kumo-subtle" aria-hidden />}
          <span
            className={cn(
              "flex max-w-64 flex-col rounded-md px-2.5 py-1.5 ring ring-kumo-hairline",
              s.role === "thing" && "ring-kumo-danger",
              s.role === "impact" && "bg-kumo-tint",
            )}
            title={s.sub ? `${s.name}: ${s.sub}` : s.name}
          >
            <span className="inline-flex min-w-0 items-center gap-1.5 text-sm text-kumo-default">
              <StepIcon s={s} />
              <span className="truncate">{s.name}</span>
            </span>
            {s.sub && <span className="truncate text-xs text-kumo-subtle">{s.sub}</span>}
            {s.footholds.length > 0 && (
              <span className="mt-1 flex flex-wrap gap-1">
                {s.footholds.map((f) => (
                  <Badge key={f} variant="error">
                    {f}
                  </Badge>
                ))}
              </span>
            )}
          </span>
        </li>
      ))}
    </ol>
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
            <Link
              variant="plain"
              href={`/attack-paths?scope=${encodeURIComponent(`e:${p.entityId}`)}&thing=${encodeURIComponent(p.key)}`}
              className="min-w-0 text-pretty"
            >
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
