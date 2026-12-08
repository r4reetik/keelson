// "Last change": who last changed the resource behind a finding, as the platform's
// activity log holds it (AWS CloudTrail's event history), looked up by the scan
// and joined by the server (src/server/changes.ts). It says who called what, how and
// when, and links to the event; it never changes the finding.

import { Link } from "@cloudflare/kumo";
import { ArrowSquareOutIcon, ClockCounterClockwiseIcon } from "@phosphor-icons/react";
import { changeLine, dateOnly, type LastChange } from "../lib.ts";

export function LastChangeSection({ change }: { change: LastChange | undefined }) {
  if (!change) return null;
  const href = change.last?.link ?? change.history;
  return (
    <div>
      <div className="mb-1 text-xs font-medium uppercase tracking-wide text-kumo-subtle">Last change</div>
      <p className="m-0 flex items-start gap-2">
        <ClockCounterClockwiseIcon className="mt-0.5 h-4 w-4 shrink-0 text-kumo-subtle" aria-hidden />
        <span className="min-w-0 break-words text-kumo-default">{changeLine(change, dateOnly)}</span>
      </p>
      <p className="m-0 mt-1.5 text-kumo-subtle">
        From the {change.log}, looked up on {dateOnly(change.lookedUpAt)}.{" "}
        {href && (
          <Link href={href} target="_blank" rel="noopener noreferrer">
            {change.last?.link ? "Open the event" : "Open the history"}
            <ArrowSquareOutIcon className="ml-1 inline h-3.5 w-3.5 align-middle" aria-hidden />
          </Link>
        )}
      </p>
    </div>
  );
}
