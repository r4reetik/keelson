// "Seen from the internet": on a finding about a rule that lets someone in, what
// Sonar's latest scan of the entity saw on the addresses the rule reaches. Shodan
// reporting the port answering confirms the finding from outside; Shodan not
// reporting it says only that, never that the port is closed. Joined by the server
// (src/server/sightings.ts) and never a change of severity.

import { EyeIcon, EyeSlashIcon, QuestionIcon } from "@phosphor-icons/react";
import { dateOnly, sightingText, type Sighting, type SightingsView } from "../lib.ts";

const ICON: Record<Sighting["status"], { icon: typeof EyeIcon; className: string; label: string }> = {
  seen: { icon: EyeIcon, className: "text-kumo-danger", label: "Seen answering" },
  quiet: { icon: EyeSlashIcon, className: "text-kumo-subtle", label: "Not reported" },
  nothing: { icon: EyeSlashIcon, className: "text-kumo-subtle", label: "Not reported" },
  unanswered: { icon: QuestionIcon, className: "text-kumo-subtle", label: "Unknown" },
  unasked: { icon: QuestionIcon, className: "text-kumo-subtle", label: "Unknown" },
};

export function SightingsSection({ sightings }: { sightings: SightingsView | undefined }) {
  if (!sightings?.items.length) return null;
  return (
    <div>
      <div className="mb-1 text-xs font-medium uppercase tracking-wide text-kumo-subtle">Seen from the internet</div>
      <ul className="m-0 flex list-none flex-col gap-1 p-0">
        {sightings.items.map((s) => {
          const { icon: Icon, className, label } = ICON[s.status];
          return (
            <li key={s.ip} className="flex items-start gap-2">
              <Icon weight={s.status === "seen" ? "fill" : "regular"} className={`mt-0.5 h-4 w-4 shrink-0 ${className}`} aria-label={label} />
              <span className="min-w-0 break-words text-kumo-default">{sightingText(s, sightings, dateOnly)}</span>
            </li>
          );
        })}
      </ul>
      <p className="m-0 mt-1.5 text-kumo-subtle">
        {sightings.seen
          ? "Sonar asks Shodan about the entity's addresses: what Shodan saw answering confirms the finding from outside."
          : "Sonar asks Shodan about the entity's addresses. Shodan scans on its own schedule, so a port it didn't report may still be open."}
      </p>
    </div>
  );
}
