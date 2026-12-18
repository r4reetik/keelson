// Who a rule or allowlist lets in, in a finding: its ranges grouped under whose
// they are (src/shared/known-addresses.ts), "Open to Netskope, ICICI and the
// internet". Labels come from the known addresses as they are now, for the
// finding's entity. Ranges nobody named offer to be named, for those who keep
// the list, and the entity's own addresses say what each is (a NAT gateway,
// a server, a CI runner).

import { Badge, Link } from "@cloudflare/kumo";
import { admitsText, BUILT_IN, heldText, plural, type AdmitsView } from "../lib.ts";
import { useShell } from "../shell.tsx";
import { MoreNames } from "./full-list.tsx";

const SHOWN = 3;

/** A label as a badge: the internet stands out, Unknown asks to be named, tags people gave are plain. */
export function LabelBadge({ label }: { label: string }) {
  const tone = label === BUILT_IN.internet ? "error" : label === BUILT_IN.unknown ? "warning" : "secondary";
  return (
    <Badge variant={tone === "secondary" ? "secondary" : "outline"} className="whitespace-nowrap">
      {label}
    </Badge>
  );
}

/**
 * A row's labels in a table cell: one badge each, and its ranges as a hint, a `title` rather than a tooltip so a long
 * table mounts nothing per row. Nothing when the row recorded no ranges: a bucket has none to name, and a load balancer
 * without security groups of its own leaves it unknown, so "None" would claim too much.
 */
export function AdmitsLabels({ admits }: { admits: AdmitsView | null | undefined }) {
  if (!admits?.labels.length) return null;
  return (
    <div className="flex flex-wrap gap-1" title={admits.ranges.map((r) => `${r.range}: ${r.labels.join(", ")}`).join("\n")}>
      {admits.labels.map((l) => (
        <LabelBadge key={l} label={l} />
      ))}
    </div>
  );
}

/** "Open to Netskope, ICICI and the internet", with each label's ranges. */
export function AdmitsSection({ admits }: { admits: AdmitsView | null }) {
  const { can } = useShell();
  if (!admits?.labels.length) return null;
  const under = (label: string) => admits.ranges.filter((r) => r.labels.includes(label)).map((r) => r.range);
  const unknown = admits.ranges.filter((r) => !r.whole).map((r) => r.range);
  // What holds the entity's own addresses: a wide range names the first few, the rest are counted.
  const held = [...new Map(admits.ranges.flatMap((r) => r.held ?? []).map((h) => [h.ip, h])).values()];
  const heldMore = admits.ranges.reduce((n, r) => n + (r.heldMore ?? 0), 0);
  const lines = held.map(heldText);
  return (
    <div>
      <div className="mb-1 text-xs font-medium uppercase tracking-wide text-kumo-subtle">Who it lets in</div>
      <p className="m-0 text-kumo-default">Open to {admitsText(admits.labels)}.</p>
      <dl className="m-0 mt-2 grid grid-cols-[max-content_minmax(0,1fr)] items-baseline gap-x-3 gap-y-1.5">
        {admits.labels.map((label) => {
          const ranges = under(label);
          return (
            <div key={label} className="contents">
              <dt>
                <LabelBadge label={label} />
              </dt>
              <dd className="m-0 break-words font-mono text-xs text-kumo-default">
                {ranges.slice(0, SHOWN).join(", ")}
                <MoreNames names={ranges} shown={SHOWN} title={`${label}: ranges it lets in`} noun={["range", "ranges"]} />
              </dd>
            </div>
          );
        })}
      </dl>
      {held.length > 0 && (
        <div className="mt-2 text-kumo-subtle">
          <p className="m-0">
            {[
              "Your own infrastructure is in these ranges.",
              held.some((h) => h.kind === "nat") && "Behind a NAT gateway's address are the private machines that go out through it.",
              held.some((h) => h.seen) && "Others may share an address that a runner, tunnel or office only connects from.",
            ]
              .filter(Boolean)
              .join(" ")}
          </p>
          <ul className="m-0 mt-1 flex list-none flex-col gap-0.5 p-0">
            {lines.slice(0, SHOWN).map((t) => (
              <li key={t} className="break-words text-kumo-default">
                {t}
              </li>
            ))}
          </ul>
          <MoreNames names={lines} shown={SHOWN} title="Your own addresses it lets in" noun={["address", "addresses"]} />
          {heldMore > 0 && <p className="m-0 mt-1">{plural(heldMore, "more address", "more addresses")} of yours in wider ranges.</p>}
        </div>
      )}
      {unknown.length > 0 && can("addresses") && (
        <p className="m-0 mt-2 text-kumo-subtle">
          Know whose {unknown.length === 1 ? "this range is" : "these ranges are"}?{" "}
          <Link href={`/addresses?add=${encodeURIComponent(unknown.join(","))}`}>Name {unknown.length === 1 ? "it" : "them"} in Known addresses</Link>
        </p>
      )}
    </div>
  );
}
