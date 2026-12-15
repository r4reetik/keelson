// The catalog's findings and triage tables: every finding of each account's latest
// done scan with its current triage, what each names (ranges, images, addresses and
// hostnames), the facts the Findings page shows beside it (who last changed its resource,
// what Sonar saw on its addresses, which detectors report it too), findings that are gone,
// every triage change, and the history window's days, spans and daily counts (the
// "history" group, rebuilt apart from findings).

import { DETECTORS } from "../../detectors.ts";
import { PLATFORMS } from "../../providers.ts";
import { MAX_SIGHTINGS } from "../../sightings.ts";
import { TRIAGE_STATUSES } from "../../triage.ts";
import type { TableDef } from "../types.ts";
import { anyAccount, category, checkId, col, fingerprint, letsIn, listed, opt, rangeColumns, reportedBy, sameAccount, scanId, severity } from "./core.ts";

/** Every detector a finding's evidence can name, in DETECTORS' order. */
const DETECTOR_KEYS: readonly string[] = Object.keys(DETECTORS);

/** Platforms whose findings can name images. */
const IMAGE_PLATFORMS = ["aws", "alibaba", "gcp", "github", "gitlab"] as const;

export const FINDINGS_TABLES: readonly TableDef[] = [
  {
    name: "findings",
    group: "findings",
    scope: "account",
    description:
      "Every finding of each account's latest done scan, one row each, with its current triage, as the Findings page computes them. What the check says (why, fix, docs, the platforms it spans, its way in on attack paths) is in checks: join on check_id. The Findings page's other facts are beside it, each joined on fingerprint: who reported it is reported_by (detectors names them), who last changed its resource is finding_last_change, what Sonar saw on its addresses is finding_sightings and finding_sighting_addresses, which detectors also report it or are silent is finding_detectors, and whom its rule lets in is finding_ranges. status, settled, is_open and overdue are recomputed at 00:00 UTC and with every triage or SLA change.",
    columns: [
      col(
        "fingerprint",
        "text",
        "The finding's identity across scans: 20 hex characters of sha256 of account, check, location and resource.",
        "ctl:findings.fingerprint",
        {
          role: "fingerprint",
        },
      ),
      scanId("scan_id", "The scan it is from: the account's latest done scan.", "ctl:findings.scan_id"),
      checkId("The check: AID-013, XP-006, or SC:<class> for a Security Center insight.", "ctl:findings.check_id"),
      reportedBy("ctl:findings.source"),
      severity("severity", "critical, high, medium, low or info, as the scan rated it.", "ctl:findings.severity", {
        joins: [anyAccount("sla_days", "severity")],
      }),
      category("The check's category.", "ctl:findings.category"),
      opt(
        "location",
        "text",
        "The platform's place: a zone, project, region, organizational unit or repository. NULL: the whole account.",
        "ctl:findings.zone",
        {
          nullMeans: "none",
        },
      ),
      col(
        "resource",
        "text",
        "What failed the check, as the finding names it. It can name a person: an IAM user by name, a Google Workspace user by email.",
        "ctl:findings.resource",
        { pii: true },
      ),
      col(
        "title",
        "text",
        "The finding's title. A platform detector's finding has the detector's own title, which can name the principal it is about (GuardDuty names an IAM user); checks.title is its check's, which the Findings page groups it under.",
        "ctl:findings.title",
        { pii: true },
      ),
      col(
        "detail",
        "text",
        "What Keelson found, in a sentence or two. It can name people: the Google Workspace users a finding is about, by email.",
        "ctl:findings.detail",
        { pii: true },
      ),
      opt(
        "link",
        "text",
        "Where to fix it in the platform's console. For a finding about a user, its address holds the user's name or ID. NULL: the check gives no link.",
        "ctl:findings.link",
        { role: "console_link", nullMeans: "none", pii: true },
      ),
      opt("confidence", "text", "confirmed (a probe showed it) or likely (a heuristic). NULL: read from configuration.", "ctl:findings.confidence", {
        values: ["confirmed", "likely"],
        nullMeans: "none",
      }),
      opt(
        "evidence",
        "json",
        "The evidence as stored: chain, admits, securityCenter, alsoReported (detectors that report it too), notReported (detectors that are on where it is and don't), and fields of its own check. It can name people: members' and owners' emails, IAM users in a chain. NULL: none.",
        "ctl:findings.evidence",
        {
          nullMeans: "none",
          pii: true,
        },
      ),
      opt("first_seen", "timestamp", "When Keelson first saw it. NULL: no history.", "ctl:finding_history.first_seen"),
      opt("last_seen", "timestamp", "When Keelson last saw it. NULL: no history.", "ctl:finding_history.last_seen"),
      col("reopen_count", "integer", "Times it was resolved and came back. 0 without history.", "ctl:finding_history.reopen_count"),
      col("reopened", "boolean", "reopen_count > 0.", "computed: as toFinding"),
      opt("reopened_at", "timestamp", "When it last came back. NULL: it never did.", "ctl:finding_history.reopened_at", { nullMeans: "none" }),
      col("is_new", "boolean", "It wasn't in the account's previous done scan. False for an account's first scan.", "computed: not in the previous done scan"),
      opt("triage_status", "text", "The stored status: open, in_progress, accepted or false_positive. NULL: never triaged.", "ctl:triage.status", {
        values: TRIAGE_STATUSES,
        role: "triage_status",
        nullMeans: "none",
      }),
      col(
        "status",
        "text",
        "The effective status: accepted past its accept_until reads as open, and so does a finding never triaged.",
        "computed: effectiveStatus(triage, today)",
        {
          values: TRIAGE_STATUSES,
          role: "status",
        },
      ),
      col("settled", "boolean", "status is accepted or false_positive: out of the score and the open counts.", "computed: isSettled(status)"),
      col(
        "is_open",
        "boolean",
        "Not settled: on the Findings page's Open tab, and counted in the score and the open counts. Starters filter on it.",
        "computed: NOT settled",
      ),
      opt("owner", "text", "Who owns fixing it. NULL: none set.", "ctl:triage.owner", { pii: true, nullMeans: "none" }),
      opt("note", "text", "The triage note. NULL: none.", "ctl:triage.note", { pii: true, nullMeans: "none" }),
      opt("due_date", "date", "A due date people set. NULL: none set.", "ctl:triage.due_date", { nullMeans: "none" }),
      opt("accept_until", "date", "When an accepted risk expires. NULL: none set.", "ctl:triage.accept_until", { nullMeans: "none" }),
      opt("triaged_at", "timestamp", "When its triage last changed. NULL: never triaged.", "ctl:triage.updated_at", { nullMeans: "none" }),
      opt("triaged_by", "text", "The username of who last changed its triage. NULL: never triaged, or nobody was signed in.", "ctl:triage.updated_by", {
        pii: true,
        nullMeans: "none",
      }),
      opt(
        "due",
        "date",
        "due_date, else first_seen plus the SLA days for its severity. NULL without either.",
        "computed: dueDate(severity, first_seen, triage, slaDays)",
        {
          nullMeans: "none",
        },
      ),
      col("overdue", "boolean", "Not settled, and due is before today (UTC).", "computed: NOT settled AND due < today"),
      letsIn(
        'Labels of whom the rule it is about lets in, sorted (["Internet", "Netskope"]). NULL: it names no ranges.',
        "computed: AddressBook(entity).admits(evidence.admits).labels",
      ),
    ],
    key: ["fingerprint"],
    indexes: [["check_id"], ["severity", "is_open"], ["location"], ["due"]],
    platforms: "all",
  },
  {
    name: "finding_ranges",
    group: "findings",
    scope: "account",
    description:
      "Every range that gets through to what the rule a finding is about guards, with whose addresses they are: the rule's ranges narrowed by what stands in front of it (a subnet's network ACL and route table, Cloud Firewall, a firewall policy), as the finding view's \"Who it lets in\" shows them.",
    columns: [fingerprint("The finding.", "ctl:findings.fingerprint"), ...rangeColumns("ctl:findings.evidence.admits[]")],
    key: ["fingerprint", "cidr"],
    indexes: [],
    narrow: true,
    platforms: "all",
  },
  {
    name: "finding_images",
    group: "findings",
    scope: "account",
    description: "The images an image finding names.",
    columns: [
      fingerprint("The finding.", "ctl:findings.fingerprint"),
      col("image_key", "text", "As images.image_key in the same account.", "computed: imageKeyOf(evidence.image.images[].key)", {
        role: "image",
        joins: [sameAccount("images", "image_key")],
      }),
    ],
    key: ["fingerprint", "image_key"],
    indexes: [],
    narrow: true,
    platforms: IMAGE_PLATFORMS,
  },
  {
    name: "finding_targets",
    group: "findings",
    scope: "account",
    description:
      'The public addresses and hostnames a finding names, read from its resource, detail and evidence the way "In your infrastructure" reads them, leaving out the ranges a rule lets in. Worked out across the whole entity, because a hostname counts only when a scan of the entity knows it.',
    columns: [
      fingerprint("The finding.", "ctl:findings.fingerprint"),
      col("target_kind", "text", "ip or hostname.", "computed: targetsOf(finding, the entity's latest scans)", { values: ["ip", "hostname"] }),
      col(
        "value",
        "text",
        "A public IPv4 address, or a lowercase hostname that some scan of the entity knows (a DNS record, a load balancer, a hostname Sonar found). Join dns_records.hostname, surface_hostnames.hostname, or public_addresses.ip with range_contains(CAST(ip AS text), value).",
        "computed: targetsOf(finding, the entity's latest scans)",
        { joins: [anyAccount("dns_records", "hostname"), anyAccount("surface_hostnames", "hostname")] },
      ),
    ],
    key: ["fingerprint", "target_kind", "value"],
    indexes: [["value"]],
    narrow: true,
    platforms: "all",
    entityPass: true,
  },
  {
    name: "finding_last_change",
    group: "findings",
    scope: "account",
    description:
      "Who last changed a finding's resource, as the account's latest scan looked it up in the platform's activity log (AWS CloudTrail's event history), one row per finding it has an answer for: the finding view's \"Last change\", the findings CSV's lastChange and the first owner suggestion. Only the call, when, who and how are kept: never the source address, the request, the response, the user agent or the event itself. Alibaba Cloud's ActionTrail is next; Google Cloud's audit logs stay out of Keelson's role.",
    columns: [
      fingerprint("The finding.", "ctl:findings.fingerprint"),
      col("activity_log", "text", 'The log it was looked up in, as its platform names it ("CloudTrail event history").', "snap:changes.log"),
      col("log_days", "integer", "How many days of events the log keeps.", "snap:changes.days"),
      col(
        "looked_up_name",
        "text",
        "The name the log was asked about: the resource's ID (sg-0abc…) or its name, which for an IAM user is the user's name, often an email address.",
        "snap:changes.resources[].name",
        { pii: true },
      ),
      col("region", "text", "The region the log was asked in.", "snap:changes.resources[].region"),
      col("looked_up_at", "timestamp", "When Keelson asked.", "snap:changes.resources[].lookedUpAt"),
      col(
        "complete",
        "boolean",
        "Every event of the log's window was read. False: the lookup stopped at its page limit, so an older change may be missing.",
        "snap:changes.resources[].complete",
      ),
      opt(
        "history_link",
        "text",
        "The resource's history in the log's console, with looked_up_name in the address. NULL: none.",
        "snap:changes.resources[].history",
        {
          role: "console_link",
          pii: true,
          nullMeans: "none",
        },
      ),
      opt(
        "event",
        "text",
        'The API call of the latest write ("AuthorizeSecurityGroupIngress"). NULL: no write among the events read.',
        "snap:changes.resources[].last.event",
        { nullMeans: "none" },
      ),
      opt("changed_at", "timestamp", "When the call was made. NULL: no write among the events read.", "snap:changes.resources[].last.at", {
        nullMeans: "none",
      }),
      opt(
        "identity_kind",
        "text",
        "root, user, role, federated, service or other. Who made the call, as the event says. NULL: no write among the events read.",
        "snap:changes.resources[].last.kind",
        { values: ["root", "user", "role", "federated", "service", "other"], nullMeans: "none" },
      ),
      opt(
        "user_name",
        "text",
        "The IAM user's or federated user's name. NULL: the call wasn't made by one, or no write was read.",
        "snap:changes.resources[].last.user",
        { pii: true, nullMeans: "none" },
      ),
      opt("role_name", "text", "The role an assumed-role session was of. NULL: not a role, or no write was read.", "snap:changes.resources[].last.role", {
        nullMeans: "none",
      }),
      opt(
        "session_name",
        "text",
        "The role session's name: for IAM Identity Center, the person's user name, often an email address. NULL: not a role session, or no write was read.",
        "snap:changes.resources[].last.session",
        { pii: true, nullMeans: "none" },
      ),
      opt(
        "access_key_last4",
        "text",
        "The last four characters of the access key the call was signed with; never more of it. NULL: the event names none, or no write was read.",
        "snap:changes.resources[].last.key",
        { nullMeans: "none" },
      ),
      opt(
        "how",
        "text",
        "console, cli, sdk, cloudformation, terraform, service or unknown. How the call was made, judged from its user agent, which isn't kept. NULL: no write among the events read.",
        "snap:changes.resources[].last.how",
        { values: ["console", "cli", "sdk", "cloudformation", "terraform", "service", "unknown"], nullMeans: "none" },
      ),
      opt(
        "via_service",
        "text",
        'The AWS service that made the call for someone ("cloudformation.amazonaws.com"). NULL: none did, or no write was read.',
        "snap:changes.resources[].last.service",
        { nullMeans: "none" },
      ),
      opt("event_link", "text", "The event in the log's console. NULL: none, or no write was read.", "snap:changes.resources[].last.link", {
        role: "console_link",
        nullMeans: "none",
      }),
      opt(
        "person",
        "text",
        "The person the Findings page suggests as owner: an IAM Identity Center user, a session named like an email address, an IAM or federated user. NULL: the root user, a role's machine session, a service or another kind of identity, or no write was read.",
        "computed: personOf(last)",
        { pii: true, nullMeans: "none" },
      ),
      col(
        "summary",
        "text",
        "The change in one line, exactly as the findings CSV's lastChange column writes it.",
        "computed: changeLine(lastChange, ISO day)",
        { pii: true },
      ),
    ],
    key: ["fingerprint"],
    indexes: [],
    platforms: ["aws", "alibaba"],
    filledBy: ["aws"],
    coverage: ["cloudtrailEvents"],
  },
  {
    name: "finding_sightings",
    group: "findings",
    scope: "account",
    description:
      "What Sonar saw from the internet on the addresses a finding is about, for findings about a rule that lets someone in: the finding view's \"Seen from the internet\", the Findings page's filter and the findings CSV's seenFromInternet. Read from the latest scan of Sonar in the finding's own entity, never another entity's; a fact beside the finding that never changes its severity. finding_sighting_addresses has each address.",
    columns: [
      fingerprint("The finding.", "ctl:findings.fingerprint"),
      col("asked_at", "timestamp", "When the Sonar scan that asked Shodan finished.", "computed: sonarIndexOf(the entity's Sonar scan).askedAt"),
      opt(
        "about_ports",
        "json",
        "The ports the finding is about, as numbers ([22, 3389]). NULL: every port, for a rule that allows all traffic or a finding that names none.",
        "computed: sightingsOf(finding).about",
      ),
      opt(
        "seen",
        "boolean",
        "True: Shodan saw one of those ports answering on one of its addresses (the Findings page's \"Seen from the internet\": yes). False: it didn't, and Shodan answered for at least one address (no). NULL: Shodan answered for none of them.",
        "computed: matchesSeen(view, 'yes' or 'no')",
      ),
      col(
        "summary",
        "text",
        "What was seen, or not reported, in one line, exactly as the findings CSV's seenFromInternet column writes it.",
        "computed: sightingsLine(view)",
      ),
    ],
    key: ["fingerprint"],
    indexes: [["seen"]],
    platforms: PLATFORMS,
    entityPass: true,
  },
  {
    name: "finding_sighting_addresses",
    group: "findings",
    scope: "account",
    description: `Each address a finding in finding_sightings is about, with what Sonar knows of it: seen first, at most ${MAX_SIGHTINGS} a finding, as the finding view keeps them.`,
    columns: [
      fingerprint("The finding.", "ctl:findings.fingerprint"),
      col("ip", "inet", "The public address.", "computed: sightingsOf(finding).items[].ip"),
      col(
        "status",
        "text",
        "seen, quiet, nothing, unanswered or unasked. seen: Shodan reported one of the finding's ports answering there. quiet: Shodan knew the address and reported none of them. nothing: Shodan had nothing on it. unanswered: Sonar asked and got no answer. unasked: Sonar's latest scan didn't ask about it.",
        "computed: sightingsOf(finding).items[].status",
        { values: ["seen", "quiet", "nothing", "unanswered", "unasked"] },
      ),
      col(
        "ports",
        "json",
        'The ports seen that the finding is about (seen), or every port Shodan reported there (quiet), each {"port", "transport", "product"}; empty otherwise.',
        "computed: sightingsOf(finding).items[].ports",
      ),
      opt(
        "shodan_via",
        "text",
        "api or internetdb. Which Shodan answered: the full API or its InternetDB. NULL: Shodan had nothing on the address (nothing), Shodan gave no answer (unanswered), Sonar didn't ask (unasked), or Sonar's scan predates Keelson keeping it.",
        "computed: sightingsOf(finding).items[].via",
        { values: ["api", "internetdb"] },
      ),
      opt(
        "shodan_last_seen",
        "timestamp",
        "When Shodan last saw the address. NULL: only the full API says it, and only when Shodan knew the address; so also when Shodan had nothing on it (nothing), gave no answer (unanswered), or Sonar didn't ask (unasked).",
        "computed: sightingsOf(finding).items[].lastSeen",
      ),
    ],
    key: ["fingerprint", "ip"],
    indexes: [],
    narrow: true,
    platforms: PLATFORMS,
    entityPass: true,
  },
  {
    name: "finding_detectors",
    group: "findings",
    scope: "account",
    description:
      "The detectors a finding's evidence names: a platform's detector or zizmor that reports the same problem (\"<detector> reports this too\"), Cloudflare Security Center insights that do, and detectors that are on where the finding is and don't report it (\"<detector> doesn't report this\"). Silence is said beside a finding, never a reason to pass it.",
    columns: [
      fingerprint("The finding.", "ctl:findings.fingerprint"),
      col("detector", "text", `${listed(DETECTOR_KEYS)} Its ID; detectors.label names it.`, "ctl:findings.evidence.alsoReported[].by, notReported[].by", {
        values: DETECTOR_KEYS,
        joins: [anyAccount("detectors", "detector")],
      }),
      col(
        "reports",
        "boolean",
        "True: it reports the same problem. False: it is on where the finding is and doesn't report it.",
        "computed: alsoReported or notReported",
      ),
      col(
        "detail",
        "text",
        "What it calls the problem (a finding type, a category, an insight class) when it reports it; where it looked (an analyzer's name and region) when it doesn't.",
        "ctl:findings.evidence.alsoReported[].what, notReported[].where, securityCenter[]",
      ),
    ],
    key: ["fingerprint", "detector", "reports", "detail"],
    indexes: [["detector"]],
    narrow: true,
    platforms: "all",
  },
  {
    name: "resolved_findings",
    group: "findings",
    scope: "account",
    description: "Findings in the account's kept scans that aren't in its latest done scan, as they last were. Kept up to date as scans arrive and are pruned.",
    columns: [
      col("fingerprint", "text", "The finding's identity across scans.", "ctl:findings.fingerprint of the last scan that held it", { role: "fingerprint" }),
      scanId("last_scan_id", "The last scan that held it.", "computed: the last kept scan that held it"),
      checkId("The check.", "ctl:findings.check_id of the last scan that held it"),
      severity("severity", "Its severity, as it last was.", "ctl:findings.severity of the last scan that held it"),
      category("Its category, as it last was.", "ctl:findings.category of the last scan that held it"),
      opt("location", "text", "Its location, as it last was. NULL: the whole account.", "ctl:findings.zone of the last scan that held it", {
        nullMeans: "none",
      }),
      col(
        "resource",
        "text",
        "Its resource, as it last was. It can name a person, as findings.resource can.",
        "ctl:findings.resource of the last scan that held it",
        {
          pii: true,
        },
      ),
      col("title", "text", "Its title, as it last was. It can name a person, as findings.title can.", "ctl:findings.title of the last scan that held it", {
        pii: true,
      }),
      opt("first_seen", "timestamp", "When Keelson first saw it. NULL: no history.", "ctl:finding_history.first_seen"),
      opt("last_seen", "timestamp", "When Keelson last saw it. NULL: no history.", "ctl:finding_history.last_seen"),
      opt("resolved_at", "timestamp", "When Keelson saw it gone. NULL: not recorded.", "ctl:finding_history.resolved_at"),
      opt("triage_status", "text", "Its stored triage, kept for the Triaged page's history. NULL: never triaged.", "ctl:triage.status", {
        values: TRIAGE_STATUSES,
        role: "triage_status",
        nullMeans: "none",
      }),
      opt("owner", "text", "Who owned fixing it. NULL: none set.", "ctl:triage.owner", { pii: true, nullMeans: "none" }),
      opt("triaged_at", "timestamp", "When its triage last changed. NULL: never triaged.", "ctl:triage.updated_at", { nullMeans: "none" }),
      opt("triaged_by", "text", "The username of who last changed its triage. NULL: never triaged, or nobody was signed in.", "ctl:triage.updated_by", {
        pii: true,
        nullMeans: "none",
      }),
    ],
    key: ["fingerprint"],
    indexes: [],
    platforms: "all",
    history: true,
  },
  {
    name: "triage_events",
    group: "findings",
    scope: "account",
    description:
      "Every triage change of the account's findings, one row per field changed. Events of fingerprints in none of the account's kept scans aren't shown.",
    columns: [
      col("event_id", "integer", "The change's ID in Keelson; one change of several fields has one ID.", "ctl:triage_events.id"),
      col("fingerprint", "text", "The finding. It may be in findings or in resolved_findings.", "ctl:triage_events.fingerprint", {
        role: "fingerprint",
        joins: [sameAccount("findings", "fingerprint"), sameAccount("resolved_findings", "fingerprint")],
      }),
      col("happened_at", "timestamp", "When it changed.", "ctl:triage_events.at"),
      opt("changed_by", "text", "The username of who changed it. NULL: nobody was signed in.", "ctl:triage_events.by", { pii: true, nullMeans: "none" }),
      col("field", "text", "status, owner, note, due_date or accept_until.", "ctl:triage_events.changes key, renamed", {
        values: ["status", "owner", "note", "due_date", "accept_until"],
      }),
      opt("old_value", "text", "Its value before. NULL: it was empty.", "ctl:triage_events.changes[field].from", { pii: true, nullMeans: "none" }),
      opt("new_value", "text", "Its value after. NULL: it was cleared.", "ctl:triage_events.changes[field].to", { pii: true, nullMeans: "none" }),
    ],
    key: ["event_id", "field"],
    indexes: [["fingerprint"]],
    platforms: "all",
    history: true,
  },
  {
    name: "account_days",
    group: "history",
    scope: "account",
    description:
      "One row per UTC day of the history window (the last 90 days, or retentionDays when shorter), from the account's first kept scan in the window to today: the scan that stands for the account that day, carried forward the way the Overview's trend carries it.",
    columns: [
      col("day", "date", "The UTC day.", "computed: each day of the history window"),
      scanId("scan_id", "The last done scan that finished that day; else the one that stood for the day before.", "computed: the scan standing for the day"),
      col("carried", "boolean", "No scan finished that day, so scan_id is the day before's.", "computed: no done scan finished that day"),
    ],
    key: ["day"],
    indexes: [],
    narrow: true,
    platforms: "all",
    history: true,
  },
  {
    name: "finding_spans",
    group: "history",
    scope: "account",
    description:
      "Each stretch of days a finding was in the scans that stand for the account's days, over the history window. A finding was open on day d when open_on(first_day, resolved_day, d).",
    columns: [
      col("fingerprint", "text", "The finding. It may be in findings or in resolved_findings.", "ctl:findings.fingerprint", {
        role: "fingerprint",
        joins: [sameAccount("findings", "fingerprint"), sameAccount("resolved_findings", "fingerprint")],
      }),
      checkId("The check.", "ctl:findings.check_id"),
      severity("severity", "As the latest scan in the span rated it.", "ctl:findings.severity"),
      category("Its category, as the latest scan in the span had it.", "ctl:findings.category"),
      col(
        "first_day",
        "date",
        "The first day the finding was in the day's scan after a day it wasn't, or the window's first day when it was there before the window.",
        "computed: applyDay",
      ),
      scanId(
        "first_scan_id",
        "The scan of first_day; for a span that began before the window, the scan that stood for the day before it.",
        "computed: applyDay",
      ),
      scanId("last_scan_id", "The last scan in the span that held it. NULL while the span is open: the latest scan holds it.", "computed: applyDay", true, {
        nullMeans: "none",
      }),
      opt("resolved_day", "date", "The first day whose scan didn't hold it. NULL: it is in the latest scan.", "computed: applyDay", { nullMeans: "none" }),
      scanId("resolved_scan_id", "That day's scan. NULL with resolved_day.", "computed: applyDay", true, { nullMeans: "none" }),
    ],
    key: ["fingerprint", "first_day"],
    indexes: [["resolved_day"], ["check_id"]],
    narrow: true,
    platforms: "all",
    history: true,
  },
  {
    name: "finding_daily",
    group: "history",
    scope: "account",
    description:
      "For each day of the history window, how many findings the day's scan held, and how many spans started and ended that day, by check, severity and category. The counts are of what scans reported, whatever the findings' triage; triage changes are in triage_events.",
    columns: [
      col("day", "date", "The UTC day.", "computed: each day of the history window"),
      checkId("The check.", "computed: the day's findings"),
      severity("severity", "The findings' severity.", "computed: the day's findings"),
      category("The check's category.", "computed: the day's findings"),
      col("open_findings", "integer", "Findings in the day's scan.", "computed: the day's findings"),
      col("opened", "integer", "Spans that started that day: findings the day's scan held and the day before's didn't.", "computed: finding_spans.first_day"),
      col("resolved", "integer", "Spans that ended that day.", "computed: finding_spans.resolved_day"),
    ],
    key: ["day", "check_id", "severity", "category"],
    indexes: [],
    narrow: true,
    platforms: "all",
    history: true,
  },
];
