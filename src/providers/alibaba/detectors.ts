// What Alibaba Cloud's own detector reports, read beside Keelson's checks: Security
// Center's alerts that nobody has handled, urgent and suspicious ones (reminders are
// left out). Keelson never handles, ignores or whitelists an alert.
//
// DescribeSuspEvents answers with each alert's details: command lines, file paths,
// addresses, hashes. Only its name, type, level, the instance it is on and when it
// was seen are kept. Security Center answers in Shanghai for the China site and in
// Singapore for the international one, so both are asked, as for its agents.

import { AlibabaError, type AlibabaClient, type Json } from "./client.ts";
import type { AlibabaAlert } from "./types.ts";

/** Alerts kept for an account, the urgent first. */
export const MAX_ALERTS = 300;
const PAGE = 100;
const HOSTS = ["tds.cn-shanghai.aliyuncs.com", "tds.ap-southeast-1.aliyuncs.com"];
/** A key, token or secret in Security Center's text: cut to nothing, as it can name one it found. */
const SECRETISH = /\b(LTAI[0-9A-Za-z]{12,}|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{30,})\b/g;

const time = (v: unknown): string | null => {
  if (typeof v === "number" && v > 0) return new Date(v).toISOString();
  const t = typeof v === "string" ? Date.parse(v.replace(" ", "T")) : Number.NaN;
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
};

export async function readSecurityAlerts(client: AlibabaClient): Promise<AlibabaAlert[] | null> {
  const ask = async (host: string) => {
    const out: Json[] = [];
    for (let n = 1; out.length < MAX_ALERTS; n++) {
      const page = await client.rpc(
        "sas",
        null,
        "DescribeSuspEvents",
        { From: "sas", Lang: "en", Dealed: "N", Levels: "serious,suspicious", PageSize: String(PAGE), CurrentPage: String(n) },
        host,
      );
      const got: Json[] = Array.isArray(page?.SuspEvents) ? page.SuspEvents : [];
      out.push(...got);
      const total = Number(page?.TotalCount ?? Number.NaN);
      if (got.length < PAGE || (Number.isFinite(total) && out.length >= total)) break;
    }
    return out;
  };
  const answers = await Promise.allSettled(HOSTS.map(ask));
  const ok = answers.flatMap((a) => (a.status === "fulfilled" ? [a.value] : []));
  if (!ok.length) {
    const reason = (answers[0] as PromiseRejectedResult).reason;
    // An account that never opened Security Center has no alerts: nothing to read, not a gap.
    if (reason instanceof AlibabaError && reason.noEndpoint) {
      client.note("securityAlerts", true);
      return [];
    }
    client.note("securityAlerts", false, reason);
    return null;
  }
  client.note("securityAlerts", true);
  const seen = new Set<string>();
  const out: AlibabaAlert[] = [];
  for (const e of ok.flat()) {
    const level = String(e?.Level ?? "").toLowerCase();
    if (level !== "serious" && level !== "suspicious") continue;
    // Handled, ignored or whitelisted since it was raised.
    if (e?.EventStatus != null && Number(e.EventStatus) !== 1) continue;
    const id = String(e?.Id ?? e?.SecurityEventIds ?? "");
    if (id && seen.has(id)) continue;
    if (id) seen.add(id);
    const name = String(e?.AlarmEventNameDisplay || e?.AlarmEventName || e?.Name || "").replace(SECRETISH, "…");
    if (!name) continue;
    out.push({
      name: name.slice(0, 200),
      type: String(e?.AlarmEventTypeDisplay || e?.AlarmEventType || e?.EventSubType || "Alert").slice(0, 120),
      level,
      resource: String(e?.InstanceId || e?.InstanceName || e?.Uuid || "account"),
      firstSeen: time(e?.OccurrenceTimestamp ?? e?.OccurrenceTime),
      lastSeen: time(e?.LastTimeStamp ?? e?.LastTime),
    });
  }
  return out.sort((a, b) => (a.level === b.level ? 0 : a.level === "serious" ? -1 : 1)).slice(0, MAX_ALERTS);
}
