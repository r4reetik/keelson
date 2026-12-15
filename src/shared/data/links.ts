// Which values in a query's result or a widget may be drawn as links. A result is
// whatever someone's SQL produced, and a dashboard may be imported from anyone, so this
// is the one rule every link there goes through: a path inside the app, or an https
// address without a user or password. Anything else is shown as plain text.

export type SafeHref = { kind: "app"; path: string } | { kind: "external"; url: string; host: string } | null;

/** A finding's fingerprint: a value links to /findings/<fp> only when it matches. */
export const FINGERPRINT_RE: RegExp = /^[0-9a-f]{20}$/;

/** A path in the app: one slash, never two or a backslash after it, which a browser would read as another host. */
const APP_PATH = /^\/(?![/\\])/;
/** Browsers drop tabs and line breaks anywhere in an address ("/\t/host" is "//host") and trim control characters. */
const CONTROL = /[\u0000-\u001f\u007f]/;
/** The finding page's own address, which takes nothing but a fingerprint. */
const FINDING_PATH = /^\/findings\/([^/?#]*)(?:[?#].*)?$/;

export function safeHref(value: unknown): SafeHref {
  if (typeof value !== "string" || CONTROL.test(value)) return null;
  if (value.startsWith("/")) {
    if (value.length >= 2000 || !APP_PATH.test(value)) return null;
    const finding = FINDING_PATH.exec(value);
    if (value.startsWith("/findings/") && !(finding && FINGERPRINT_RE.test(finding[1]))) return null;
    return { kind: "app", path: value };
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.username !== "" || url.password !== "" || !url.host) return null;
  return { kind: "external", url: url.href, host: url.host };
}
