// PEM blocks (keys and certificates) as people paste them. A one-line input drops
// the line breaks and some tools turn them into "\n", so the base64 body is
// rewrapped before node:crypto reads it. Used by GitHub's App key and AWS's IAM
// Roles Anywhere certificate and key.

/** The first PEM block in `raw`, rewrapped, or null when there isn't a readable one. */
export function normalizePem(raw: string): string | null {
  return pemBlocks(raw)[0] ?? null;
}

/** Every PEM block in `raw`, in order, each rewrapped: a certificate chain pasted as one text. */
export function pemBlocks(raw: string): string[] {
  const out: string[] = [];
  const re = /-----BEGIN ([A-Z ]+)-----(.+?)-----END \1-----/gs;
  for (const m of raw.replace(/\\n/g, "\n").matchAll(re)) {
    const body = m[2].replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]+=*$/.test(body)) continue;
    out.push(`-----BEGIN ${m[1]}-----\n${body.match(/.{1,64}/g)!.join("\n")}\n-----END ${m[1]}-----\n`);
  }
  return out;
}
