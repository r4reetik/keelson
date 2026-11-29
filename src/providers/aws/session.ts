// Credentials that may expire: an access key never does, a role's session lasts an
// hour (one role assuming another can't ask for more). The client asks for them
// before every request, so a scan that runs for hours (images) renews its session
// five minutes before it ends instead of failing halfway.

import type { AwsCredentials } from "./sigv4.ts";

export interface AwsSession extends AwsCredentials {
  /** When the session ends (ms since the epoch); absent for an access key. */
  expiration?: number;
}

/** A session is renewed this long before it ends, so no request is signed with one that runs out on the way. */
const EARLY_MS = 5 * 60_000;

export class Credentials {
  /** How these credentials were obtained, for messages: "access key", "ECS task role". */
  readonly label: string;
  readonly #fetch: () => Promise<AwsSession>;
  #value: AwsSession | null = null;
  #pending: Promise<AwsSession> | null = null;

  constructor(label: string, fetch: () => Promise<AwsSession>) {
    this.label = label;
    this.#fetch = fetch;
  }

  /** A fixed access key. */
  static of(creds: AwsCredentials, label = "access key"): Credentials {
    return new Credentials(label, async () => creds);
  }

  /** The current session, asked for again when it is about to end. Requests in flight at once share one renewal. */
  get(): Promise<AwsSession> {
    const v = this.#value;
    if (v && (v.expiration == null || v.expiration - Date.now() > EARLY_MS)) return Promise.resolve(v);
    this.#pending ??= this.#fetch()
      .then((s) => {
        this.#value = s;
        return s;
      })
      .finally(() => {
        this.#pending = null;
      });
    return this.#pending;
  }

  /** Forgets the session, so the next request asks for a new one (AWS said it expired). */
  expire(): void {
    this.#value = null;
  }
}
