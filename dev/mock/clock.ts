// The clock the mocks date the data they serve by: when a token was last used, a key
// made, a certificate expires, an image built. Seeding fixes it at one instant of the
// process, taken before any scan (resetMocks in ./seed.ts), so each such date is a
// whole number of days from that instant, and every scan counts the same days from it
// however long the mock took to answer. Two apps seeded in one process then get the
// same rows. Until a seeding fixes it, it is the real clock, as it always was
// for the tests that install the mocks themselves. On the mock server, which can run
// for days, the dates stay where its seeding put them, as real data's would: a day
// later, the token was last used a day longer ago.
//
// Times a protocol checks never read it, so they keep the real clock: when a token,
// a session or a registry login expires, a JWT's or signed request's time, a
// certificate's validity, and scanners' databases.

/**
 * A minute before this module was loaded: every scan of the process starts after it, never in the same millisecond, so
 * a count of whole days comes out the same in every scan whether a check rounds it down or up.
 */
export const MOCK_INSTANT = Date.now() - 60_000;

/** `at`: the epoch milliseconds the mocks date their data from, or null for the real clock. */
export const mockClock = { at: null as number | null };

/** Now, for a date a mock serves as data. */
export const mockNow = (): number => mockClock.at ?? Date.now();
