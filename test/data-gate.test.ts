// The gate in front of the query engines: how many run at once, each key's
// share of the slots and of the queue, exports one at a time per key, fair order across
// keys, the wait limit, requests that go away while waiting or running, and close().

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Busy, DataUnavailable } from "../src/data/errors.ts";
import { gateKeyOf, QueryGate } from "../src/data/gate.ts";
import { MSG } from "../src/shared/data/messages.ts";

/** The settings the data plane gives the gate for a number of slots (src/data/plane.ts). */
const options = (slots: number, waitMs = 30_000) => ({
  slots,
  queue: Math.max(16, 8 * slots),
  perKeyWaiting: 8,
  perKeyRunning: Math.max(1, slots - 1),
  waitMs,
});

/** Work that runs until released, recording when it started. */
function held(log: string[], name: string) {
  let release!: () => void;
  const done = new Promise<void>((r) => {
    release = r;
  });
  const work = async (signal: AbortSignal): Promise<string> => {
    log.push(name);
    await Promise.race([done, new Promise<void>((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }))]);
    return name;
  };
  return { work, release: () => release() };
}

const tick = () => new Promise((r) => setImmediate(r));
const never = new AbortController().signal;

describe("QueryGate", () => {
  test("with 4 slots one key runs at most 3 at once, and a second key starts at once beside them", async () => {
    const gate = new QueryGate(options(4));
    const log: string[] = [];
    const jobs = ["a1", "a2", "a3", "a4"].map((n) => held(log, n));
    const runs = jobs.map((j) => gate.run("u:1", "query", never, j.work));
    await tick();
    assert.deepEqual(log, ["a1", "a2", "a3"]);
    assert.deepEqual(gate.stats(), { running: 3, waiting: 1, refused: 0 });
    // The first key's three are runaways; another person still gets the fourth slot.
    const b = held(log, "b1");
    const run = gate.run("u:2", "query", never, b.work);
    await tick();
    assert.deepEqual(log, ["a1", "a2", "a3", "b1"]);
    b.release();
    assert.equal(await run, "b1");
    // The freed slot goes to the waiting job of the first key only when it is under its share: it isn't (3 running).
    await tick();
    assert.deepEqual(log, ["a1", "a2", "a3", "b1"]);
    jobs[0].release();
    await runs[0];
    await tick();
    assert.deepEqual(log, ["a1", "a2", "a3", "b1", "a4"]);
    for (const j of jobs) j.release();
    await Promise.all(runs);
    assert.deepEqual(gate.stats(), { running: 0, waiting: 0, refused: 0 });
  });

  test("one export runs per key; a second waits behind it, while the key's queries go on", async () => {
    const gate = new QueryGate(options(4));
    const log: string[] = [];
    const e1 = held(log, "e1");
    const e2 = held(log, "e2");
    const q1 = held(log, "q1");
    const r1 = gate.run("u:1", "export", never, e1.work);
    const r2 = gate.run("u:1", "export", never, e2.work);
    const r3 = gate.run("u:1", "query", never, q1.work);
    await tick();
    assert.deepEqual(log, ["e1", "q1"]);
    e1.release();
    await r1;
    await tick();
    assert.deepEqual(log, ["e1", "q1", "e2"]);
    e2.release();
    q1.release();
    await Promise.all([r2, r3]);
  });

  test("the queue holds max(16, 8 × slots) in all and 8 per key", async () => {
    const gate = new QueryGate(options(2));
    const log: string[] = [];
    const jobs: ReturnType<typeof held>[] = [];
    const runs: Promise<unknown>[] = [];
    const add = (key: string) => {
      const j = held(log, `${key}#${jobs.length}`);
      jobs.push(j);
      const run = gate.run(key, "query", never, j.work);
      runs.push(run.catch((e) => e));
      return run;
    };
    // Slot 1 for u:1 (its share is 1 of 2), slot 2 for u:2.
    add("u:1");
    add("u:2");
    await tick();
    // Eight more of u:1 wait; the ninth is refused.
    for (let i = 0; i < 8; i++) add("u:1");
    await tick();
    await assert.rejects(add("u:1"), (e) => e instanceof Busy && e.message === MSG.busy && e.retryAfter === 5);
    // Others fill the rest of the 16 places.
    for (let i = 0; i < 8; i++) add(`u:${10 + i}`);
    await tick();
    assert.equal(gate.stats().waiting, 16);
    await assert.rejects(add("u:99"), Busy);
    assert.equal(gate.stats().refused, 2);
    for (const j of jobs) j.release();
    // Release every job as it starts, until all have run.
    while (gate.stats().running || gate.stats().waiting) {
      for (const j of jobs) j.release();
      await tick();
    }
    await Promise.all(runs);
  });

  test("a freed slot goes to the key running the fewest, then to the one that waited longest", async () => {
    const gate = new QueryGate({ slots: 3, queue: 24, perKeyWaiting: 8, perKeyRunning: 2, waitMs: 30_000 });
    const log: string[] = [];
    const a1 = held(log, "a1");
    const a2 = held(log, "a2");
    const c1 = held(log, "c1");
    const runs = [gate.run("a", "query", never, a1.work), gate.run("a", "query", never, a2.work), gate.run("c", "query", never, c1.work)];
    await tick();
    assert.deepEqual(log, ["a1", "a2", "c1"]);
    // All slots are taken. Waiting: c (one running), then b (none running), then d (none running).
    const c2 = held(log, "c2");
    const b1 = held(log, "b1");
    const d1 = held(log, "d1");
    runs.push(gate.run("c", "query", never, c2.work), gate.run("b", "query", never, b1.work), gate.run("d", "query", never, d1.work));
    await tick();
    // a1 ends: b and d run none, c runs one; b waited longer than d.
    a1.release();
    await tick();
    await tick();
    assert.deepEqual(log.slice(3), ["b1"]);
    a2.release();
    await tick();
    await tick();
    assert.deepEqual(log.slice(3), ["b1", "d1"]);
    c1.release();
    await tick();
    await tick();
    assert.deepEqual(log.slice(3), ["b1", "d1", "c2"]);
    for (const j of [b1, c2, d1]) j.release();
    await Promise.all(runs);
  });

  test("a wait longer than waitMs is refused as busy", async () => {
    const gate = new QueryGate(options(1, 50));
    const log: string[] = [];
    const first = held(log, "first");
    const run = gate.run("u:1", "query", never, first.work);
    const started = Date.now();
    await assert.rejects(
      gate.run("u:2", "query", never, async () => "late"),
      (e) => e instanceof Busy && e.message === MSG.busy,
    );
    assert.ok(Date.now() - started >= 40);
    assert.equal(gate.stats().refused, 1);
    assert.equal(gate.stats().waiting, 0);
    first.release();
    await run;
  });

  test("a request that goes away frees its place in the queue, and stops its work when running", async () => {
    const gate = new QueryGate(options(1));
    const log: string[] = [];
    const first = held(log, "first");
    const running = new AbortController();
    const run = gate.run("u:1", "query", running.signal, first.work);
    const waiting = new AbortController();
    const queued = gate.run("u:2", "query", waiting.signal, async () => "never");
    await tick();
    assert.equal(gate.stats().waiting, 1);
    waiting.abort(new Error("gone"));
    await assert.rejects(queued, /gone/);
    assert.equal(gate.stats().waiting, 0);
    // The running request goes away: its work sees the signal, and the slot frees.
    running.abort(new Error("left"));
    await assert.rejects(run, /left/);
    assert.equal(gate.stats().running, 0);
    // A signal that has already fired never takes a slot.
    const gone = new AbortController();
    gone.abort(new Error("already"));
    await assert.rejects(
      gate.run("u:3", "query", gone.signal, async () => "x"),
      /already/,
    );
    assert.equal(await gate.run("u:3", "query", never, async () => "next"), "next");
  });

  test("close() fails the waiting and every later call with DataUnavailable", async () => {
    const gate = new QueryGate(options(1));
    const log: string[] = [];
    const first = held(log, "first");
    const run = gate.run("u:1", "query", never, first.work);
    const queued = gate.run("u:2", "query", never, async () => "x");
    await tick();
    gate.close();
    await assert.rejects(queued, (e) => e instanceof DataUnavailable && e.message === MSG.stopping);
    await assert.rejects(
      gate.run("u:3", "query", never, async () => "y"),
      (e) => e instanceof DataUnavailable && e.message === MSG.stopping,
    );
    // Running work is the engine's to stop; it finishes here.
    first.release();
    assert.equal(await run, "first");
  });

  test("work runs with its key in its async context, and a failure frees the slot", async () => {
    const gate = new QueryGate(options(1));
    assert.equal(gateKeyOf(), null);
    assert.equal(await gate.run("u:7", "query", never, async () => gateKeyOf()), "u:7");
    await assert.rejects(
      gate.run("u:7", "query", never, async () => {
        throw new Error("boom");
      }),
      /boom/,
    );
    assert.deepEqual(gate.stats(), { running: 0, waiting: 0, refused: 0 });
  });
});
