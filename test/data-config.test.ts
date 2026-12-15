// The SQL data layer's configuration and resource budget: every KEELSON_* variable
// at its bounds and just outside them, with the sentence each problem says; the budget for
// machines of 1 to 64 GB with 2 to 16 CPUs and under a container's limit; and the
// PostgreSQL URL's options as dataConfig reads them through parsePgUrl. A problem
// never stops the configuration from being usable: the refused value counts as not set.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { type Machine, resourceBudget, thisMachine } from "../src/data/budget.ts";
import { dataConfig, defaultRolePrefix } from "../src/data/config.ts";
import { describePg, parsePgUrl } from "../src/data/postgres/url.ts";
import { ensureStoreDir, removeUnnamed } from "../src/data/sqlite/store.ts";

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;
const DATA = "/srv/keelson-data";

const config = (vars: NodeJS.ProcessEnv) => dataConfig(vars, DATA);

describe("dataConfig: defaults", () => {
  test("with nothing set, SQLite in the data folder with the documented limits", () => {
    const { config: c, problems } = config({});
    assert.deepEqual(problems, []);
    assert.equal(c.backend, "sqlite");
    assert.equal(c.storeDir, join(DATA, "datastore"));
    assert.equal(c.owner, null);
    assert.equal(c.rolePrefix, null);
    assert.equal(c.unlogged, true);
    assert.equal(c.timeoutMs, 30_000);
    assert.equal(c.exportTimeoutMs, 60_000);
    assert.equal(c.rows, 10_000);
    assert.equal(c.resultBytes, 16 * MIB);
    assert.equal(c.exportRows, 200_000);
    assert.equal(c.exportBytes, 256 * MIB);
    assert.equal(c.connections, 4);
    assert.equal(c.tempQuotaBytes, 2048 * MIB);
    assert.equal(c.diskFloorBytes, 512 * MIB);
    assert.deepEqual(c.budget, resourceBudget({}).budget);
  });

  test("without a data folder the store has no folder of its own (the plane uses its temporary folder)", () => {
    assert.equal(dataConfig({}, null).config.storeDir, null);
  });

  test("KEELSON_DATA_STORE_DIR names the folder that holds the store's own datastore folder, made absolute", () => {
    assert.equal(config({ KEELSON_DATA_STORE_DIR: "/mnt/fast/keelson" }).config.storeDir, "/mnt/fast/keelson/datastore");
    assert.equal(config({ KEELSON_DATA_STORE_DIR: "store" }).config.storeDir, join(resolve("store"), "datastore"));
    assert.equal(dataConfig({ KEELSON_DATA_STORE_DIR: "/mnt/x" }, null).config.storeDir, "/mnt/x/datastore");
  });

  test("the folder KEELSON_DATA_STORE_DIR names keeps its mode, its files and no CACHEDIR.TAG", () => {
    // Keelson takes over the store's folder: 0700, a CACHEDIR.TAG that backups skip, old store-*.db deleted. The folder
    // named may be a disk's mount point shared with other files, so all of that happens only in a folder of its own.
    const named = mkdtempSync(join(tmpdir(), "keelson-store-named-"));
    try {
      chmodSync(named, 0o755);
      writeFileSync(join(named, "store-1.db"), "someone else's");
      writeFileSync(join(named, "notes.txt"), "kept");
      const dir = config({ KEELSON_DATA_STORE_DIR: named }).config.storeDir;
      assert.ok(dir);
      ensureStoreDir(dir);
      removeUnnamed(dir, null);
      assert.equal(statSync(named).mode & 0o777, 0o755);
      assert.equal(existsSync(join(named, "CACHEDIR.TAG")), false);
      assert.equal(existsSync(join(named, "store-1.db")), true);
      assert.equal(existsSync(join(named, "notes.txt")), true);
      assert.equal(statSync(dir).mode & 0o777, 0o700);
      assert.equal(existsSync(join(dir, "CACHEDIR.TAG")), true);
    } finally {
      rmSync(named, { recursive: true, force: true });
    }
  });

  test("an export gets twice the query's time, at most 300 s", () => {
    assert.equal(config({ KEELSON_QUERY_TIMEOUT: "1" }).config.exportTimeoutMs, 2000);
    assert.equal(config({ KEELSON_QUERY_TIMEOUT: "150" }).config.exportTimeoutMs, 300_000);
    assert.equal(config({ KEELSON_QUERY_TIMEOUT: "151" }).config.exportTimeoutMs, 300_000);
    assert.equal(config({ KEELSON_QUERY_TIMEOUT: "300" }).config.exportTimeoutMs, 300_000);
  });
});

describe("dataConfig: the backend", () => {
  for (const name of ["sqlite", "postgres", "off"] as const) {
    test(`KEELSON_DATA_BACKEND=${name}`, () => {
      const vars: NodeJS.ProcessEnv = { KEELSON_DATA_BACKEND: name };
      if (name === "postgres") vars.KEELSON_POSTGRES_URL = "postgres://owner@localhost/keelson";
      const { config: c, problems } = config(vars);
      assert.equal(c.backend, name);
      assert.deepEqual(problems, []);
    });
  }

  test("any case and spaces are accepted", () => {
    assert.equal(config({ KEELSON_DATA_BACKEND: " OFF " }).config.backend, "off");
  });

  test("an unknown backend is a problem, and the plane stays SQLite so admins can see it", () => {
    const { config: c, problems } = config({ KEELSON_DATA_BACKEND: "mysql" });
    assert.equal(c.backend, "sqlite");
    assert.deepEqual(problems, ["KEELSON_DATA_BACKEND must be sqlite, postgres or off."]);
  });
});

/** A whole-number variable: its bounds are accepted, one past each is a problem with this sentence, and the default stays. */
const NUMBERS: { name: string; min: number; max: number; sentence: string; read: (c: ReturnType<typeof config>["config"]) => number; scale: number }[] = [
  {
    name: "QUERY_TIMEOUT",
    min: 1,
    max: 300,
    sentence: "KEELSON_QUERY_TIMEOUT must be a whole number of seconds from 1 to 300.",
    read: (c) => c.timeoutMs,
    scale: 1000,
  },
  {
    name: "QUERY_ROWS",
    min: 100,
    max: 50_000,
    sentence: "KEELSON_QUERY_ROWS must be a whole number of rows from 100 to 50,000.",
    read: (c) => c.rows,
    scale: 1,
  },
  {
    name: "QUERY_RESULT_MB",
    min: 1,
    max: 64,
    sentence: "KEELSON_QUERY_RESULT_MB must be a whole number of MB from 1 to 64.",
    read: (c) => c.resultBytes,
    scale: MIB,
  },
  {
    name: "QUERY_EXPORT_ROWS",
    min: 1000,
    max: 2_000_000,
    sentence: "KEELSON_QUERY_EXPORT_ROWS must be a whole number of rows from 1,000 to 2,000,000.",
    read: (c) => c.exportRows,
    scale: 1,
  },
  {
    name: "QUERY_CONNECTIONS",
    min: 1,
    max: 32,
    sentence: "KEELSON_QUERY_CONNECTIONS must be a whole number from 1 to 32.",
    read: (c) => c.connections,
    scale: 1,
  },
  {
    name: "QUERY_TEMP_MB",
    min: 256,
    max: 65_536,
    sentence: "KEELSON_QUERY_TEMP_MB must be a whole number of MB from 256 to 65,536.",
    read: (c) => c.tempQuotaBytes,
    scale: MIB,
  },
  {
    name: "QUERY_PROCESSES",
    min: 1,
    max: 16,
    sentence: "KEELSON_QUERY_PROCESSES must be a whole number from 1 to 16.",
    read: (c) => c.budget.queryProcesses,
    scale: 1,
  },
  {
    name: "QUERY_MEMORY",
    min: 128,
    max: 8192,
    sentence: "KEELSON_QUERY_MEMORY must be a whole number of MB from 128 to 8,192.",
    read: (c) => c.budget.queryMemoryMb,
    scale: 1,
  },
  {
    name: "DATA_WRITER_MEMORY",
    min: 256,
    max: 16_384,
    sentence: "KEELSON_DATA_WRITER_MEMORY must be a whole number of MB from 256 to 16,384.",
    read: (c) => c.budget.writerMemoryMb,
    scale: 1,
  },
];

describe("dataConfig: whole numbers", () => {
  for (const v of NUMBERS) {
    test(`KEELSON_${v.name} from ${v.min} to ${v.max}`, () => {
      const fallback = v.read(config({}).config);
      for (const ok of [v.min, v.max]) {
        const { config: c, problems } = config({ [`KEELSON_${v.name}`]: String(ok) });
        assert.deepEqual(problems, [], `${ok} is accepted`);
        assert.equal(v.read(c), ok * v.scale);
      }
      for (const bad of [String(v.min - 1), String(v.max + 1), "ten", "1.5", "-3", "1e3", "0x10"]) {
        const { config: c, problems } = config({ [`KEELSON_${v.name}`]: bad });
        assert.deepEqual(problems, [v.sentence], `${bad} is refused`);
        assert.equal(v.read(c), fallback, `${bad} leaves the default`);
      }
    });
  }

  test("each refused variable is its own problem, in the order they are read", () => {
    const { problems } = config({ KEELSON_QUERY_TIMEOUT: "0", KEELSON_QUERY_ROWS: "99", KEELSON_QUERY_MEMORY: "100" });
    assert.deepEqual(problems, [
      "KEELSON_QUERY_TIMEOUT must be a whole number of seconds from 1 to 300.",
      "KEELSON_QUERY_ROWS must be a whole number of rows from 100 to 50,000.",
      "KEELSON_QUERY_MEMORY must be a whole number of MB from 128 to 8,192.",
    ]);
  });

  test("spaces around a number are fine; an empty variable counts as not set", () => {
    assert.deepEqual(config({ KEELSON_QUERY_ROWS: " 500 " }).problems, []);
    assert.equal(config({ KEELSON_QUERY_ROWS: " 500 " }).config.rows, 500);
    assert.deepEqual(config({ KEELSON_QUERY_ROWS: "" }).problems, []);
  });
});

describe("dataConfig: PostgreSQL", () => {
  const pg = (vars: NodeJS.ProcessEnv) => config({ KEELSON_DATA_BACKEND: "postgres", ...vars });

  test("the URL is required", () => {
    const { config: c, problems } = pg({});
    assert.deepEqual(problems, ["KEELSON_POSTGRES_URL must be set to the PostgreSQL connection URL when KEELSON_DATA_BACKEND is postgres."]);
    assert.equal(c.owner, null);
    assert.equal(c.rolePrefix, null);
  });

  test("the owner, the default role prefix and unlogged tables", () => {
    const { config: c, problems } = pg({ KEELSON_POSTGRES_URL: "postgres://keelson_owner:s3cret@db.internal:6543/Keelson-Prod" });
    assert.deepEqual(problems, []);
    assert.equal(c.owner?.host, "db.internal");
    assert.equal(c.owner?.port, 6543);
    assert.equal(c.owner?.user, "keelson_owner");
    assert.equal(c.owner?.password, "s3cret");
    assert.equal(c.owner?.database, "Keelson-Prod");
    assert.equal(c.rolePrefix, "keelson_keelson_prod");
    assert.equal(c.unlogged, true);
  });

  test("the default role prefix keeps only lowercase letters, digits and _, at most 40 characters", () => {
    assert.equal(defaultRolePrefix("Data.Store 1"), "keelson_data_store_1");
    assert.equal(defaultRolePrefix("x".repeat(60)), `keelson_${"x".repeat(32)}`);
    assert.equal(defaultRolePrefix("x".repeat(60)).length, 40);
  });

  test("KEELSON_POSTGRES_ROLE_PREFIX: lowercase letters, digits and _, starting with a letter, at most 40 characters", () => {
    const url = { KEELSON_POSTGRES_URL: "postgres://owner@localhost/keelson" };
    assert.equal(pg({ ...url, KEELSON_POSTGRES_ROLE_PREFIX: "k" }).config.rolePrefix, "k");
    assert.equal(pg({ ...url, KEELSON_POSTGRES_ROLE_PREFIX: `a${"b".repeat(39)}` }).config.rolePrefix, `a${"b".repeat(39)}`);
    const sentence = "KEELSON_POSTGRES_ROLE_PREFIX must be lowercase letters, digits and _, start with a letter, and be at most 40 characters.";
    for (const bad of [`a${"b".repeat(40)}`, "1keelson", "_keelson", "Keelson", "kee-lson", "kee lson"]) {
      const { config: c, problems } = pg({ ...url, KEELSON_POSTGRES_ROLE_PREFIX: bad });
      assert.deepEqual(problems, [sentence], bad);
      assert.equal(c.rolePrefix, "keelson_keelson", "the default stands in");
    }
  });

  test("KEELSON_POSTGRES_UNLOGGED is true or false", () => {
    const url = { KEELSON_POSTGRES_URL: "postgres://owner@localhost/keelson" };
    assert.equal(pg({ ...url, KEELSON_POSTGRES_UNLOGGED: "false" }).config.unlogged, false);
    assert.equal(pg({ ...url, KEELSON_POSTGRES_UNLOGGED: "TRUE" }).config.unlogged, true);
    const { config: c, problems } = pg({ ...url, KEELSON_POSTGRES_UNLOGGED: "no" });
    assert.deepEqual(problems, ["KEELSON_POSTGRES_UNLOGGED must be true or false."]);
    assert.equal(c.unlogged, true);
  });

  test("PostgreSQL's variables are ignored for SQLite, so a leftover one can't fail it", () => {
    const { config: c, problems } = config({ KEELSON_POSTGRES_URL: "mysql://nope", KEELSON_POSTGRES_ROLE_PREFIX: "BAD", KEELSON_POSTGRES_UNLOGGED: "maybe" });
    assert.deepEqual(problems, []);
    assert.equal(c.owner, null);
  });

  test("a password file is read, its trailing line breaks dropped; a password in both places is a problem", () => {
    const dir = mkdtempSync(join(tmpdir(), "keelson-config-"));
    try {
      const file = join(dir, "password");
      writeFileSync(file, "from-a-file\n\n");
      const read = pg({ KEELSON_POSTGRES_URL: "postgres://owner@localhost/keelson", KEELSON_POSTGRES_PASSWORD_FILE: file });
      assert.deepEqual(read.problems, []);
      assert.equal(read.config.owner?.password, "from-a-file");
      const both = pg({ KEELSON_POSTGRES_URL: "postgres://owner:inline@localhost/keelson", KEELSON_POSTGRES_PASSWORD_FILE: file });
      assert.deepEqual(both.problems, ["Give the PostgreSQL password in KEELSON_POSTGRES_URL or in KEELSON_POSTGRES_PASSWORD_FILE, not both."]);
      assert.equal(both.config.owner, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a URL problem never quotes the password", () => {
    const { problems } = pg({ KEELSON_POSTGRES_URL: "postgres://owner:hunter2-secret@db.internal/keelson?target_session_attrs=any" });
    assert.equal(problems.length, 1);
    assert.equal(problems[0], "Keelson doesn't support the PostgreSQL URL option target_session_attrs.");
    assert.ok(!problems.join(" ").includes("hunter2"));
  });
});

describe("the PostgreSQL URL's options, as dataConfig reads them", () => {
  const owner = (url: string) => {
    const { config: c, problems } = config({ KEELSON_DATA_BACKEND: "postgres", KEELSON_POSTGRES_URL: url });
    return { owner: c.owner, problems };
  };

  test("sslmode: verify-full by default, disable on this machine and on a socket", () => {
    assert.equal(owner("postgres://u@db.example/k").owner?.sslmode, "verify-full");
    for (const host of ["localhost", "127.0.0.1", "[::1]"]) assert.equal(owner(`postgres://u@${host}/k`).owner?.sslmode, "disable", host);
    const socket = owner("postgres://u@/k?host=/var/run/postgresql").owner;
    assert.equal(socket?.host, null);
    assert.equal(socket?.socketDir, "/var/run/postgresql");
    assert.equal(socket?.sslmode, "disable");
    for (const mode of ["disable", "require", "verify-full"] as const) assert.equal(owner(`postgres://u@db.example/k?sslmode=${mode}`).owner?.sslmode, mode);
    assert.deepEqual(owner("postgres://u@db.example/k?sslmode=tls").problems, ["sslmode must be disable, require, verify-ca or verify-full."]);
    // libpq's prefer and allow fall back to plain text without saying so.
    assert.match(owner("postgres://u@db.example/k?sslmode=prefer").problems.join(""), /^sslmode=prefer isn't supported/);
  });

  test("channel_binding follows sslmode", () => {
    assert.equal(owner("postgres://u@db.example/k?sslmode=require").owner?.channelBinding, "require");
    assert.equal(owner("postgres://u@db.example/k").owner?.channelBinding, "prefer");
    assert.equal(owner("postgres://u@localhost/k").owner?.channelBinding, "disable");
    assert.deepEqual(owner("postgres://u@localhost/k?channel_binding=require").problems, [
      "channel_binding=require needs TLS. Set sslmode to verify-full, verify-ca or require.",
    ]);
  });

  test("verify-ca needs its own authority", () => {
    assert.deepEqual(owner("postgres://u@db.example/k?sslmode=verify-ca").problems, [
      "sslmode=verify-ca needs sslrootcert: the file of the authority that signed the server's certificate.",
    ]);
    assert.equal(owner("postgres://u@db.example/k?sslmode=verify-ca&sslrootcert=/etc/ca.pem").owner?.sslrootcert, "/etc/ca.pem");
  });

  test("connect_timeout from 1 to 120 seconds", () => {
    assert.equal(owner("postgres://u@db.example/k").owner?.connectTimeoutMs, 10_000);
    assert.equal(owner("postgres://u@db.example/k?connect_timeout=1").owner?.connectTimeoutMs, 1000);
    assert.equal(owner("postgres://u@db.example/k?connect_timeout=120").owner?.connectTimeoutMs, 120_000);
    for (const bad of ["0", "121"])
      assert.deepEqual(owner(`postgres://u@db.example/k?connect_timeout=${bad}`).problems, [
        "connect_timeout must be a whole number of seconds from 1 to 120.",
      ]);
  });

  test("postgresql:// works too, and describePg never shows the password", () => {
    const parsed = parsePgUrl("postgresql://keelson_owner:pw@db.internal/keelson", null);
    assert.ok("config" in parsed);
    assert.equal(describePg(parsed.config), "postgres://keelson_owner@db.internal:5432/keelson (TLS verify-full)");
  });
});

describe("resourceBudget", () => {
  const machine = (gb: number, cpus: number, constrainedGb = 0): Machine => ({ totalBytes: gb * GIB, constrainedBytes: constrainedGb * GIB, cpus });
  const budget = (m: Machine, vars: NodeJS.ProcessEnv = {}) => resourceBudget(vars, m).budget;

  // totalMb, writer, query memory, processes for 2, 4 and 16 CPUs, lazy
  const CASES: { gb: number; writer: number; query: number; processes: [number, number, number]; lazy: boolean }[] = [
    // 1 GB: 30% of the memory is less than the writer, so one process however many CPUs.
    { gb: 1, writer: 512, query: 256, processes: [1, 1, 1], lazy: true },
    // 4 GB: (1228.8 - 1024) / 512 rounds down to 0, so still one.
    { gb: 4, writer: 1024, query: 512, processes: [1, 1, 1], lazy: true },
    // 16 GB: the memory allows 5; a quarter of the CPUs decides, at most 4.
    { gb: 16, writer: 2048, query: 512, processes: [1, 1, 4], lazy: false },
    { gb: 64, writer: 2048, query: 512, processes: [1, 1, 4], lazy: false },
  ];
  for (const c of CASES) {
    test(`${c.gb} GB with 2, 4 and 16 CPUs`, () => {
      [2, 4, 16].forEach((cpus, i) => {
        assert.deepEqual(budget(machine(c.gb, cpus)), {
          totalMb: c.gb * 1024,
          writerMemoryMb: c.writer,
          queryMemoryMb: c.query,
          queryProcesses: c.processes[i],
          lazy: c.lazy,
        });
      });
    });
  }

  test("a container's limit below the machine's memory is what counts", () => {
    assert.deepEqual(budget(machine(64, 16, 2)), { totalMb: 2048, writerMemoryMb: 512, queryMemoryMb: 256, queryProcesses: 1, lazy: true });
    // A limit at or above the machine's memory, or none, leaves the machine's.
    assert.equal(budget(machine(8, 4, 8)).totalMb, 8192);
    assert.equal(budget(machine(8, 4, 128)).totalMb, 8192);
    assert.equal(budget(machine(8, 4, 0)).totalMb, 8192);
  });

  test("the variables override the budget, and the processes are worked out from what they set", () => {
    const b = budget(machine(16, 16), { KEELSON_DATA_WRITER_MEMORY: "4096", KEELSON_QUERY_MEMORY: "128" });
    assert.equal(b.writerMemoryMb, 4096);
    assert.equal(b.queryMemoryMb, 128);
    // (0.3 × 16384 - 4096) / 128 = 6.4, capped at 4.
    assert.equal(b.queryProcesses, 4);
    assert.equal(budget(machine(16, 16), { KEELSON_QUERY_PROCESSES: "16" }).queryProcesses, 16);
    assert.equal(budget(machine(1, 1), { KEELSON_QUERY_PROCESSES: "3" }).queryProcesses, 3);
  });

  test("this machine's budget is within the documented bounds", () => {
    const b = budget(thisMachine());
    assert.ok(b.totalMb > 0);
    assert.ok(b.writerMemoryMb >= 512 && b.writerMemoryMb <= 2048);
    assert.ok(b.queryMemoryMb === 256 || b.queryMemoryMb === 512);
    assert.ok(b.queryProcesses >= 1 && b.queryProcesses <= 4);
    assert.equal(b.lazy, b.totalMb < 16_384);
  });
});
