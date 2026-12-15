// The one CSV cell every export writes (src/shared/csv.ts): a value a spreadsheet would run as a formula is made inert,
// and a number is left a number, as the SQL data layer's engines hand it over (SQLite's String(v), PostgreSQL's text).
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, test } from "node:test";
import { csvCell } from "../src/shared/csv.ts";

/** Imported by address, so the server's typecheck (which has no DOM) leaves the web app's files alone. */
const web: any = await import(new URL("../web/src/lib/csv.ts", import.meta.url).href);

describe("csvCell", () => {
  test("a formula is made inert", () => {
    for (const s of ["=1+1", "+1", "@SUM(A1)", "-1+2", "-A1", "-", "-1-1", "\tx", "\rx", "-Infinity", "-1e5+1"]) {
      assert.equal(csvCell(s), `"'${s}"`, s);
    }
    assert.equal(csvCell('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`);
  });

  test("a negative number stays a number, however an engine wrote it", () => {
    // SQLite: numbers and bigints through String(); PostgreSQL: int8, float8 and numeric as the wire's text.
    for (const v of [String(-5), String(-2.5), String(-3n), String(-1e21), String(-1e-7), "-2.50", "-0", "-.5", "-1E+05"]) {
      assert.equal(csvCell(v), `"${v}"`, v);
    }
    assert.equal(csvCell(-5), `"-5"`);
  });

  test("other values are quoted as they are", () => {
    assert.equal(csvCell(null), `""`);
    assert.equal(csvCell(undefined), `""`);
    assert.equal(csvCell(42), `"42"`);
    assert.equal(csvCell('say "hi"'), `"say ""hi"""`);
  });
});

describe("a CSV the browser makes", () => {
  test("writes each cell as the server's exports do, so a negative number stays a number", () => {
    // The SQL page's picked rows reach it as raw text (rawText), other lists as numbers.
    const rows = [
      ["delta", "x", "f"],
      ["-3", "-2.5", "=1+1"],
      [-3, -2.5, "-A1"],
    ];
    assert.equal(web.csvFile(rows), `\ufeff${rows.map((r) => r.map(csvCell).join(",")).join("\r\n")}`);
    assert.equal(web.csvFile([[-3, "-2.5"]]), `\ufeff"-3","-2.5"`);
    assert.equal(web.csvFile([["-A1", "@x"]]), `\ufeff"'-A1","'@x"`);
  });
});

/** Every TypeScript file of the web app. */
function webSources(dir = "web/src"): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? webSources(join(dir, e.name)) : /\.tsx?$/.test(e.name) ? [join(dir, e.name)] : [],
  );
}

describe("CSVs made in the browser", () => {
  test("go through csvFile, with no cell rule of their own", () => {
    // A page's own rule drifted from the server's once: it put an apostrophe before every negative number.
    const selection = readFileSync("web/src/components/selection.tsx", "utf8");
    assert.ok(/csvFile\(rows\)/.test(selection), "downloadCsv writes its file with csvFile");
    const own = webSources().filter((file) => !file.endsWith(join("lib", "csv.ts")) && /\[=\+\\-@/.test(readFileSync(file, "utf8")));
    assert.deepEqual(own, [], "a web file makes CSV cells inert itself; use csvFile from web/src/lib/csv.ts");
  });
});
