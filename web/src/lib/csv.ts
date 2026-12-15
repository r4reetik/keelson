// The text of a CSV file the browser makes from rows a page already holds (a selection,
// a full list, a query's picked rows). Each cell goes through src/shared/csv.ts, the rule
// the server's and the SQL data store's exports follow, so a file downloaded from the
// browser reads in a spreadsheet as the server's download of the same rows does: a
// formula made inert, a negative number left a number. Plain, so the tests run it in Node.

import { csvCell } from "../../../src/shared/csv.ts";

/** A byte order mark (so spreadsheets read UTF-8), then one line per row, CRLF between them. */
export function csvFile(rows: unknown[][]): string {
  return `﻿${rows.map((r) => r.map(csvCell).join(",")).join("\r\n")}`;
}
