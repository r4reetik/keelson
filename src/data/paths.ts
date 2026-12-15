// Where the data layer's child processes start: the writer, a SQLite query process,
// and the watchdog thread they both run. Found from this module's own location, so they
// work from a clone and from the image alike.

import { fileURLToPath } from "node:url";

// Development runs src/*.ts directly (type stripping); the image runs dist/*.js. A module's own extension says which.
const EXT = import.meta.url.endsWith(".ts") ? ".ts" : ".js";
const here = (rel: string): string => fileURLToPath(new URL(`${rel}${EXT}`, import.meta.url));

export const WRITER_ENTRY = here("./writer/main");
export const QUERY_ENTRY = here("./sqlite/query-main");
export const WATCHDOG_ENTRY = here("./child/watchdog-thread");
