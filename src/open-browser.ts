// Opens Keelson in the browser when it runs from a clone on this machine. The opener (open, xdg-open, start) and the
// browser it starts get the environment without Keelson's own settings: KEELSON_POSTGRES_URL carries the data store
// owner's password, which no process Keelson starts may hold (SECURITY.md), and the browser needs none of them.

import { spawn as nodeSpawn } from "node:child_process";

/** The environment for the opener: everything but `KEELSON_*`. */
export function openerEnv(vars: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(vars).filter(([name]) => !name.toUpperCase().startsWith("KEELSON_")));
}

export function openBrowser(url: string, spawn: typeof nodeSpawn = nodeSpawn, platform: NodeJS.Platform = process.platform): void {
  const [cmd, argv] = platform === "darwin" ? ["open", [url]] : platform === "win32" ? ["cmd", ["/c", "start", "", url]] : ["xdg-open", [url]];
  try {
    spawn(cmd, argv as string[], { stdio: "ignore", detached: true, env: openerEnv() })
      .on("error", () => {})
      .unref();
  } catch {
    /* no browser available */
  }
}
