import type { Repo, Scope } from "../store/repo.ts";
import type { Scanner } from "../scanner.ts";
import type { TokenVault } from "../config.ts";
import type { Auth } from "./security.ts";
import type { UpdateChecker } from "../updates.ts";
import type { SessionUser } from "../shared/api.ts";
import type { DataPlane } from "../data/plane.ts";

export interface AppContext {
  repo: Repo;
  scanner: Scanner;
  auth: Auth;
  vault: TokenVault;
  webDir: string | null;
  version: string;
  /** Absent in tests and the mock dev server, which never check for updates. */
  updates?: UpdateChecker;
  /** The SQL data layer (src/data/plane.ts). Null or absent when it is turned off: its routes then answer that SQL is off. */
  data?: DataPlane | null;
}

/** Hono environment: `requireSession` sets `user`; `withScope` sets `scope` for scoped routes. */
export interface AppEnv {
  Variables: { scope: Scope; user: SessionUser };
}
