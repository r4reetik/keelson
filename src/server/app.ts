// HTTP API and the web app. Each route module registers its routes with the
// guards it needs (see router.ts), so access never depends on registration order.
// Every change also names the permission it needs (src/shared/roles.ts):
//   open       health, session, first admin, sign in/out, own password, single sign-on
//   authed     accounts, entities, settings, checks, triage, users, networks, known addresses, saved queries and dashboards
//   configured findings permalinks (needs a connected account)
//   scoped     what the pages read, exports and the search across the app (?scope=all | e:<id> | a:<id>)
//   sql        the SQL data (/api/data/*): scoped, but without a connected account, since the schema can be read before one

import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { AppContext, AppEnv } from "./env.ts";
import { routes } from "./router.ts";
import { onError } from "./errors.ts";
import { requireConfigured, requireSession, withScope } from "./middleware.ts";
import { securityHeaders } from "./security.ts";
import { serveWeb } from "./static.ts";
import { sessionRoutes } from "./routes/session.ts";
import { accountRoutes } from "./routes/accounts.ts";
import { entityRoutes } from "./routes/entities.ts";
import { settingsRoutes } from "./routes/settings.ts";
import { viewRoutes, findingRoutes } from "./routes/views.ts";
import { dataRoutes } from "./routes/data.ts";
import { savedRoutes } from "./routes/saved.ts";
import { exportRoutes } from "./routes/exports.ts";
import { userRoutes } from "./routes/users.ts";
import { networkRoutes } from "./routes/networks.ts";
import { addressRoutes } from "./routes/addresses.ts";
import { dependencyRoutes, sbomRoutes } from "./routes/dependencies.ts";
import { complianceRoutes } from "./routes/compliance.ts";
import { imageBuildRoutes, imageRoutes } from "./routes/images.ts";
import { searchRoutes } from "./routes/search.ts";
import { mapRoutes } from "./routes/map.ts";
import { reachRoutes } from "./routes/reach.ts";
import { finderRoutes } from "./routes/finder.ts";
import { attackPathRoutes, findingPathRoutes } from "./routes/attack-paths.ts";
import { passwordRefusal, ssoRoutes } from "./routes/sso.ts";
import { SingleSignOn } from "./sso.ts";

export type { AppContext } from "./env.ts";

/** Request bodies are small JSON: a cap stops a huge upload from exhausting memory before auth runs. */
const MAX_BODY = 1_000_000;
const MAX_LOGIN_BODY = 4096;
const tooLarge = (c: Context) => c.json({ error: "Request too large" }, 413);

export function createApp(ctx: AppContext) {
  const app = new Hono<AppEnv>();
  app.use("*", securityHeaders());
  for (const path of ["/api/login", "/api/setup"]) app.use(path, bodyLimit({ maxSize: MAX_LOGIN_BODY, onError: tooLarge }));
  app.use("/api/*", bodyLimit({ maxSize: MAX_BODY, onError: tooLarge }));
  app.use("*", ctx.auth.guard());
  app.onError(onError);

  const open = routes(app);
  const authed = open.with(requireSession(ctx.auth));
  const configured = authed.with(requireConfigured(ctx.repo));
  const scoped = configured.with(withScope(ctx.repo));
  // Scoped, without requireConfigured: the catalog and an empty store can be read before any account exists.
  const sql = authed.with(withScope(ctx.repo));
  ctx.auth.passwordRefusal = passwordRefusal(ctx.repo);

  sessionRoutes(open, ctx);
  ssoRoutes(open, ctx, new SingleSignOn(ctx.repo, ctx.vault, ctx.auth));
  accountRoutes(authed, ctx);
  entityRoutes(authed, ctx);
  settingsRoutes(authed, ctx);
  userRoutes(authed, ctx);
  networkRoutes(authed, ctx);
  addressRoutes(authed, ctx);
  savedRoutes(authed, ctx);
  findingRoutes(configured, ctx);
  reachRoutes(configured, ctx);
  findingPathRoutes(configured, ctx);
  dependencyRoutes(configured, ctx);
  imageBuildRoutes(configured, ctx);
  viewRoutes(scoped, ctx);
  exportRoutes(scoped, ctx);
  sbomRoutes(scoped, ctx);
  complianceRoutes(scoped, ctx);
  imageRoutes(scoped, ctx);
  searchRoutes(scoped, ctx);
  mapRoutes(scoped, ctx);
  finderRoutes(scoped, ctx);
  attackPathRoutes(scoped, ctx);
  dataRoutes(sql, ctx);

  app.all("/api/*", (c) => c.json({ error: "Not found" }, 404));
  app.get("*", (c) => serveWeb(c, ctx.webDir));
  return app;
}
