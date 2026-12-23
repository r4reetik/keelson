// AI Gateway: who can send requests through a gateway, and whether a record of
// them is kept. Only a gateway's settings are read, never its logs, which hold
// prompts and answers.

import { defineChecks } from "./define.ts";

export default defineChecks(
  {
    "CAI-001": {
      category: "Platform",
      severity: "medium",
      docs: "https://developers.cloudflare.com/ai-gateway/configuration/authentication/",
      requires: ["aiGateways"],
      title: "AI Gateway accepts requests without authentication",
      why: "Anyone who learns the gateway's address can send requests through it without a Cloudflare token. That fills its logs, uses up its rate limits, and hides your own traffic among theirs.",
      fix: "1. Under AI → AI Gateway, open the gateway's Settings and create a token for it. 2. Send that token with every request your applications make, in the cf-aig-authorization header. 3. Turn on Authenticated Gateway. It can't be turned off again, and requests without a token are refused from then on.",
    },
    "CAI-002": {
      category: "Monitoring",
      severity: "low",
      docs: "https://developers.cloudflare.com/ai-gateway/observability/logging/",
      requires: ["aiGateways"],
      title: "AI Gateway keeps no logs of its requests",
      why: "Without logs there is no record of which prompts were sent, to which model, or what came back, so misuse, a leaked prompt or a sudden cost can't be looked into afterwards.",
      fix: "Under AI → AI Gateway, open the gateway's Settings and turn on Logs. Logs hold prompts and answers, so if they are off on purpose to keep personal data out, accept the risk with that reason.",
    },
  },
  ({ inv, d }, report) => {
    for (const g of inv.aiGateways || []) {
      const resource = `AI Gateway ${g.id}`;
      // A setting Cloudflare didn't return is unknown: not judged, never passed.
      if (g.authentication != null)
        report("CAI-001", {
          resource,
          pass: g.authentication,
          link: d.aiGateway,
          detail: g.authentication ? "" : `Gateway ${g.id} takes requests that carry no Cloudflare token.`,
        });
      // Cloudflare doesn't say whether a gateway that stores no logs still exports them, so one with Logpush on isn't judged.
      if (g.collectLogs != null && (g.collectLogs || g.logpush === false))
        report("CAI-002", {
          resource,
          pass: g.collectLogs,
          link: d.aiGateway,
          detail: g.collectLogs ? "" : `Gateway ${g.id} has logs turned off and doesn't export them with Logpush. A single request can still ask to be logged.`,
        });
    }
  },
);
