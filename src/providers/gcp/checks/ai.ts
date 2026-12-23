// Vertex AI: whether an endpoint that serves a model keeps a record of what it was
// asked and what it answered. Only endpoints with a model deployed are judged: an
// empty one answers nobody.

import { defineChecks } from "./define.ts";

export default defineChecks(
  {
    "GCV-001": {
      category: "Monitoring",
      severity: "low",
      docs: "https://cloud.google.com/vertex-ai/docs/predictions/online-prediction-logging",
      requires: ["vertexAi"],
      title: "Vertex AI endpoint keeps no log of its requests and answers",
      why: "Request-response logging is off, so nobody can look back at what the model was asked and what it answered. A wrong or harmful answer, misuse by a caller, or a model whose quality is drifting can't be investigated afterwards.",
      fix: "1. Turn on request-response logging for the endpoint, with a sampling rate and a BigQuery table to write to (predictRequestResponseLoggingConfig in the API). 2. The table holds what people sent to the model, so limit who can read it and set how long its rows are kept.",
    },
  },
  ({ inv, d }, report) => {
    for (const e of inv.aiEndpoints ?? []) {
      if (!e.serving) continue;
      report("GCV-001", {
        zone: e.region,
        resource: e.name ? `${e.name} (${e.id})` : e.id,
        pass: e.logging,
        detail: e.logging ? "" : "A model is deployed on it, and request-response logging is off",
        link: d.aiEndpoint(e.region, e.id),
      });
    }
  },
);
