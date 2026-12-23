// ISO/IEC 42001:2023: the 38 controls of its Annex A (A.2.2 to A.10.4), for
// organizations that build, provide or use AI. Nearly all of them are about
// governance, so only the few that a cloud's own settings can speak to name
// checks: whether AI services are logged, guarded and closed to strangers.
// Titles are short names in Keelson's words; the notes are never the standard's text.

import type { ControlDef, Framework } from "./types.ts";

const G = {
  2: "A.2 Policies related to AI",
  3: "A.3 Internal organization",
  4: "A.4 Resources for AI systems",
  5: "A.5 Assessing impacts of AI systems",
  6: "A.6 AI system life cycle",
  7: "A.7 Data for AI systems",
  8: "A.8 Information for interested parties",
  9: "A.9 Use of AI systems",
  10: "A.10 Third-party and customer relationships",
} as const;

/** A control no configuration can show: what it's about, and what to show for it. */
const outside = (id: string, group: string, title: string, note: string, evidence: string): ControlDef => ({ id, group, title, note, evidence });

const controls: ControlDef[] = [
  outside("A.2.2", G[2], "AI policy", "A written policy for building or using AI.", "The approved AI policy, and how people were told about it."),
  outside(
    "A.2.3",
    G[2],
    "Alignment with other policies",
    "How the AI policy fits with those for security, privacy, safety and quality.",
    "A list of the other policies that AI affects, and what was changed in them.",
  ),
  outside(
    "A.2.4",
    G[2],
    "Review of the AI policy",
    "Keeping the AI policy current.",
    "The review schedule, and records of the last review and who approved it.",
  ),

  outside(
    "A.3.2",
    G[3],
    "AI roles and responsibilities",
    "Who answers for what in AI work.",
    "Named owners for each AI system and for AI risk, security and oversight.",
  ),
  outside(
    "A.3.3",
    G[3],
    "Reporting of concerns",
    "A way for people to raise worries about an AI system without fear of reprisal.",
    "The reporting channel, how it protects people who use it, and how reports are handled.",
  ),

  outside(
    "A.4.2",
    G[4],
    "Resource documentation",
    "A record of what each AI system depends on at each stage of its life.",
    "For each AI system, a current list of its data, tools, computing and people.",
  ),
  outside(
    "A.4.3",
    G[4],
    "Data resources",
    "A record of the data each AI system uses.",
    "For each AI system, its datasets with their source, purpose, labels and retention.",
  ),
  outside(
    "A.4.4",
    G[4],
    "Tooling resources",
    "A record of the models, frameworks and tools each AI system uses.",
    "For each AI system, its models, algorithms, frameworks and evaluation tools, with versions.",
  ),
  outside(
    "A.4.5",
    G[4],
    "System and computing resources",
    "A record of where each AI system runs and what it needs. The Resource finder can help fill it in, but doesn't say which resources serve AI.",
    "For each AI system, where it runs, its hardware and capacity, and its environmental cost where that matters.",
  ),
  outside(
    "A.4.6",
    G[4],
    "Human resources",
    "A record of the people and skills each AI system needs.",
    "The roles and skills needed for each AI system, and who fills them.",
  ),

  outside(
    "A.5.2",
    G[5],
    "AI system impact assessment process",
    "How the organization works out what an AI system could do to people and society.",
    "The written process: when an assessment is needed, who does it and how its result is used.",
  ),
  outside(
    "A.5.3",
    G[5],
    "Documentation of impact assessments",
    "Keeping the results of impact assessments.",
    "The completed assessment of each AI system, and how long assessments are kept.",
  ),
  outside(
    "A.5.4",
    G[5],
    "Impact on individuals and groups",
    "Effects on people, such as fairness, privacy, safety and access to services.",
    "The part of each assessment that covers the people affected, and what was done about it.",
  ),
  outside(
    "A.5.5",
    G[5],
    "Impact on society",
    "Wider effects, such as on the environment, jobs, public debate and culture.",
    "The part of each assessment that covers society, and what was done about it.",
  ),

  outside(
    "A.6.1.2",
    G[6],
    "Objectives for responsible development",
    "Goals such as fairness, safety and transparency that guide how AI is built.",
    "The written objectives, and where each is applied during development.",
  ),
  outside(
    "A.6.1.3",
    G[6],
    "Processes for responsible design and development",
    "How AI is designed and built so that those goals are met.",
    "The written development process, with its stages, tests, approvals and human oversight.",
  ),
  outside(
    "A.6.2.2",
    G[6],
    "Requirements and specification",
    "What a new or changed AI system has to do, and why.",
    "The written requirements of each AI system and of its major changes.",
  ),
  outside(
    "A.6.2.3",
    G[6],
    "Documentation of design and development",
    "How each AI system was designed and built, and the choices made.",
    "Design records for each AI system: its approach, training, evaluation and security threats considered.",
  ),
  outside(
    "A.6.2.4",
    G[6],
    "Verification and validation",
    "Testing that an AI system does what it should.",
    "The tests and pass marks for each AI system, and their latest results.",
  ),
  outside(
    "A.6.2.5",
    G[6],
    "Deployment",
    "Releasing an AI system by a plan, once its requirements are met.",
    "The deployment plan of each AI system, and the sign-off before each release.",
  ),
  {
    id: "A.6.2.6",
    group: G[6],
    title: "Operation and monitoring",
    topics: ["ai-systems"],
    note: "Keelson checks that Amazon Bedrock, Vertex AI endpoints and Cloudflare AI Gateway log requests, that Bedrock agents have a guardrail, and that AI Gateway requires authentication. It doesn't judge how well a model performs.",
    evidence: "How each AI system is watched for errors, drift and misuse, who acts on it, and how it is repaired, updated and supported.",
  },
  outside(
    "A.6.2.7",
    G[6],
    "Technical documentation",
    "Technical details for the users, partners and authorities who need them.",
    "The technical documentation of each AI system, and who receives which part.",
  ),
  {
    id: "A.6.2.8",
    group: G[6],
    title: "Recording of event logs",
    checks: ["AAI-001", "GCV-001", "CAI-002"],
    note: "Keelson checks the logs of Amazon Bedrock, Vertex AI endpoints and Cloudflare AI Gateway.",
    settles: ["AAI-001", "GCV-001", "CAI-002"],
    configuration: true,
    evidence: "At which stages each AI system keeps logs and for how long, including models you host yourself or use from other providers.",
  },

  outside(
    "A.7.2",
    G[7],
    "Data for development and enhancement",
    "How data used to build and improve AI is managed.",
    "The written data management process, with privacy, security and how well the data represents its subject.",
  ),
  outside(
    "A.7.3",
    G[7],
    "Acquisition of data",
    "Where the data for AI comes from and how it was chosen.",
    "For each dataset, its source, the rights to use it, and why it was selected.",
  ),
  outside(
    "A.7.4",
    G[7],
    "Quality of data",
    "Whether data is good enough for its AI system.",
    "The quality requirements for each AI system's data, and the results of checking them, bias included.",
  ),
  outside(
    "A.7.5",
    G[7],
    "Data provenance",
    "Being able to trace data from its origin through every change.",
    "How provenance is recorded, with the record of a dataset in use as an example.",
  ),
  outside(
    "A.7.6",
    G[7],
    "Data preparation",
    "How data is cleaned, labelled and transformed.",
    "The criteria for choosing preparation methods, and which were used for each dataset.",
  ),

  outside(
    "A.8.2",
    G[8],
    "Documentation and information for users",
    "What people who use an AI system are told about it.",
    "The user documentation: purpose, limits, that they are dealing with AI, and how to get help or override it.",
  ),
  outside(
    "A.8.3",
    G[8],
    "External reporting",
    "A way for people outside to report harm from an AI system.",
    "The public reporting channel, and how reports received are handled.",
  ),
  outside(
    "A.8.4",
    G[8],
    "Communication of incidents",
    "Telling users when something goes wrong with an AI system.",
    "The incident communication plan: who is told, by whom and how soon.",
  ),
  outside(
    "A.8.5",
    G[8],
    "Information for interested parties",
    "What must be reported about AI systems to regulators, customers and others.",
    "The list of reporting duties, and records that they were met.",
  ),

  outside(
    "A.9.2",
    G[9],
    "Processes for responsible use",
    "How the organization decides whether and how to use an AI system.",
    "The written process: approvals, approved AI services, costs and legal requirements.",
  ),
  outside(
    "A.9.3",
    G[9],
    "Objectives for responsible use",
    "Goals such as fairness, accountability and human oversight when using AI.",
    "The written objectives, and how human oversight works for each AI system in use.",
  ),
  {
    id: "A.9.4",
    group: G[9],
    title: "Intended use",
    checks: ["AAI-002", "CAI-001"],
    note: "Keelson checks that Amazon Bedrock agents have a guardrail and that Cloudflare AI Gateway turns away requests without authentication. Whether a guardrail fits the purpose isn't checked.",
    evidence: "The intended use of each AI system, and how you make sure it is used that way.",
  },

  outside(
    "A.10.2",
    G[10],
    "Allocating responsibilities",
    "Who is responsible for what between you, your suppliers, partners and customers.",
    "Contracts or a shared table of responsibilities for each AI system.",
  ),
  outside(
    "A.10.3",
    G[10],
    "Suppliers",
    "Making sure suppliers of models, data and AI services meet your approach to responsible AI.",
    "How AI suppliers are chosen and reviewed, and the latest review of each.",
  ),
  outside(
    "A.10.4",
    G[10],
    "Customers",
    "Taking customers' needs and expectations into account when providing AI.",
    "How customers' needs are collected, and what customers are told about risks and their own part.",
  ),
];

export const ISO42001: Framework = {
  info: {
    id: "iso42001",
    name: "ISO/IEC 42001:2023",
    short: "ISO 42001",
    version: "2023",
    publisher: "ISO and IEC",
    url: "https://www.iso.org/standard/42001",
    about: "The international standard for managing AI responsibly, for organizations that build, provide or use AI systems.",
    scopeNote:
      "Annex A is mostly about policies, people and documents, so configuration speaks to only a few of its controls. Certification needs the AI management system itself: clauses 4 to 10, the impact assessments and a Statement of Applicability. This is an indication from Keelson's checks, not an assessment.",
    groupWord: "objective",
  },
  groups: Object.values(G),
  controls,
};
