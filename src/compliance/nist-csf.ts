// NIST Cybersecurity Framework 2.0: its 106 subcategories (GV.OC-01 to
// RC.CO-04), grouped by the six functions. Numbers missing in a sequence were
// withdrawn by NIST when 2.0 replaced 1.1, and aren't listed. Titles are
// shortened from NIST's outcomes, which are in the public domain, so that a row
// fits on one line. Outcomes about governance, people and plans name no checks.

import type { ControlDef, Framework } from "./types.ts";

const F = {
  GV: "Govern (GV)",
  ID: "Identify (ID)",
  PR: "Protect (PR)",
  DE: "Detect (DE)",
  RS: "Respond (RS)",
  RC: "Recover (RC)",
} as const;

const groupOf = (id: string): string => F[id.slice(0, 2) as keyof typeof F];

/** An outcome no configuration can show: what it's about, and what to show for it. */
const outside = (id: string, title: string, note: string, evidence: string): ControlDef => ({ id, group: groupOf(id), title, note, evidence });

/** An outcome Keelson's checks speak to. */
const seen = (id: string, title: string, rest: Omit<ControlDef, "id" | "group" | "title">): ControlDef => ({ id, group: groupOf(id), title, ...rest });

const controls: ControlDef[] = [
  // Organizational context
  outside(
    "GV.OC-01",
    "Mission informs risk management",
    "Security priorities that follow from what the organization is for.",
    "The mission, and how the security strategy refers to it.",
  ),
  outside(
    "GV.OC-02",
    "Stakeholders' needs are understood",
    "What customers, staff, partners and regulators expect of your security.",
    "A list of stakeholders with what each expects.",
  ),
  outside(
    "GV.OC-03",
    "Legal and contractual requirements are managed",
    "Laws, regulations and contracts about security and privacy.",
    "A register of the requirements that apply, with an owner for each.",
  ),
  outside(
    "GV.OC-04",
    "Services others depend on are known",
    "What people outside rely on you for.",
    "A list of critical services, with how long each may be down.",
  ),
  outside(
    "GV.OC-05",
    "Services you depend on are known",
    "What you rely on others for.",
    "A list of the outside services you depend on, and what happens when one fails.",
  ),
  // Risk management strategy
  outside("GV.RM-01", "Risk management objectives are agreed", "What managing security risk should achieve.", "The objectives, and who agreed to them."),
  outside(
    "GV.RM-02",
    "Risk appetite and tolerance are stated",
    "How much risk the organization accepts.",
    "The approved statements of risk appetite and tolerance.",
  ),
  outside(
    "GV.RM-03",
    "Security risk is part of enterprise risk",
    "Security risk handled beside financial, legal and other risks.",
    "The enterprise risk register with its security risks.",
  ),
  outside(
    "GV.RM-04",
    "Risk response options are set out",
    "When to accept, reduce, transfer or avoid a risk.",
    "The written criteria for each kind of response, cyber insurance included.",
  ),
  outside(
    "GV.RM-05",
    "Lines of communication for risk exist",
    "Who tells whom about security risks, suppliers' included.",
    "The reporting lines, and a recent risk report.",
  ),
  outside("GV.RM-06", "Risks are rated by one method", "One way to calculate, record and rank risks.", "The method, and a risk register that follows it."),
  outside("GV.RM-07", "Positive risks are considered", "Opportunities weighed along with threats.", "Risk discussions or records that name opportunities."),
  // Roles, responsibilities and authorities
  outside(
    "GV.RR-01",
    "Leaders are accountable for security risk",
    "Leadership that owns security risk and sets the tone.",
    "Who in leadership is accountable, and how they take part.",
  ),
  outside(
    "GV.RR-02",
    "Security roles are assigned and understood",
    "Who is responsible for which part of security.",
    "The written roles, with the people who hold them.",
  ),
  outside(
    "GV.RR-03",
    "Security has enough resources",
    "People, money and tools that match the risk strategy.",
    "The security budget and staffing, and their last review.",
  ),
  outside(
    "GV.RR-04",
    "Security is part of HR practices",
    "Security in hiring, role changes and leaving.",
    "Screening, onboarding and leaving procedures, with a recent example of each.",
  ),
  // Policy
  outside(
    "GV.PO-01",
    "A security policy is set and enforced",
    "The policy for managing security risk.",
    "The approved policy, and how people were told about it.",
  ),
  outside(
    "GV.PO-02",
    "The security policy is kept current",
    "Updating the policy as threats, technology and laws change.",
    "The policy's change history and its last review.",
  ),
  // Oversight
  outside(
    "GV.OV-01",
    "Strategy results are reviewed",
    "Whether the risk strategy is working.",
    "Records of the last strategy review and what changed because of it.",
  ),
  outside(
    "GV.OV-02",
    "The strategy covers requirements and risks",
    "Adjusting the strategy so it covers everything it must.",
    "The last comparison of the strategy with your requirements and risks, audit findings included.",
  ),
  outside(
    "GV.OV-03",
    "Risk management performance is evaluated",
    "Measuring how well security risk is managed. Keelson's scores can be one of the measures.",
    "The measures in use, and their last review.",
  ),
  // Supply chain risk management
  outside(
    "GV.SC-01",
    "A supply chain risk program exists",
    "A strategy and policy for risk that comes through suppliers.",
    "The supply chain risk policy and who agreed to it.",
  ),
  outside(
    "GV.SC-02",
    "Suppliers' security roles are set",
    "Who does what between you, suppliers, customers and partners.",
    "The division of responsibilities with each main supplier, cloud providers included.",
  ),
  outside(
    "GV.SC-03",
    "Supply chain risk is part of risk management",
    "Supplier risk handled in the same process as other risk.",
    "The risk register with its supplier risks.",
  ),
  outside(
    "GV.SC-04",
    "Suppliers are known and ranked",
    "Which suppliers there are, and which matter most.",
    "The supplier list with how critical each one is.",
  ),
  outside(
    "GV.SC-05",
    "Contracts carry security requirements",
    "Security terms in agreements with suppliers.",
    "The standard security terms, and a signed contract that has them.",
  ),
  outside("GV.SC-06", "Suppliers are vetted before signing", "Checks made before a relationship starts.", "The vetting procedure, and a recent example."),
  outside(
    "GV.SC-07",
    "Supplier risks are monitored",
    "Following each supplier's risk for as long as you use it.",
    "The latest risk review of each critical supplier.",
  ),
  outside(
    "GV.SC-08",
    "Suppliers are part of incident planning",
    "Suppliers' place in incident response and recovery.",
    "The incident plan's part on suppliers, with their contacts.",
  ),
  outside(
    "GV.SC-09",
    "Supply chain practices are monitored",
    "Supply chain security followed over a product's whole life.",
    "How products and services are followed from purchase to retirement, and the last report on it.",
  ),
  outside(
    "GV.SC-10",
    "Plans cover the end of a relationship",
    "What happens when a contract ends.",
    "The exit plan for critical suppliers: access removed, data returned or deleted.",
  ),

  // Asset management
  outside(
    "ID.AM-01",
    "Hardware is inventoried",
    "Laptops, servers, phones and network equipment. Keelson lists cloud machines in the Resource finder.",
    "The hardware inventory and when it was last checked.",
  ),
  seen("ID.AM-02", "Software, services and systems are inventoried", {
    checks: ["NDS-001", "DNS-005", "XP-008", "ADN-003", "ZT-008"],
    note: "Keelson lists what the connected accounts hold in the Resource finder, Dependencies and Images. The checks name domains, records and tunnels that lead to things no connected account holds or nobody uses.",
    evidence: "The inventory of systems and software outside the connected accounts, SaaS products included.",
  }),
  outside(
    "ID.AM-03",
    "Network and data flows are mapped",
    "A picture of which systems may talk to which. Keelson's Map draws what the scans found, not what you authorized.",
    "Current network and data flow diagrams, and who approved them.",
  ),
  outside(
    "ID.AM-04",
    "Suppliers' services are inventoried",
    "The outside services in use, such as SaaS, APIs and hosting.",
    "The list of outside services with their owners.",
  ),
  outside("ID.AM-05", "Assets are ranked by importance", "Which systems matter most.", "The criteria, and the ranked list of assets."),
  outside(
    "ID.AM-07",
    "Data is inventoried",
    "Which data you hold, where, whose it is and how sensitive.",
    "The data inventory with its classification and owners.",
  ),
  seen("ID.AM-08", "Assets are managed through their life", {
    topics: ["inventory"],
    checks: ["DNS-002", "ADN-004", "LDN-003", "GCZ-005", "VDM-004", "AIM-003", "LIM-003", "GCM-003", "GLM-003"],
    note: "Keelson finds what was left behind: records pointing at deleted resources, unused names and routes, and images on systems past their end of life.",
    evidence: "How systems, hardware and data are brought in and retired, with records of secure disposal.",
  }),
  // Risk assessment
  seen("ID.RA-01", "Vulnerabilities are found and recorded", {
    checks: ["ACN-007", "GSC-001", "GSC-007", "GSC-008"],
    note: "Keelson checks that Amazon ECR images and GitHub repositories are scanned. The vulnerabilities themselves are under PR.PS-02.",
    evidence: "Vulnerability scans or penetration tests of what Keelson doesn't read: laptops, office networks and your own applications.",
  }),
  outside(
    "ID.RA-02",
    "Threat intelligence is received",
    "News of threats from sharing groups, vendors and authorities. Keelson itself uses CISA's list of exploited vulnerabilities and FIRST's EPSS scores.",
    "The sources you follow and who reads them.",
  ),
  outside(
    "ID.RA-03",
    "Threats are identified and recorded",
    "Who might attack you, from outside or inside, and how.",
    "The current list of threats or a threat model.",
  ),
  outside(
    "ID.RA-04",
    "Impact and likelihood are recorded",
    "What each threat could do and how likely it is.",
    "The risk register with impact and likelihood for each risk.",
  ),
  outside(
    "ID.RA-05",
    "Risk decides what is done first",
    "Priorities that follow from threats, weaknesses and impact. Keelson's severities and attack paths can feed into this.",
    "A recent risk assessment and the priorities it set.",
  ),
  outside(
    "ID.RA-06",
    "Risk responses are chosen and tracked",
    "What was decided about each risk. Keelson's Triaged page records this for its own findings only.",
    "The risk treatment plan with owners, dates and progress.",
  ),
  seen("ID.RA-07", "Changes and exceptions are managed", {
    checks: ["GBR-001", "GBR-003", "GLB-001", "GLB-004", "TEB-001", "TEB-004", "CHG-001", "CHG-002", "CHG-003"],
    note: "Keelson checks that code changes need a review, and names Cloudflare security settings that were lowered recently.",
    evidence: "The change and exception procedures, and records of recent changes with their risk assessed.",
  }),
  seen("ID.RA-08", "Vulnerability reports are handled", {
    checks: ["GSC-009", "SC:security_txt_not_enabled"],
    note: "Keelson checks that outside researchers can find where to report a problem.",
    evidence: "How reports are received, answered and fixed, and a recent example.",
  }),
  seen("ID.RA-09", "Software is checked before use", {
    checks: ["GDP-003", "TED-003", "GLD-003", "GDP-004", "TED-004", "GLD-004", "GDP-005", "TED-005", "GLD-005", "GAC-016", "TEA-010", "ACN-008"],
    note: "Keelson checks for malicious packages, dependencies and actions that aren't pinned, and image tags that can be overwritten.",
    evidence: "How hardware and bought software are checked for authenticity before use.",
  }),
  outside(
    "ID.RA-10",
    "Critical suppliers are assessed first",
    "Assessing a supplier before buying from it.",
    "The assessment of each critical supplier, dated before purchase.",
  ),
  // Improvement
  outside("ID.IM-01", "Evaluations lead to improvements", "What audits and self-assessments led to.", "The last evaluation, and the improvements it led to."),
  outside(
    "ID.IM-02",
    "Tests and exercises lead to improvements",
    "What penetration tests and drills led to, with suppliers where it matters.",
    "Reports of recent tests and exercises, and what was changed.",
  ),
  outside(
    "ID.IM-03",
    "Daily operations lead to improvements",
    "Lessons from everyday work and from incidents.",
    "Post-incident reviews or similar, and the actions they led to.",
  ),
  outside(
    "ID.IM-04",
    "Incident and other plans are kept current",
    "Incident response, continuity and recovery plans.",
    "The plans, with their last update and test.",
  ),

  // Identity management, authentication and access control
  seen("PR.AA-01", "Identities and credentials are managed", {
    topics: ["access-lifecycle", "credentials", "secrets"],
    evidence: "How accounts are requested, approved and removed when someone leaves, in systems outside the connected accounts too.",
  }),
  outside(
    "PR.AA-02",
    "Identities are proofed",
    "Making sure a person is who they say before giving them an account.",
    "How identity is checked when someone joins or resets their sign-in.",
  ),
  seen("PR.AA-03", "People, services and devices sign in", {
    topics: ["mfa"],
    supporting: ["sso", "authentication", "passwords"],
    configuration: true,
    evidence:
      "How people and devices sign in to systems outside the connected accounts, and at the identity provider or IAM Identity Center people sign in through.",
  }),
  seen("PR.AA-04", "Identity assertions are protected", {
    checks: ["AID-012", "AID-016", "LID-012", "LID-016", "GCI-019", "GCI-020", "VPL-004", "ZT-013", "ZT-014"],
    note: "Keelson checks which outside identities a cloud role trusts, and how Cloudflare Access and Vercel protect the tokens they issue.",
    evidence: "How your identity provider signs and checks its assertions, and how your own applications verify them.",
  }),
  seen("PR.AA-05", "Access is limited to what's needed", {
    topics: ["least-privilege", "privileged-access", "third-party-access"],
    evidence: "The access policy, how duties are separated, and records of regular access reviews.",
  }),
  outside(
    "PR.AA-06",
    "Physical access is controlled",
    "Doors, visitors and equipment. Cloud providers' own reports cover their data centres.",
    "Access controls and visitor records for your premises, and your cloud providers' audit reports.",
  ),
  // Awareness and training
  outside("PR.AT-01", "Everyone gets security training", "Awareness training for all staff.", "The training material, and who completed it and when."),
  outside(
    "PR.AT-02",
    "Specialists get training for their role",
    "Training for administrators, developers, finance and others with special duties.",
    "The training for each such role, and who completed it.",
  ),
  // Data security
  seen("PR.DS-01", "Stored data is protected", {
    topics: ["encryption-at-rest", "data-exposure"],
    supporting: ["key-management"],
    configuration: true,
    evidence: "Disk encryption on laptops and removable media, and protection of data in systems outside the connected accounts.",
  }),
  seen("PR.DS-02", "Data is protected in transit", {
    topics: ["encryption-in-transit"],
    supporting: ["certificates"],
    configuration: true,
    evidence: "Encryption where data is sent another way, such as by email, file transfer or between your own systems.",
  }),
  outside(
    "PR.DS-10",
    "Data is protected while in use",
    "Data in memory and on screen, kept from other users and processes, and removed when no longer needed.",
    "How applications that handle sensitive data limit and clear it while in use.",
  ),
  seen("PR.DS-11", "Backups are made, protected and tested", {
    topics: ["backups"],
    checks: ["AEC-003", "ADB-004"],
    note: "Keelson checks that databases have automated backups, and that no snapshot on AWS is public.",
    evidence: "Backups of everything else, copies kept apart from production, and the result of the last restore test.",
  }),
  // Platform security
  seen("PR.PS-01", "Configuration is managed", {
    topics: ["secure-config", "cloud-governance"],
    evidence: "Written configuration baselines, and how systems are compared with them, laptops and servers included.",
  }),
  seen("PR.PS-02", "Software is maintained and replaced", {
    topics: ["vulnerabilities"],
    checks: ["GCG-007"],
    evidence: "The patching policy with its deadlines, and patch status of laptops and other systems Keelson doesn't read.",
  }),
  outside(
    "PR.PS-03",
    "Hardware is maintained and replaced",
    "Repairing, replacing and disposing of equipment.",
    "The replacement plan, and records of secure disposal.",
  ),
  seen("PR.PS-04", "Logs are generated and available", {
    topics: ["logging"],
    supporting: ["log-retention"],
    configuration: true,
    evidence: "Logs from your own applications, laptops and other systems, and where they are collected.",
  }),
  seen("PR.PS-05", "Unauthorized software is prevented", {
    checks: ["GWO-001", "GAC-003", "GDP-003", "TED-003", "GLD-003", "WAF-023"],
    note: "Keelson checks which third-party apps and actions can run, and for malicious packages and page scripts.",
    evidence: "How installing and running software is restricted on laptops and servers.",
  }),
  seen("PR.PS-06", "Software is developed securely", {
    topics: ["secure-development"],
    evidence: "The written development process, and records that it is followed and measured.",
  }),
  // Technology infrastructure resilience
  seen("PR.IR-01", "Networks are protected from unauthorized access", {
    topics: ["network-exposure"],
    supporting: ["segmentation", "remote-access", "environment-separation"],
    configuration: true,
    evidence: "Protection and separation of office and on-premises networks, Wi-Fi included.",
  }),
  outside(
    "PR.IR-02",
    "Assets are protected from the environment",
    "Fire, flood, heat and power cuts. Cloud providers' own reports cover their data centres.",
    "Protections at your own premises, and your cloud providers' audit reports.",
  ),
  seen("PR.IR-03", "Systems meet resilience requirements", {
    topics: ["resilience", "availability"],
    note: "Keelson checks that databases survive the loss of a zone, and that DDoS protection and rate limits are in place.",
    evidence: "The resilience each service needs, and the last failover test.",
  }),
  outside(
    "PR.IR-04",
    "Capacity is enough for availability",
    "Enough computing, storage and network for normal and peak load.",
    "Capacity monitoring, forecasts and scaling limits for critical services.",
  ),

  // Continuous monitoring
  seen("DE.CM-01", "Networks are monitored", {
    checks: ["AMO-001", "AMO-002", "AMO-003", "AMO-007", "LMO-002", "GCN-007", "ZT-016", "ZT-017"],
    note: "Keelson checks that network, load balancer and firewall logs and network threat detection are on.",
    evidence: "Who watches these logs, and monitoring of office and on-premises networks.",
  }),
  outside(
    "DE.CM-02",
    "The physical environment is monitored",
    "Cameras, alarms and door logs.",
    "Monitoring at your own premises, and your cloud providers' audit reports.",
  ),
  seen("DE.CM-03", "People's activity is monitored", {
    checks: ["AMO-004", "LMO-001", "ACN-002", "ZT-017", "GWR-001"],
    note: "Keelson checks that what people do in cloud accounts, clusters and through Cloudflare Gateway is recorded, and that Google Workspace's alerts reach someone.",
    evidence: "How this activity is watched for misuse, and by whom.",
  }),
  outside(
    "DE.CM-06",
    "Service providers' activity is monitored",
    "What outside providers do in your systems, and the state of their services.",
    "How providers' access and service notices are followed, and by whom.",
  ),
  seen("DE.CM-09", "Computers, software and data are monitored", {
    checks: ["AMO-001", "AMO-006", "LMO-003", "ACN-007", "WAF-009", "GWM-004", "GWM-005"],
    note: "Keelson checks that threat detection, host agents, image scanning, page script monitoring and mail protections are on.",
    evidence: "Malware protection and monitoring on laptops and on servers outside the connected clouds.",
  }),
  // Adverse event analysis
  seen("DE.AE-02", "Suspicious events are analyzed", {
    checks: ["AMO-008", "GCT-001", "LMO-004", "MON-004"],
    note: "An open finding here is an alert from a platform's own threat detection, or a flood of rejected Cloudflare Access sign-ins, that nobody has dealt with.",
    evidence: "How alerts are investigated, with a recent example.",
  }),
  seen("DE.AE-03", "Information is correlated across sources", {
    checks: ["MON-002", "VMN-001", "VMN-004"],
    note: "Keelson checks that Cloudflare and Vercel logs are delivered to somewhere outside those platforms.",
    evidence: "The place where logs from all systems come together, such as a SIEM, and how they are compared.",
  }),
  outside(
    "DE.AE-04",
    "Impact and scope of events are understood",
    "How far an event reaches and what it affects.",
    "Impact and scope written down for a recent event.",
  ),
  seen("DE.AE-06", "Events reach the people who need them", {
    checks: ["MON-001", "MON-003", "GCI-014", "GWR-001"],
    note: "Keelson checks that security notifications from Cloudflare, Google Cloud and Google Workspace are on and reach someone.",
    evidence: "Where alerts from every system go, and who is on duty to receive them.",
  }),
  outside(
    "DE.AE-07",
    "Threat intelligence informs analysis",
    "Using news of threats and knowledge of your own systems when judging an event.",
    "Which intelligence your monitoring uses, and how.",
  ),
  outside("DE.AE-08", "Incidents are declared by set criteria", "When an event becomes an incident.", "The criteria, and a recent event judged by them."),

  // Incident management
  seen("RS.MA-01", "The incident plan is carried out with others", {
    topics: ["security-contacts"],
    note: "Keelson checks that cloud providers and outside researchers can reach someone about a security problem.",
    evidence: "The incident response plan, and records of the last incident or drill.",
  }),
  outside(
    "RS.MA-02",
    "Incident reports are triaged",
    "Sorting real incidents from false alarms.",
    "The triage procedure, and recent reports that went through it.",
  ),
  outside(
    "RS.MA-03",
    "Incidents are categorized and ranked",
    "Which incident is handled first.",
    "The categories and priorities, and how recent incidents were ranked.",
  ),
  outside("RS.MA-04", "Incidents are escalated", "Bringing in more senior people or outside help when needed.", "The escalation rules and contacts."),
  outside("RS.MA-05", "Criteria for starting recovery are applied", "When to move from response to recovery.", "The criteria, and who decides."),
  // Incident analysis
  outside(
    "RS.AN-03",
    "The cause of an incident is established",
    "What happened, in which order, and why.",
    "The root cause analysis of the last incident or drill.",
  ),
  outside(
    "RS.AN-06",
    "Investigation steps are recorded",
    "Notes of what responders did, kept from being altered.",
    "The investigation log of the last incident or drill, and how it is protected.",
  ),
  seen("RS.AN-07", "Incident data is collected and preserved", {
    topics: ["log-retention"],
    checks: ["AMO-004", "AMO-005", "LMO-001"],
    note: "Keelson checks that cloud audit trails are complete, kept long enough and, on AWS, that tampering would show.",
    evidence: "How evidence is collected and kept intact during an incident.",
  }),
  outside(
    "RS.AN-08",
    "An incident's size is estimated",
    "How many systems and how much data an incident reached.",
    "The estimate for the last incident or drill, and how it was checked.",
  ),
  // Incident response reporting and communication
  outside(
    "RS.CO-02",
    "Stakeholders are notified of incidents",
    "Telling customers, regulators and others in time.",
    "Who must be told, how soon and by whom, and records of past notices.",
  ),
  outside(
    "RS.CO-03",
    "Incident information is shared",
    "Keeping leadership, suppliers and sharing groups informed.",
    "What is shared with whom during an incident, and how.",
  ),
  // Incident mitigation
  seen("RS.MI-01", "Incidents are contained", {
    checks: ["AMO-008", "GCT-001", "LMO-004", "GSC-003", "VID-005", "ZT-010"],
    note: "An open finding here is a sign of compromise not yet dealt with: a threat alert, or a leaked secret or token that may still work.",
    evidence: "How a compromised account, server or device is isolated, with a recent example.",
  }),
  seen("RS.MI-02", "Incidents are eradicated", {
    checks: ["AMO-008", "GCT-001", "LMO-004", "GDP-003", "TED-003", "GLD-003", "WAF-023"],
    note: "An open finding here is a threat alert, malicious package or malicious page script that is still there.",
    evidence: "How the cause of an incident is removed and its removal confirmed, with a recent example.",
  }),

  // Incident recovery plan execution
  outside(
    "RC.RP-01",
    "The recovery plan is carried out",
    "Starting recovery when incident response calls for it.",
    "The recovery plan, and records of the last recovery or drill.",
  ),
  outside(
    "RC.RP-02",
    "Recovery actions are chosen and done",
    "Which systems come back first, and how.",
    "The recovery order, and the actions taken in the last recovery or drill.",
  ),
  outside(
    "RC.RP-03",
    "Backups are verified before a restore",
    "Making sure a backup is whole and clean before using it.",
    "How backups are checked before a restore, and the last result.",
  ),
  outside(
    "RC.RP-04",
    "Critical functions guide the return to normal",
    "What normal operation means after an incident.",
    "The critical services, and what each needs before it is back to normal.",
  ),
  outside(
    "RC.RP-05",
    "Restored systems are verified",
    "Checking that restored systems are clean and work.",
    "The checks made after a restore, and their last result.",
  ),
  outside(
    "RC.RP-06",
    "The end of recovery is declared",
    "Closing an incident by set criteria, with its records complete.",
    "The criteria, and the final report of the last incident or drill.",
  ),
  // Incident recovery communication
  outside(
    "RC.CO-03",
    "Recovery progress is communicated",
    "Keeping those affected informed while systems come back.",
    "Who is told about progress, how often and by whom.",
  ),
  outside(
    "RC.CO-04",
    "Public updates use approved channels",
    "What the public is told about recovery, and where.",
    "The approved channels and messages, and who signs them off.",
  ),
];

export const NIST_CSF: Framework = {
  info: {
    id: "nist-csf",
    name: "NIST Cybersecurity Framework 2.0",
    short: "NIST CSF",
    version: "2.0",
    publisher: "NIST",
    url: "https://www.nist.gov/cyberframework",
    about: "A common set of security outcomes from the US National Institute of Standards and Technology, for organizations of any size and sector.",
    scopeNote:
      "The framework is voluntary and has no certificate: each organization sets its own target profile, which decides how much of each outcome it needs. This is an indication from Keelson's checks, not an assessment.",
    groupWord: "function",
  },
  groups: Object.values(F),
  controls,
};
