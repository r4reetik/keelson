// Compliance checklists: every check is mapped to a security topic, frameworks
// are complete and name only real checks, statuses follow findings, triage and
// coverage, and the page's API respects the view.

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { installMockCloudflare, MOCK_ACCOUNT } from "../dev/mock/cloudflare.ts";
import { makeApp } from "./helpers/app.ts";
import { CHECKS, CHECK_BY_ID, providerOfCheck, SC_CLASSES } from "../src/providers/catalog.ts";
import { accountsFor, assess, type AssessInput, checksOf, controlsOfCheck, fixesFor, FRAMEWORKS, gapsFor, standings, TOPICS } from "../src/compliance/index.ts";
import { NO_TOPIC } from "../src/compliance/topics.ts";
import { CONTROL_REASON_INFO, CONTROL_STATUSES, FRAMEWORK_IDS, TOPIC_IDS } from "../src/shared/compliance.ts";
import { PROVIDERS } from "../src/shared/providers.ts";
import type { Finding } from "../src/shared/api.ts";

const exists = (id: string) => !!CHECK_BY_ID[id] || (id.startsWith("SC:") && !!SC_CLASSES[id.slice(3)]);

describe("mapping", () => {
  test("every check and Security Center insight gives evidence for a topic, or is listed as giving none", () => {
    const mapped = new Set([...Object.values(TOPICS).flatMap((t) => t.checks), ...NO_TOPIC]);
    const missing = [...CHECKS.map((c) => c.id), ...Object.keys(SC_CLASSES).map((k) => `SC:${k}`)].filter((id) => !mapped.has(id));
    assert.deepEqual(missing, [], "add these checks to a topic in src/compliance/topics.ts");
    for (const id of NO_TOPIC) assert.ok(!Object.values(TOPICS).some((t) => t.checks.includes(id)), `${id} is in NO_TOPIC and in a topic`);
  });

  test("topics name only checks that exist, once each, and every topic is used by a framework", () => {
    assert.deepEqual(Object.keys(TOPICS).sort(), [...TOPIC_IDS].sort());
    for (const [id, t] of Object.entries(TOPICS)) {
      for (const c of t.checks) assert.ok(exists(c), `${id} names unknown check ${c}`);
      assert.equal(new Set(t.checks).size, t.checks.length, `${id} lists a check twice`);
    }
    const used = new Set(Object.values(FRAMEWORKS).flatMap((f) => f.controls.flatMap((c) => c.topics ?? [])));
    for (const id of TOPIC_IDS) assert.ok(used.has(id), `topic ${id} isn't used by any control`);
  });

  test("ISO/IEC 27001:2022 lists all 93 Annex A controls in their themes", () => {
    const iso = FRAMEWORKS.iso27001;
    assert.equal(iso.controls.length, 93);
    const per = iso.groups.map((g) => iso.controls.filter((c) => c.group === g).length);
    assert.deepEqual(per, [37, 8, 14, 34]);
    const ids = iso.controls.map((c) => c.id);
    for (const [theme, n] of [
      [5, 37],
      [6, 8],
      [7, 14],
      [8, 34],
    ] as const)
      for (let i = 1; i <= n; i++) assert.ok(ids.includes(`${theme}.${i}`), `${theme}.${i} is missing`);
  });

  test("PCI DSS v4.0.1 lists every section of the twelve requirements", () => {
    const pci = FRAMEWORKS["pci-dss"];
    const sections = pci.controls.map((c) => c.id);
    // prettier-ignore
    const expected = [
      "1.1",
      "1.2",
      "1.3",
      "1.4",
      "1.5",
      "2.1",
      "2.2",
      "2.3",
      "3.1",
      "3.2",
      "3.3",
      "3.4",
      "3.5",
      "3.6",
      "3.7",
      "4.1",
      "4.2",
      "5.1",
      "5.2",
      "5.3",
      "5.4",
      "6.1",
      "6.2",
      "6.3",
      "6.4",
      "6.5",
      "7.1",
      "7.2",
      "7.3",
      "8.1",
      "8.2",
      "8.3",
      "8.4",
      "8.5",
      "8.6",
      "9.1",
      "9.2",
      "9.3",
      "9.4",
      "9.5",
      "10.1",
      "10.2",
      "10.3",
      "10.4",
      "10.5",
      "10.6",
      "10.7",
      "11.1",
      "11.2",
      "11.3",
      "11.4",
      "11.5",
      "11.6",
      "12.1",
      "12.2",
      "12.3",
      "12.4",
      "12.5",
      "12.6",
      "12.7",
      "12.8",
      "12.9",
      "12.10",
    ];
    assert.deepEqual(sections, expected);
    for (const c of pci.controls) assert.ok(c.id.startsWith(`${pci.groups.indexOf(c.group) + 1}.`), `${c.id} is under the wrong requirement`);
  });

  test("the other frameworks are complete", () => {
    const ids = (id: (typeof FRAMEWORK_IDS)[number]) => FRAMEWORKS[id].controls.map((c) => c.id);
    const per = (id: (typeof FRAMEWORK_IDS)[number], key: (c: string) => string) =>
      Object.fromEntries(Object.entries(Object.groupBy(ids(id), key)).map(([k, v]) => [k, v!.length]));
    // SOC 2: 33 common criteria, then availability, confidentiality, processing integrity and privacy.
    assert.deepEqual(
      per("soc2", (c) => c.replace(/\d.*/, "")),
      { CC: 33, A: 3, C: 2, PI: 5, P: 18 },
    );
    assert.deepEqual(
      per("iso42001", (c) => c.replace(/^(A\.\d+)\..*/, "$1")),
      { "A.2": 3, "A.3": 2, "A.4": 5, "A.5": 4, "A.6": 9, "A.7": 5, "A.8": 4, "A.9": 3, "A.10": 3 },
    );
    assert.deepEqual(
      per("nist-csf", (c) => c.slice(0, 2)),
      { GV: 31, ID: 21, PR: 22, DE: 11, RS: 13, RC: 8 },
    );
    assert.deepEqual(Object.values(per("cis", (c) => c.split(".")[0])), [5, 7, 14, 12, 6, 8, 7, 12, 7, 7, 5, 8, 11, 9, 7, 14, 9, 5]);
    for (const section of ["164.308", "164.310", "164.312", "164.314", "164.316"])
      assert.ok(
        ids("hipaa").some((c) => c.startsWith(section)),
        `HIPAA ${section} is missing`,
      );
  });

  test("controls are unique, in a known group, name real checks, and say what one without checks is about and what to show", () => {
    for (const id of FRAMEWORK_IDS) {
      const fw = FRAMEWORKS[id];
      assert.equal(fw.info.id, id);
      assert.equal(new Set(fw.controls.map((c) => c.id)).size, fw.controls.length, `${id} repeats a control`);
      for (const c of fw.controls) {
        assert.ok(fw.groups.includes(c.group), `${id} ${c.id}: unknown group`);
        for (const k of c.checks ?? []) assert.ok(exists(k), `${id} ${c.id} names unknown check ${k}`);
        if (!checksOf(c).length) {
          assert.ok(c.note, `${id} ${c.id} has no checks, so it needs a note saying what it's about`);
          assert.ok(c.evidence, `${id} ${c.id} has no checks, so it needs to say what to show`);
        }
      }
    }
  });

  test("a control about configuration says what is still to show, and what settles it is among its checks", () => {
    for (const id of FRAMEWORK_IDS)
      for (const c of FRAMEWORKS[id].controls) {
        const all = checksOf(c);
        for (const k of c.settles ?? []) assert.ok(all.includes(k), `${id} ${c.id} is settled by ${k}, which isn't one of its checks`);
        if (c.configuration) assert.ok(c.evidence, `${id} ${c.id}: without evidence to show, a control needs no "configuration"`);
        if (!all.length || (c.evidence && !c.configuration)) continue;
        assert.ok(c.topics?.length || c.settles?.length, `${id} ${c.id} names no topic, so it has to say which of its checks settle it`);
        // Everything it needs answered can be, by the checks of one platform alone.
        const needed = [...(c.topics ?? []).map((t) => TOPICS[t].settles ?? TOPICS[t].checks), ...(c.settles ? [c.settles] : [])];
        assert.ok(
          PROVIDERS.some((p) => needed.every((ks) => ks.some((k) => providerOfCheck(k) === p))),
          `${id} ${c.id} can't be compliant on any single platform`,
        );
      }
    for (const [id, t] of Object.entries(TOPICS))
      for (const k of t.settles ?? []) assert.ok(t.checks.includes(k), `${id} is settled by ${k}, which it doesn't list`);
  });

  test("a check knows the controls it gives evidence for", () => {
    const mfa = controlsOfCheck("AID-001");
    assert.ok(mfa.iso27001?.includes("8.5"));
    assert.ok(mfa["pci-dss"]?.includes("8.4"));
    assert.deepEqual(controlsOfCheck("COST-001"), {});
    assert.ok(controlsOfCheck("WAF-009")["pci-dss"]?.includes("11.6"), "Page Shield is evidence for payment page monitoring");
  });
});

describe("statuses", () => {
  // A made-up framework, so the rules are tested apart from any standard's mapping.
  const fw = {
    ...FRAMEWORKS.iso27001,
    groups: ["g"],
    controls: [
      { id: "whole", group: "g", title: "Checks cover all of it", checks: ["AID-001", "AID-003"] },
      { id: "part", group: "g", title: "Part of it isn't configuration", checks: ["AID-001"], evidence: "The policy." },
      { id: "paper", group: "g", title: "Policy", note: "A policy.", evidence: "The policy." },
      { id: "other", group: "g", title: "Another platform", checks: ["GID-001"] },
    ],
  };
  type Status = Finding["status"];
  const finding = (checkId: string, severity: Finding["severity"], status: Status = "open", firstSeen = "2026-12-01T00:00:00Z", accountId = "a1") =>
    ({ checkId, status, settled: status === "accepted" || status === "false_positive", severity, firstSeen, accountId }) as Finding;
  const ran = { "AID-001": { evaluated: 1, failed: 0 }, "AID-003": { evaluated: 4, failed: 0 } };
  const account = (over: Partial<AssessInput["accounts"][number]> = {}) => ({
    id: "a1",
    name: "One",
    provider: "aws" as const,
    entity: null,
    stats: ran,
    coverage: [],
    ...over,
  });
  const input = (over: Partial<AssessInput> = {}): AssessInput => ({ accounts: [account()], findings: [], disabled: new Set(), ...over });
  const reasons = (i: AssessInput) => Object.fromEntries(assess(fw, i).controls.map((c) => [c.id, c.reason]));
  const gap = { key: "credentialReport", label: "Credential report", ok: false, permission: "iam:GenerateCredentialReport", skippedChecks: ["AID-003"] };

  test("compliant needs every check to hold and to cover the whole requirement", () => {
    assert.deepEqual(reasons(input()), { whole: "met", part: "needs_evidence", paper: "out_of_scope", other: "nothing_to_check" });
    const { controls, counts } = assess(fw, input());
    for (const c of controls) assert.equal(c.status, CONTROL_REASON_INFO[c.reason].status);
    assert.deepEqual(counts, { not_compliant: 0, partial: 0, compliant: 1, undetermined: 3 });
    assert.deepEqual(Object.keys(counts), [...CONTROL_STATUSES]);
  });

  test("a requirement about configuration is compliant with its evidence still listed, and by nothing less than its checks", () => {
    const mainly = {
      ...fw,
      controls: [
        {
          id: "config",
          group: "g",
          title: "Mainly configuration",
          checks: ["AID-001", "AID-003"],
          settles: ["AID-003"],
          configuration: true as const,
          evidence: "The same on laptops.",
        },
      ],
    };
    const of = (i: AssessInput) => assess(mainly, i).controls[0]!;
    const held = of(input());
    assert.deepEqual([held.status, held.reason, held.evidence], ["compliant", "met_by_configuration", "The same on laptops."]);
    assert.equal(of(input({ findings: [finding("AID-001", "low")] })).status, "partial");
    assert.equal(of(input({ findings: [finding("AID-001", "low", "accepted")] })).status, "partial");
    assert.equal(of(input({ accounts: [account({ coverage: [gap] })] })).reason, "no_permission");
    assert.equal(
      of(input({ accounts: [account({ stats: { "AID-001": { evaluated: 1, failed: 0 } } })] })).reason,
      "partly_checked",
      "what settles it judged nothing",
    );
  });

  test("a check beside the point doesn't answer for its topic", () => {
    const cloudflare = account({ provider: "cloudflare", stats: { "MON-002": { evaluated: 1, failed: 0 } } });
    const logging = assess(FRAMEWORKS.iso27001, input({ accounts: [cloudflare] })).controls.find((c) => c.id === "8.15")!;
    assert.equal(logging.reason, "partly_checked", "a log delivery that works doesn't say an audit trail is kept");
    assert.deepEqual(
      logging.topics.map((t) => [t.id, t.unanswered]),
      [
        ["logging", true],
        ["log-retention", false],
      ],
      "only what it asks is missing",
    );
    const root = assess(FRAMEWORKS["pci-dss"], input({ accounts: [account({ stats: { "AID-001": { evaluated: 1, failed: 0 } } })] })).controls;
    assert.equal(root.find((c) => c.id === "8.4")!.reason, "partly_checked", "the root user's MFA says nothing about everyone else's");
  });

  test("one small platform can't make a requirement of several topics compliant", () => {
    const wide = { ...fw, controls: [{ id: "two", group: "g", title: "Two topics", topics: ["mfa" as const, "encryption-at-rest" as const] }] };
    const of = (stats: AssessInput["accounts"][number]["stats"]) => assess(wide, input({ accounts: [account({ stats })] })).controls[0]!.reason;
    assert.equal(of(ran), "partly_checked", "nothing of the second topic was judged");
    assert.equal(of({ ...ran, "AEC-002": { evaluated: 1, failed: 0 } }), "met");
  });

  test("a critical or high finding is a no; medium and low ones are partial while another check holds", () => {
    assert.equal(reasons(input({ findings: [finding("AID-003", "high")] })).whole, "serious");
    const minor = reasons(input({ findings: [finding("AID-001", "medium")] }));
    assert.equal(minor.whole, "minor");
    assert.equal(minor.part, "none_hold", "its only check fails");
  });

  test("accepted risk is partial, never compliant, and a false positive doesn't count", () => {
    const accepted = assess(fw, input({ findings: [finding("AID-001", "high", "accepted")] }));
    assert.equal(accepted.controls[0]!.reason, "accepted");
    assert.equal(accepted.controls[0]!.accepted, 1);
    assert.equal(reasons(input({ findings: [finding("AID-001", "high", "false_positive")] })).whole, "met");
  });

  test("a check that couldn't run leaves a control undetermined, unless an open finding already decides it", () => {
    const blocked = [account({ stats: { "AID-001": { evaluated: 1, failed: 0 } }, coverage: [gap] })];
    assert.equal(reasons(input({ accounts: blocked })).whole, "no_permission");
    assert.equal(reasons(input({ disabled: new Set(["AID-003"]) })).whole, "turned_off");
    assert.equal(reasons(input({ accounts: blocked, findings: [finding("AID-001", "high")] })).whole, "serious");
    assert.equal(reasons(input({ accounts: [account({ stats: {} })] })).whole, "nothing_to_check", "nothing ran, so nothing passes");
  });

  test("fixes say where each is the only thing open, and put what makes most requirements not compliant first", () => {
    const { controls } = assess(fw, input({ findings: [finding("AID-001", "high", "open", "2026-11-01T00:00:00Z"), finding("AID-003", "medium")] }));
    const fixes = fixesFor(controls);
    assert.deepEqual(
      fixes.map((f) => [f.check.id, f.controls, f.alone]),
      [
        ["AID-001", ["whole", "part"], ["part"]],
        ["AID-003", ["whole"], []],
      ],
    );
    assert.equal(controls[0]!.since, "2026-11-01T00:00:00Z", "the oldest open finding");
  });

  test("gaps name the permission, the accounts and the requirements waiting for it, and nothing already decided", () => {
    const accounts = [account({ coverage: [gap] }), account({ id: "a2", name: "Two", coverage: [gap] })];
    const gaps = gapsFor(assess(fw, input({ accounts })).controls, accounts);
    assert.equal(gaps.length, 1);
    assert.equal(gaps[0]!.permission, gap.permission);
    assert.deepEqual(
      gaps[0]!.accounts.map((a) => a.name),
      ["One", "Two"],
    );
    assert.deepEqual(gaps[0]!.controls, ["whole"]);
    const decided = assess(fw, input({ accounts, findings: [finding("AID-001", "high")] }));
    assert.deepEqual(gapsFor(decided.controls, accounts), []);
  });

  test("each account is judged on its own findings, the one furthest behind first", () => {
    const accounts = [account(), account({ id: "a2", name: "Two" })];
    const rows = accountsFor(fw, input({ accounts, findings: [finding("AID-003", "high", "open", undefined, "a2")] }));
    assert.deepEqual(
      rows.map((r) => [r.name, r.failing, r.counts.compliant]),
      [
        ["Two", ["whole"], 0],
        ["One", [], 1],
      ],
    );
  });

  test("every framework's standing is what assessing it gives", () => {
    const i = input({ findings: [finding("AID-001", "critical")] });
    const all = standings(i);
    for (const id of FRAMEWORK_IDS) assert.deepEqual(all[id], assess(FRAMEWORKS[id], i).counts, id);
  });
});

describe("API", () => {
  let restore: () => void;
  before(() => {
    restore = installMockCloudflare();
  });
  after(() => restore());

  test("the checklist follows the scanned accounts and current triage, and exports as CSV", async () => {
    const { call, json, scanner, cleanup } = makeApp({ configured: true });
    const empty = await json("/api/compliance");
    assert.equal(empty.scan, null);
    await scanner.start("test").done;

    const iso = await json("/api/compliance");
    assert.equal(iso.framework.id, "iso27001");
    assert.equal(iso.controls.length, 93);
    assert.deepEqual(
      iso.frameworks.map((f: { id: string }) => f.id),
      [...FRAMEWORK_IDS],
    );
    for (const c of iso.controls) for (const k of c.checks) assert.equal(k.provider, "cloudflare", `${c.id} lists ${k.id}, not a Cloudflare check`);
    assert.ok(
      iso.controls.some((c: { status: string }) => c.status === "not_compliant"),
      "the mock account fails something",
    );
    assert.equal(iso.controls.find((c: { id: string }) => c.id === "7.1").reason, "out_of_scope");
    assert.deepEqual(iso.frameworks[0].counts, iso.counts);
    assert.ok(iso.fixes.length > 0 && iso.fixes[0].controls.length > 0);
    assert.deepEqual(
      iso.accounts.map((a: { id: string; counts: unknown }) => [a.id, a.counts]),
      [[MOCK_ACCOUNT, iso.counts]],
      "one account stands as the view does",
    );

    // Accepting every finding behind a failing control leaves it partial at best: an accepted risk is still there.
    const failing = iso.controls.find((c: { status: string; checks: { open: number }[] }) => c.status === "not_compliant");
    const { findings } = await json("/api/findings");
    const ids = new Set(failing.checks.map((k: { id: string }) => k.id));
    const fingerprints = findings.filter((f: Finding) => ids.has(f.checkId)).map((f: Finding) => f.fingerprint);
    assert.equal((await call("/api/triage", { method: "POST", body: JSON.stringify({ fingerprints, status: "accepted" }) })).status, 200);
    const after = (await json("/api/compliance")).controls.find((c: { id: string }) => c.id === failing.id);
    assert.ok(["partial", "undetermined"].includes(after.status), after.status);
    assert.ok(after.accepted > 0);

    const pci = await json(`/api/compliance?framework=pci-dss&scope=a:${MOCK_ACCOUNT}`);
    assert.equal(pci.framework.id, "pci-dss");
    assert.equal((await call("/api/compliance?framework=nope")).status, 400);

    const csv = await call("/api/export/compliance.csv?framework=pci-dss");
    assert.equal(csv.status, 200);
    assert.match(csv.headers.get("content-disposition") || "", /keelson-pci-dss-/);
    const text = await csv.text();
    assert.match(text, /^﻿?requirement,title,group,status,reason/);
    assert.equal(text.trim().split("\r\n").length, FRAMEWORKS["pci-dss"].controls.length + 1);
    cleanup();
  });
});
