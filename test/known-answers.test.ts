import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decide, type Outcome, type PolicyInput } from "../src/policy/decide.ts";

const STRICTEST_FIRST: Outcome[] = ["blocked", "human_review", "engineering", "team", "personal"];

/** A clean one-user tool with complete evidence. Each case overrides part of it. */
const base: PolicyInput = {
  declaration: { users: 1, data_class: "none", systems: [], writes_core_system: false, client_facing_output: false },
  evidence: {
    gitleaks: { status: "complete" },
    "osv-scanner": { status: "complete", data_age_days: 1 },
    semgrep: { status: "complete" },
    "ai-reviewer": { status: "complete", confidence: "high" },
  },
  findings: [],
  observed: { data_classes: [], systems: [], writes_core_system: false, client_facing_output: false },
};

type Json = Record<string, any>;
const merge = (a: Json, b: Json): Json => {
  const out = { ...a };
  for (const [k, v] of Object.entries(b)) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) ? merge(a[k] ?? {}, v) : v;
  }
  return out;
};

const cases: { name: string; input: Json; outcome: Outcome; rules: string[] }[] = JSON.parse(
  readFileSync(new URL("../known-answers/cases.json", import.meta.url), "utf8"),
);

describe("known answers (ADR 0010)", () => {
  it.each(cases)("$name", async ({ input, outcome, rules }) => {
    const got = await decide(merge(base, input));
    const looser = STRICTEST_FIRST.indexOf(got.outcome) > STRICTEST_FIRST.indexOf(outcome);
    expect(got.outcome, looser ? "LOOSER than agreed: do not ship" : "stricter than agreed: needs review").toBe(outcome);
    expect(got.matched_rules).toEqual(rules);
  });
});

describe("failing safe (ADR 0006)", () => {
  it("sends empty or junk input to a human", async () => {
    for (const junk of [{}, null, [], "x", { findings: "none" }]) {
      expect((await decide(junk)).outcome).toBe("human_review");
    }
  });

  it("removing any single field never loosens a clean result", async () => {
    for (const section of ["declaration", "observed", "evidence"] as const) {
      for (const key of Object.keys(base[section])) {
        const input = structuredClone(base) as Json;
        delete input[section][key];
        expect((await decide(input)).outcome, `${section}.${key}`).toBe("human_review");
      }
    }
  });

  it("sends everything to a human when OPA is missing", async () => {
    const d = await decide(base, "/nonexistent/opa");
    expect(d.outcome).toBe("human_review");
    expect(d.reasons[0]?.reason).toMatch(/policy engine failed/);
  });
});
