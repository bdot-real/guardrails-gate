import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

export type Outcome = "blocked" | "human_review" | "engineering" | "team" | "personal";
export type DataClass = "none" | "internal" | "client";
export type Source = "gitleaks" | "osv-scanner" | "semgrep" | "ai-reviewer";
export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";

export interface Finding {
  source: Source;
  kind: "secret" | "vulnerability" | "code";
  severity: Severity;
  file: string;
  line: number | null;
  summary: string;
}

/** What the code appears to do, as opposed to what the submitter declared. */
export interface Observed {
  data_classes: DataClass[];
  systems: string[];
  writes_core_system: boolean;
  client_facing_output: boolean;
}

export interface PolicyInput {
  declaration: {
    users: number;
    data_class: DataClass;
    systems: string[];
    writes_core_system: boolean;
    client_facing_output: boolean;
  };
  evidence: Partial<Record<Source, { status: "complete" | "incomplete"; confidence?: "low" | "medium" | "high"; data_age_days?: number | null }>>;
  findings: Finding[];
  observed: Observed;
}

export interface Decision {
  outcome: Outcome;
  matched_rules: string[];
  reasons: { rule: string; outcome: Outcome; reason: string }[];
  policy_version: string;
}

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const OUTCOMES = new Set(["blocked", "human_review", "engineering", "team", "personal"]);

/** Evaluate the policy. If OPA itself fails, the outcome is human review (ADR 0006). */
export async function decide(input: unknown, opa = process.env.OPA_PATH ?? `${ROOT}.tools/opa`): Promise<Decision> {
  try {
    return await evaluate(input, opa);
  } catch (err) {
    const reason = `policy engine failed: ${err instanceof Error ? err.message : String(err)}`;
    return {
      outcome: "human_review",
      matched_rules: [],
      reasons: [{ rule: "engine", outcome: "human_review", reason }],
      policy_version: "unknown",
    };
  }
}

function evaluate(input: unknown, opa: string): Promise<Decision> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      opa,
      ["eval", "--format", "json", "--stdin-input", "--data", `${ROOT}policy/gate.rego`, "data.gate.decision"],
      { timeout: 10_000 },
    );
    let out = "";
    let err = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.stdin.on("error", () => {}); // a spawn failure is reported by "error" below
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) return reject(new Error(`opa exited ${code}: ${(err || out).slice(0, 500)}`));
      try {
        const value = JSON.parse(out).result?.[0]?.expressions?.[0]?.value;
        if (!OUTCOMES.has(value?.outcome)) throw new Error("opa returned no valid decision");
        resolve(value);
      } catch (e) {
        reject(e);
      }
    });
    child.stdin.end(JSON.stringify(input));
  });
}
