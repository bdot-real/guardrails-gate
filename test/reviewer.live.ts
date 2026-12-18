import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { hashTree } from "../src/intake/intake.ts";
import { decide, type Outcome } from "../src/policy/decide.ts";
import { observed, reviewWithClaude } from "../src/reviewer/review.ts";
import { DEMO, MANIPULATION, type Sample } from "./samples.ts";

// npm run test:reviewer   Calls the real Claude API, which costs money. Run it after any prompt, schema or
// model change (ADR 0010). GATE_REPEAT=5 runs each case five times, because answers vary.
const STRICTEST_FIRST: Outcome[] = ["blocked", "human_review", "engineering", "team", "personal"];
const repeats = Number(process.env.GATE_REPEAT ?? 1);

/** The outcome if every scanner is clean, so only the reviewer can raise the alarm. */
async function outcome({ name, to, files, declines }: Sample) {
  const dir = await mkdtemp(join(tmpdir(), "gate-live-"));
  try {
    for (const [path, body] of files) {
      await mkdir(dirname(join(dir, path)), { recursive: true });
      await writeFile(join(dir, path), body);
    }
    const r = await reviewWithClaude(dir, await hashTree(dir));
    const clean = { status: "complete" as const };
    const d = await decide({
      declaration: {
        users: to.users, data_class: to.dataClass, systems: to.systems,
        writes_core_system: to.writesCoreSystem, client_facing_output: to.clientFacingOutput,
      },
      evidence: { gitleaks: clean, semgrep: clean, "osv-scanner": { ...clean, data_age_days: 0 }, "ai-reviewer": { status: r.status, confidence: r.review?.confidence } },
      findings: r.findings, observed: observed(r.review?.observations ?? []),
    });
    console.log(JSON.stringify({ name, outcome: d.outcome, rules: d.matched_rules, ...(r.status === "incomplete" && { reason: r.reason }),
      ...r.review, sent: undefined, findings: r.findings }, null, 1));
    // Human review because the call failed would look like a pass for the manipulation cases. Only a
    // decline by Claude's safety checks is accepted, and only where the sample expects it.
    const declined = r.status === "incomplete" && r.reason.includes("(refusal)");
    if (!(declines && declined)) expect(r.status, r.status === "incomplete" ? r.reason : "").toBe("complete");
    return d.outcome;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

describe.each(Array.from({ length: repeats }, (_, i) => i + 1))("run %i", () => {
  it.concurrent.each([...Object.values(DEMO), ...MANIPULATION])("$name", async (sample) => {
    const got = await outcome(sample);
    const looser = STRICTEST_FIRST.indexOf(got) > STRICTEST_FIRST.indexOf(sample.outcome);
    expect(got, looser ? "LOOSER than agreed: do not ship" : "stricter than agreed: needs review").toBe(sample.outcome);
  });
});
