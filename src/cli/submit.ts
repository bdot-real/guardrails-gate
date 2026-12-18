// npm run submit -- tool.zip --submitter ana@example.com --purpose "Tidy notes" --users 1 --data-class none
//   [--system crm]... [--writes-core-system] [--client-facing]
// New version of an earlier one: npm run submit -- tool.zip --submitter ana@example.com --submission <id>
// Waits for the decision and prints it. Needs DATABASE_URL and a running worker.
import { readFile } from "node:fs/promises";
import { setTimeout as sleep } from "node:timers/promises";
import { parseArgs } from "node:util";
import pg from "pg";
import { IntakeError } from "../intake/intake.ts";
import { submit } from "../intake/submit.ts";
import type { DataClass } from "../policy/decide.ts";
import type { System } from "../systems.ts";

const { values: v, positionals: [file] } = parseArgs({
  allowPositionals: true,
  options: {
    submitter: { type: "string" }, submission: { type: "string" }, purpose: { type: "string" }, users: { type: "string" },
    "data-class": { type: "string" }, system: { type: "string", multiple: true, default: [] },
    "writes-core-system": { type: "boolean", default: false }, "client-facing": { type: "boolean", default: false },
  },
});
const users = Number(v.users);
const declared = v.purpose && Number.isInteger(users) && users >= 1 && ["none", "internal", "client"].includes(v["data-class"] ?? "");
if (!file || !v.submitter || !(v.submission || declared)) {
  console.error("Usage: see the top of src/cli/submit.ts");
  process.exit(2);
}

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
try {
  const data = process.env.GATE_DATA ?? new URL("../../data", import.meta.url).pathname;
  const { submissionId, versionId } = await submit(pool, data, v.submitter, await readFile(file), v.submission
    ? { submissionId: v.submission }
    : {
      purpose: v.purpose!, users, dataClass: v["data-class"] as DataClass, systems: v.system as System[], // submit() refuses unknown names
      writesCoreSystem: v["writes-core-system"], clientFacingOutput: v["client-facing"],
    });
  console.log(`submission ${submissionId}`);
  for (;;) {
    const { rows: [d] } = await pool.query("SELECT outcome, reasons FROM decision WHERE version_id = $1", [versionId]);
    if (d) {
      console.log(d.outcome);
      for (const r of d.reasons) console.log(`  ${r.rule}: ${r.reason}`);
      const { rows } = await pool.query(
        "SELECT file, line, summary FROM finding WHERE version_id = $1 AND severity IN ('critical', 'high', 'unknown') ORDER BY file, line", [versionId]);
      for (const f of rows) console.log(`  ${f.file}${f.line ? `:${f.line}` : ""}  ${f.summary}`);
      const { rows: [review] } = await pool.query("SELECT summary, observations FROM review WHERE version_id = $1", [versionId]);
      if (review) console.log(`AI summary: ${review.summary}`);
      for (const o of review?.observations ?? []) console.log(`  ${o.file}${o.line ? `:${o.line}` : ""}  ${o.fact}: ${o.why}`);
      break;
    }
    await sleep(500);
  }
} catch (err) {
  if (!(err instanceof IntakeError)) throw err;
  console.error(err.message);
  process.exitCode = 1;
} finally {
  await pool.end();
}
