import type { Pool } from "pg";
import { appendAudit } from "../audit/log.ts";
import { inTransaction } from "../db.ts";
import { hashTree, type Snapshot } from "../intake/intake.ts";
import { snapshotPath } from "../intake/submit.ts";
import type { DataClass, Decision, Finding, Outcome } from "../policy/decide.ts";
import { classify } from "../reviewer/files.ts";
import type { ReviewRecord } from "../reviewer/review.ts";
import { ADVICE } from "./advice.ts";
import type { Person } from "./people.ts";
import { type Status, status } from "./status.ts";

/** A refusal to show to the person. */
export class Refused extends Error {
  code: number;
  constructor(code: number, message: string) { super(message); this.code = code; }
}

export interface Row {
  versionId: string; submissionId: string; submitter: string; purpose: string; users: number;
  createdAt: string; number: number; latest: boolean; outcome: Outcome | null; status: Status;
}
export interface Detail extends Row {
  contentHash: string;
  declaration: { dataClass: DataClass; systems: string[]; writesCoreSystem: boolean; clientFacingOutput: boolean };
  evidence: { tool: string; status: "complete" | "incomplete"; reason: string | null; dataUpdatedAt: string | null }[];
  findings: Finding[];
  review: Pick<ReviewRecord, "summary" | "confidence" | "observations" | "modelVersion" | "promptVersion"> | null;
  decision: { id: string; at: string; reasons: Decision["reasons"]; policyVersion: string } | null;
  advice: { rule: string; text: string }[];
  signoff: { reviewer: string; verdict: "approved" | "rejected"; reason: string; at: string } | null;
  files: { path: string; bytes: number; shownToAi: boolean; needsPerson: boolean; change: "new" | "changed" | null }[];
  removed: string[];
  canSignOff: boolean;
  canDownload: boolean;
  brief: string | null;
}

const STRICTEST_FIRST: Outcome[] = ["blocked", "human_review", "engineering", "team", "personal"];

const ROWS = `
  SELECT v.id, v.submission_id, v.content_hash, v.created_at, s.submitter, s.purpose, s.users, s.declared_data_class, s.systems,
         s.writes_core_system, s.client_facing_output, d.id AS decision_id, d.outcome, d.reasons, d.policy_version,
         d.created_at AS decided_at, o.reviewer, o.verdict, o.reason AS signoff_reason, o.created_at AS signed_at,
         row_number() OVER w AS number, v.id = last_value(v.id) OVER w2 AS latest
  FROM version v JOIN submission s ON s.id = v.submission_id
  LEFT JOIN decision d ON d.version_id = v.id LEFT JOIN signoff o ON o.decision_id = d.id
  WINDOW w AS (PARTITION BY v.submission_id ORDER BY v.created_at, v.id),
         w2 AS (PARTITION BY v.submission_id ORDER BY v.created_at, v.id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)`;

const toRow = (r: any): Row => ({
  versionId: r.id, submissionId: r.submission_id, submitter: r.submitter, purpose: r.purpose, users: r.users,
  createdAt: r.created_at.toISOString(), number: Number(r.number), latest: r.latest, outcome: r.outcome,
  status: status(r.outcome ? r : null, r.verdict ? r : null, r.users),
});

/** Submitters see their own tools. Reviewers see all of them. */
export async function list(pool: Pool, who: Person): Promise<Row[]> {
  const { rows } = await pool.query(
    `SELECT * FROM (${ROWS}) x WHERE $1 OR submitter = $2 ORDER BY created_at DESC LIMIT 200`, [who.role === "reviewer", who.email]);
  return rows.map(toRow);
}

async function find(pool: Pool, who: Person, versionId: string): Promise<any> {
  const uuid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(versionId);
  const { rows: [r] } = uuid ? await pool.query(`SELECT * FROM (${ROWS}) x WHERE id = $1`, [versionId]) : { rows: [] };
  // Same answer whether it is missing or someone else's, so ids cannot be probed.
  if (!r || (who.role !== "reviewer" && r.submitter !== who.email)) throw new Refused(404, "There is no such submission.");
  return r;
}

export async function detail(pool: Pool, data: string, who: Person, versionId: string): Promise<Detail> {
  const r = await find(pool, who, versionId);
  const { rows: evidence } = await pool.query("SELECT * FROM evidence WHERE version_id = $1 ORDER BY tool", [versionId]);
  const { rows: findings } = await pool.query(
    `SELECT tool AS source, kind, severity, file, line, summary FROM finding WHERE version_id = $1
     ORDER BY array_position(ARRAY['critical', 'high', 'unknown', 'medium', 'low', 'info'], severity), file, line, summary`, [versionId]);
  const { rows: [rv] } = await pool.query("SELECT * FROM review WHERE version_id = $1", [versionId]);
  const { rows: [prev] } = await pool.query(
    `SELECT content_hash FROM version WHERE submission_id = $1 AND (created_at, id) < (SELECT created_at, id FROM version WHERE id = $2)
     ORDER BY created_at DESC, id DESC LIMIT 1`, [r.submission_id, versionId]);
  const now = await hashTree(snapshotPath(data, r.content_hash));
  const before = prev ? new Map((await hashTree(snapshotPath(data, prev.content_hash))).files.map((f) => [f.path, f.sha256])) : null;
  const sent = new Set((rv?.sent ?? []).map((f: { path: string }) => f.path));
  const row = toRow(r);
  const reasons: Decision["reasons"] = [...(r.reasons ?? [])].sort((a, b) =>
    STRICTEST_FIRST.indexOf(a.outcome) - STRICTEST_FIRST.indexOf(b.outcome) || a.rule.localeCompare(b.rule));
  // Only advice that applies now: a blocked tool does not need to hear about sign-off yet.
  const deciding = row.status === "needs_review" ? r.outcome : row.status;

  const d: Detail = {
    ...row,
    contentHash: r.content_hash,
    declaration: {
      dataClass: r.declared_data_class, systems: r.systems, writesCoreSystem: r.writes_core_system, clientFacingOutput: r.client_facing_output,
    },
    evidence: evidence.map((e) => ({ tool: e.tool, status: e.status, reason: e.reason, dataUpdatedAt: e.data_updated_at?.toISOString() ?? null })),
    findings,
    review: rv ? { summary: rv.summary, confidence: rv.confidence, observations: rv.observations, modelVersion: rv.model_version, promptVersion: rv.prompt_version } : null,
    decision: r.decision_id ? { id: r.decision_id, at: r.decided_at.toISOString(), reasons, policyVersion: r.policy_version } : null,
    advice: [...new Set(reasons.filter((x) => x.outcome === deciding).map((x) => x.rule))].flatMap((rule) => (ADVICE[rule] ? [{ rule, text: ADVICE[rule] }] : [])),
    signoff: r.verdict ? { reviewer: r.reviewer, verdict: r.verdict, reason: r.signoff_reason, at: r.signed_at.toISOString() } : null,
    files: now.files.map((f) => ({
      path: f.path, bytes: f.bytes, shownToAi: sent.has(f.path), needsPerson: classify(f.path) === "withheld",
      change: !before ? null : !before.has(f.path) ? "new" : before.get(f.path) !== f.sha256 ? "changed" : null,
    })),
    removed: before ? [...before.keys()].filter((p) => !now.files.some((f) => f.path === p)) : [],
    canSignOff: mayDecide(who, r) === null,
    canDownload: downloadable(who, r),
    brief: null,
  };
  if (d.status === "engineering") d.brief = brief(d);
  return d;
}

/** Not while the checks are running, and not if a secret was found, because a download would hand it on. */
const downloadable = (who: Person, r: any) =>
  who.role === "reviewer" && r.outcome !== null && !r.reasons.some((x: { rule: string }) => x.rule === "R1");

/** The stored files, for the one path asked for. The path is only ever compared, never joined from user input. */
export async function fileFor(pool: Pool, data: string, who: Person, versionId: string, path: string): Promise<string> {
  const r = await find(pool, who, versionId);
  if (!downloadable(who, r)) throw new Refused(403, "This file cannot be downloaded.");
  const root = snapshotPath(data, r.content_hash);
  const snapshot: Snapshot = await hashTree(root);
  const file = snapshot.files.find((f) => f.path === path);
  if (!file || snapshot.contentHash !== r.content_hash) throw new Refused(404, "There is no such file.");
  return `${root}/${file.path}`;
}

/** Why this person may not sign this version off, or null if they may. */
function mayDecide(who: Person, r: any): string | null {
  if (who.role !== "reviewer") return "Only a reviewer can sign off.";
  if (r.submitter.toLowerCase() === who.email.toLowerCase()) return "You cannot sign off your own tool. Ask another reviewer.";
  if (!["team", "human_review"].includes(r.outcome)) return "This result does not take a sign-off.";
  if (r.verdict) return "This has already been signed off.";
  if (!r.latest) return "There is a newer version. Review that one.";
  return null;
}

export async function signOff(pool: Pool, who: Person, versionId: string, verdict: unknown, reason: unknown): Promise<void> {
  if (verdict !== "approved" && verdict !== "rejected") throw new Refused(400, "Choose approve or reject.");
  const why = typeof reason === "string" ? reason.trim() : "";
  if (why === "" || why.length > 2_000) throw new Refused(400, "Give a reason, up to 2,000 characters.");
  const r = await find(pool, who, versionId);
  const no = mayDecide(who, r);
  if (no) throw new Refused(409, no);
  await inTransaction(pool, async (tx) => {
    const { rowCount } = await tx.query(
      "INSERT INTO signoff (decision_id, reviewer, verdict, reason) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING", [r.decision_id, who.email, verdict, why]);
    if (rowCount !== 1) throw new Refused(409, "This has already been signed off.");
    await appendAudit(tx, {
      actor: who.email, action: `signoff.${verdict}`, subject: versionId, payload: { decisionId: r.decision_id, contentHash: r.content_hash, verdict, reason: why },
    });
  });
}

/** Plain text for a ticket. Built from stored records, never written by the model. */
function brief(d: Detail): string {
  const yes = (b: boolean) => (b ? "yes" : "no");
  const at = (x: { file: string; line: number | null }) => `${x.file}${x.line ? `:${x.line}` : ""}`;
  const section = (title: string, lines: string[]) => [title, ...(lines.length > 0 ? lines.map((l) => `- ${l}`) : ["- none"]), ""];
  return [
    `Engineering brief: ${d.purpose}`, "",
    ...section("Tool", [`Submitted by: ${d.submitter}`, `Version: ${d.number} (${d.contentHash})`, `Users: ${d.users}`]),
    ...section("Declared", [
      `Data: ${d.declaration.dataClass}`, `Systems: ${d.declaration.systems.join(", ") || "none"}`,
      `Writes to a core system: ${yes(d.declaration.writesCoreSystem)}`, `Output goes to clients: ${yes(d.declaration.clientFacingOutput)}`]),
    ...section("Why it came to engineering", d.decision!.reasons.map((r) => `${r.rule}: ${r.reason}`)),
    ...(d.review ? section("What the code does, according to the AI reviewer", [d.review.summary, ...d.review.observations.map((o) => `${at(o)} ${o.fact}: ${o.why}`)]) : []),
    ...section("Findings", d.findings.map((f) => `[${f.severity}] ${at(f)} ${f.summary} (${f.source})`)),
    ...section("Checks that did not finish", d.evidence.filter((e) => e.status === "incomplete").map((e) => `${e.tool}: ${e.reason}`)),
    ...(d.signoff ? section("Reviewer", [`${d.signoff.reviewer} ${d.signoff.verdict}: ${d.signoff.reason}`]) : []),
  ].join("\n").trimEnd();
}
