import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import type { Pool, PoolClient } from "pg";
import { appendAudit } from "../audit/log.ts";
import { inTransaction } from "../db.ts";
import { hashTree, type Snapshot } from "../intake/intake.ts";
import { snapshotPath } from "../intake/submit.ts";
import { claim, enqueue, failAbandoned, finish, type Job, MAX_ATTEMPTS, REVIEW_JOB, SCAN_JOBS, type ScanJob } from "../jobs/queue.ts";
import { type Decision, decide, type PolicyInput, type Source } from "../policy/decide.ts";
import { observed, reviewOff, reviewWithClaude } from "../reviewer/review.ts";
import type { ScanResult } from "../scanners/reports.ts";
import { scanCode, scanDependencies, scanSecrets } from "../scanners/run.ts";

export type Scan = (tree: string, snapshot: Snapshot, work: string) => Promise<ScanResult>;

export interface Context {
  pool: Pool;
  data: string;
  scans: Record<ScanJob, Scan>;
  retryDelaySeconds?: number;
}

export const realScans = (data: string, aiReview: boolean): Context["scans"] => ({
  scan_secrets: (tree, snapshot, work) => scanSecrets(tree, snapshot, work, data),
  scan_code: (tree, _snapshot, work) => scanCode(tree, work, data),
  scan_dependencies: (tree, snapshot, work) => scanDependencies(tree, snapshot, work, data),
  review_ai: (tree, snapshot) => (aiReview ? reviewWithClaude(tree, snapshot) : reviewOff()),
});

const TOOL: Record<ScanJob, Source> = { scan_secrets: "gitleaks", scan_code: "semgrep", scan_dependencies: "osv-scanner", review_ai: "ai-reviewer" };
const ACTOR = "gate-worker";

/** Do one job. Returns false when there is nothing to do. */
export async function runOnce(ctx: Context): Promise<boolean> {
  while (await inTransaction(ctx.pool, (tx) => settleAbandoned(tx)));
  const job = await withClient(ctx.pool, (c) => claim(c));
  if (!job) return false;
  if (job.kind === "decide") await runDecide(ctx, job);
  else await runScan(ctx, job, job.kind);
  return true;
}

async function runScan(ctx: Context, job: Job, kind: ScanJob): Promise<void> {
  const result = await scan(ctx, job, kind);
  const retry = result.status === "incomplete" && result.retryable === true;
  await inTransaction(ctx.pool, async (tx) => {
    await lockVersion(tx, job.version_id);
    if (!(await finish(tx, job, !retry, ctx.retryDelaySeconds))) return; // another worker took over
    if (retry && job.attempts < MAX_ATTEMPTS) return;
    await recordEvidence(tx, job.version_id, result);
  });
}

async function scan(ctx: Context, job: Job, kind: ScanJob): Promise<ScanResult> {
  const work = await mkdtemp(join(tmpdir(), "gate-work-"));
  try {
    const { rows } = await ctx.pool.query("SELECT content_hash FROM version WHERE id = $1", [job.version_id]);
    const tree = snapshotPath(ctx.data, rows[0].content_hash);
    const snapshot = await hashTree(tree);
    if (snapshot.contentHash !== rows[0].content_hash) {
      return { tool: TOOL[kind], status: "incomplete", reason: "the stored files are not the ones that were submitted", findings: [] };
    }
    if (kind === REVIEW_JOB) {
      // The job is only queued after a clean secret scan. Checked again here, because this is where code leaves.
      const blocked = await reviewBlocked(ctx.pool, job.version_id);
      if (blocked) return { tool: TOOL[kind], status: "incomplete", reason: blocked, findings: [] };
    }
    return await ctx.scans[kind](tree, snapshot, work);
  } catch (err) {
    return { tool: TOOL[kind], status: "incomplete", retryable: true, reason: `could not run: ${(err as Error).message}`, findings: [] };
  } finally {
    await rm(work, { recursive: true, force: true }); // holds a copy of the submission
  }
}

/**
 * Two scans of one version can finish together. Each must see the other's result, or neither would
 * queue the decision. Always taken before the audit lock, so the two locks cannot deadlock.
 */
async function lockVersion(tx: PoolClient, versionId: string): Promise<void> {
  await tx.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [versionId]);
}

/** Why nothing may be sent to the AI reviewer, or null if the secret scan is complete and found nothing. */
async function reviewBlocked(db: Pool | PoolClient, versionId: string): Promise<string | null> {
  const { rows: [r] } = await db.query(
    `SELECT EXISTS (SELECT FROM evidence WHERE version_id = $1 AND tool = 'gitleaks' AND status = 'complete') AS scanned,
            EXISTS (SELECT FROM finding WHERE version_id = $1 AND kind = 'secret') AS secret`, [versionId]);
  if (r.secret) return "nothing was sent to the AI reviewer, because the code contains a secret";
  return r.scanned ? null : "nothing was sent to the AI reviewer, because the secret scan is incomplete";
}

/** Save one tool's evidence and, once nothing is outstanding, queue the decision. */
async function recordEvidence(tx: PoolClient, versionId: string, r: ScanResult): Promise<void> {
  const reason = r.status === "incomplete" ? r.reason : null;
  const updated = r.dbUpdatedAt && !Number.isNaN(Date.parse(r.dbUpdatedAt)) ? r.dbUpdatedAt : null;
  await tx.query("INSERT INTO evidence (version_id, tool, status, reason, data_updated_at) VALUES ($1, $2, $3, $4, $5)",
    [versionId, r.tool, r.status, reason, updated]);
  for (const f of r.findings) {
    await tx.query(
      "INSERT INTO finding (version_id, source, tool, kind, severity, file, line, summary) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
      [versionId, f.source === "ai-reviewer" ? "ai" : "scanner", f.source, f.kind, f.severity, f.file, f.line, f.summary]);
  }
  if (r.review) {
    await tx.query(
      "INSERT INTO review (version_id, summary, confidence, observations, sent, model_version, prompt_version) VALUES ($1, $2, $3, $4, $5, $6, $7)",
      [versionId, r.review.summary, r.review.confidence, JSON.stringify(r.review.observations), JSON.stringify(r.review.sent),
        r.review.modelVersion, r.review.promptVersion]);
  }
  let notReviewed: string | null = null;
  if (r.tool === "gitleaks") {
    notReviewed = await reviewBlocked(tx, versionId);
    if (!notReviewed) await enqueue(tx, versionId, REVIEW_JOB);
  }
  await appendAudit(tx, {
    actor: ACTOR, action: "evidence.recorded", subject: versionId,
    payload: { tool: r.tool, status: r.status, reason, dataUpdatedAt: updated, findings: r.findings, ...(r.review && { review: r.review }) },
  });
  if (notReviewed) {
    await recordEvidence(tx, versionId, { tool: "ai-reviewer", status: "incomplete", reason: notReviewed, findings: [] });
    return; // that call queued the decision if this was the last scan
  }
  const { rows } = await tx.query(
    "SELECT count(*)::int AS n FROM job WHERE version_id = $1 AND kind = ANY($2) AND state IN ('ready', 'running')",
    [versionId, [...SCAN_JOBS, REVIEW_JOB]]);
  if (rows[0].n === 0) await enqueue(tx, versionId, "decide");
}

interface Versions { model: string | null; prompt: string | null }

/** Everything the policy sees. Stored with the decision, so the decision can be replayed. */
async function policyInput(pool: Pool, versionId: string): Promise<{ input: PolicyInput; versions: Versions }> {
  const { rows: [s] } = await pool.query("SELECT s.* FROM submission s JOIN version v ON v.submission_id = s.id WHERE v.id = $1", [versionId]);
  const { rows: evidence } = await pool.query(
    `SELECT tool, status, extract(epoch FROM created_at - data_updated_at)::float8 / 86400 AS age FROM evidence WHERE version_id = $1`, [versionId]);
  const { rows: findings } = await pool.query(
    `SELECT tool AS source, kind, severity, file, line, summary FROM finding WHERE version_id = $1
     ORDER BY tool, file, line, summary`, [versionId]);
  const { rows: [review] } = await pool.query("SELECT * FROM review WHERE version_id = $1", [versionId]);
  const details = (e: { tool: string; age: number | null }) =>
    e.tool === "osv-scanner" ? { data_age_days: e.age } : e.tool === "ai-reviewer" && review ? { confidence: review.confidence } : {};
  const input: PolicyInput = {
    declaration: {
      users: s.users, data_class: s.declared_data_class, systems: s.systems,
      writes_core_system: s.writes_core_system, client_facing_output: s.client_facing_output,
    },
    evidence: Object.fromEntries(evidence.map((e) => [e.tool, { status: e.status, ...details(e) }])),
    findings,
    // Nothing observed is only safe to pass on because a missing review is incomplete evidence (R3).
    observed: observed(review?.observations ?? []),
  };
  return { input, versions: { model: review?.model_version ?? null, prompt: review?.prompt_version ?? null } };
}

async function runDecide(ctx: Context, job: Job): Promise<void> {
  const { input, versions } = await policyInput(ctx.pool, job.version_id);
  const decision = await decide(input);
  await inTransaction(ctx.pool, async (tx) => {
    if (await finish(tx, job, true)) await recordDecision(tx, job.version_id, decision, input, versions);
  });
}

async function recordDecision(tx: PoolClient, versionId: string, d: Decision, input: unknown, versions: Versions): Promise<void> {
  const { rows } = await tx.query(
    `INSERT INTO decision (version_id, outcome, matched_rules, reasons, input, policy_version, model_version, prompt_version)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
    [versionId, d.outcome, d.matched_rules, JSON.stringify(d.reasons), JSON.stringify(input), d.policy_version, versions.model, versions.prompt]);
  await appendAudit(tx, { actor: ACTOR, action: "decision.made", subject: versionId, payload: { decisionId: rows[0].id, ...d, input, versions } });
}

/** A job whose worker died on every attempt still has to end in a decision (ADR 0006). */
async function settleAbandoned(tx: PoolClient): Promise<boolean> {
  const job = await failAbandoned(tx);
  if (!job) return false;
  const reason = "the worker stopped during every attempt";
  if (job.kind === "decide") {
    await recordDecision(tx, job.version_id, {
      outcome: "human_review", matched_rules: [], policy_version: "unknown",
      reasons: [{ rule: "engine", outcome: "human_review", reason }],
    }, {}, { model: null, prompt: null });
  } else {
    await lockVersion(tx, job.version_id);
    await recordEvidence(tx, job.version_id, { tool: TOOL[job.kind], status: "incomplete", reason, findings: [] });
  }
  return true;
}

async function withClient<T>(pool: Pool, fn: (c: PoolClient) => Promise<T>): Promise<T> {
  const c = await pool.connect();
  try { return await fn(c); } finally { c.release(); }
}

/** Run until `stop` fires, then finish the jobs in hand. */
export async function runWorker(ctx: Context, stop: AbortSignal, parallel = 3): Promise<void> {
  const loop = async () => {
    while (!stop.aborted) {
      const busy = await runOnce(ctx).catch((err) => {
        console.error("job failed:", (err as Error).message); // its lock will lapse and it will be retried
        return false;
      });
      if (!busy) await sleep(500, undefined, { signal: stop }).catch(() => {});
    }
  };
  await Promise.all(Array.from({ length: parallel }, loop));
}
