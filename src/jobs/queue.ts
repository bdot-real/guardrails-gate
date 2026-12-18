import type { ClientBase } from "pg";

export const SCAN_JOBS = ["scan_secrets", "scan_code", "scan_dependencies"] as const;
/** Queued by the worker, and only once the secret scan is complete and found nothing. */
export const REVIEW_JOB = "review_ai";
export type ScanJob = (typeof SCAN_JOBS)[number] | typeof REVIEW_JOB;
export type JobKind = ScanJob | "decide";
export interface Job { id: string; version_id: string; kind: JobKind; attempts: number }

export const MAX_ATTEMPTS = 3;

export async function enqueue(tx: ClientBase, versionId: string, kind: JobKind): Promise<void> {
  await tx.query("INSERT INTO job (version_id, kind) VALUES ($1, $2) ON CONFLICT DO NOTHING", [versionId, kind]);
}

/** Take the oldest available job, including one whose worker died and let its lock lapse. */
export async function claim(db: ClientBase, lockSeconds = 600): Promise<Job | null> {
  const { rows } = await db.query(
    `UPDATE job SET state = 'running', attempts = attempts + 1, locked_until = now() + make_interval(secs => $1)
     WHERE id = (
       SELECT id FROM job
       WHERE attempts < $2 AND state IN ('ready', 'running') AND (locked_until IS NULL OR locked_until < now())
       ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
     RETURNING id, version_id, kind, attempts`,
    [lockSeconds, MAX_ATTEMPTS],
  );
  return rows[0] ?? null;
}

/**
 * Finish the attempt. A failed one waits a little longer each time before it can be claimed again. Returns false if another worker has since taken the job over, in which case the
 * caller must roll back whatever it was about to save.
 */
export async function finish(tx: ClientBase, job: Job, ok: boolean, retryDelaySeconds = 20): Promise<boolean> {
  const state = ok ? "done" : job.attempts >= MAX_ATTEMPTS ? "failed" : "ready";
  const { rowCount } = await tx.query(
    `UPDATE job SET state = $1, locked_until = CASE WHEN $1 = 'ready' THEN now() + make_interval(secs => $4) END
     WHERE id = $2 AND state = 'running' AND attempts = $3`,
    [state, job.id, job.attempts, retryDelaySeconds * job.attempts],
  );
  return rowCount === 1;
}

/**
 * Fail one job whose last allowed attempt died. Without this its submission would wait forever.
 * One at a time, so the caller can settle each in its own transaction.
 */
export async function failAbandoned(tx: ClientBase): Promise<Job | null> {
  const { rows } = await tx.query(
    `UPDATE job SET state = 'failed', locked_until = NULL
     WHERE id = (
       SELECT id FROM job WHERE state = 'running' AND locked_until < now() AND attempts >= $1
       ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
     RETURNING id, version_id, kind, attempts`,
    [MAX_ATTEMPTS],
  );
  return rows[0] ?? null;
}
