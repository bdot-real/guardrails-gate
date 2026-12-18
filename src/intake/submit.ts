import { mkdir, mkdtemp, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import type { Pool } from "pg";
import { appendAudit } from "../audit/log.ts";
import { inTransaction } from "../db.ts";
import { enqueue, SCAN_JOBS } from "../jobs/queue.ts";
import type { DataClass } from "../policy/decide.ts";
import { SYSTEM_NAMES, type System } from "../systems.ts";
import { hashTree, IntakeError, intakeZip } from "./intake.ts";

export interface Declaration {
  purpose: string;
  users: number;
  dataClass: DataClass;
  systems: System[];
  writesCoreSystem: boolean;
  clientFacingOutput: boolean;
}

export const snapshotPath = (data: string, contentHash: string) => join(data, "snapshots", contentHash);

/**
 * Store the files, then record the submission and queue its scans in one transaction.
 * `to` is a new declaration, or the id of an earlier submission that this is a new version of.
 */
export async function submit(
  pool: Pool, data: string, submitter: string, zip: Buffer, to: Declaration | { submissionId: string },
): Promise<{ submissionId: string; versionId: string; contentHash: string }> {
  const unknown = "systems" in to ? to.systems.filter((s) => !SYSTEM_NAMES.includes(s)) : [];
  if (unknown.length > 0) throw new IntakeError(`Unknown system: ${unknown.join(", ")}. Choose from: ${SYSTEM_NAMES.join(", ")}.`);
  await mkdir(join(data, "snapshots"), { recursive: true });
  const incoming = await mkdtemp(join(data, "snapshots", ".incoming-"));
  let contentHash: string;
  try {
    ({ contentHash } = await intakeZip(zip, join(incoming, "tree")));
    await store(join(incoming, "tree"), snapshotPath(data, contentHash), contentHash);
  } finally {
    await rm(incoming, { recursive: true, force: true });
  }

  return inTransaction(pool, async (tx) => {
    let submissionId: string;
    if ("submissionId" in to) {
      const { rows } = await tx.query("SELECT id FROM submission WHERE id = $1 AND submitter = $2", [to.submissionId, submitter]);
      if (!rows[0]) throw new IntakeError("You have no earlier submission with that id.");
      submissionId = rows[0].id;
    } else {
      const { rows } = await tx.query(
        `INSERT INTO submission (submitter, purpose, users, declared_data_class, systems, writes_core_system, client_facing_output)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
        [submitter, to.purpose, to.users, to.dataClass, to.systems, to.writesCoreSystem, to.clientFacingOutput],
      );
      submissionId = rows[0].id;
    }
    const inserted = await tx.query(
      "INSERT INTO version (submission_id, content_hash) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING id", [submissionId, contentHash]);
    if (!inserted.rows[0]) throw new IntakeError("These files are identical to a version you already submitted.");
    const versionId: string = inserted.rows[0].id;
    for (const kind of SCAN_JOBS) await enqueue(tx, versionId, kind);
    await appendAudit(tx, { actor: submitter, action: "version.submitted", subject: versionId, payload: { submissionId, contentHash } });
    return { submissionId, versionId, contentHash };
  });
}

/** Snapshots are named by their hash, so one that already exists has the same contents, unless it was altered. */
async function store(from: string, to: string, contentHash: string): Promise<void> {
  try {
    await rename(from, to);
  } catch (err) {
    if (!["ENOTEMPTY", "EEXIST"].includes((err as NodeJS.ErrnoException).code ?? "")) throw err;
    if ((await hashTree(to)).contentHash !== contentHash) throw new Error(`stored snapshot ${contentHash} has been altered`);
  }
}
