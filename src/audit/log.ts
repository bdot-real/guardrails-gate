import type { ClientBase } from "pg";
import { type AuditEvent, nextEvent, verifyChain } from "./chain.ts";

const APPEND_LOCK = 4_701_001;

/**
 * Append inside the caller's open transaction, so the event and the change it records commit together.
 * Appends queue behind the lock until commit: call this last, and keep the transaction short.
 */
export async function appendAudit(
  tx: ClientBase,
  e: { actor: string; action: string; subject: string; payload: unknown },
): Promise<AuditEvent> {
  // Transaction-scoped. Outside a transaction it would release at once; `prev_hash UNIQUE` then refuses a fork.
  await tx.query("SELECT pg_advisory_xact_lock($1)", [APPEND_LOCK]);
  const { rows } = await tx.query("SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1");
  const prev = rows[0] ? { seq: Number(rows[0].seq), hash: rows[0].hash as string } : null;
  const ev = nextEvent(prev, { ...e, at: new Date().toISOString() });
  await tx.query(
    `INSERT INTO audit_event (seq, at, actor, action, subject, payload_hash, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [ev.seq, ev.at, ev.actor, ev.action, ev.subject, ev.payload_hash, ev.prev_hash, ev.hash],
  );
  return ev;
}

export async function verifyLog(db: ClientBase, anchor?: { seq: number; hash: string }) {
  const { rows } = await db.query("SELECT * FROM audit_event ORDER BY seq");
  return verifyChain(rows.map((r) => ({ ...r, seq: Number(r.seq) })), anchor);
}
