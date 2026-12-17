import { createHash } from "node:crypto";

export interface AuditEvent {
  seq: number;
  at: string;
  actor: string;
  action: string;
  subject: string;
  payload_hash: string;
  prev_hash: string;
  hash: string;
}

export const GENESIS = "0".repeat(64);

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

/** JSON with sorted keys, so equal payloads hash equally. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    const keys = Object.entries(v).filter(([, x]) => x !== undefined).sort(([a], [b]) => (a < b ? -1 : 1));
    return `{${keys.map(([k, x]) => `${JSON.stringify(k)}:${canonical(x)}`).join(",")}}`;
  }
  return JSON.stringify(v ?? null);
}

export const payloadHash = (payload: unknown) => sha256(canonical(payload));

const eventHash = (e: Omit<AuditEvent, "hash">) =>
  sha256(JSON.stringify([e.seq, e.at, e.actor, e.action, e.subject, e.payload_hash, e.prev_hash]));

export function nextEvent(
  prev: Pick<AuditEvent, "seq" | "hash"> | null,
  e: { at: string; actor: string; action: string; subject: string; payload: unknown },
): AuditEvent {
  const body = {
    seq: (prev?.seq ?? 0) + 1, at: e.at, actor: e.actor, action: e.action, subject: e.subject,
    payload_hash: payloadHash(e.payload), prev_hash: prev?.hash ?? GENESIS,
  };
  return { ...body, hash: eventHash(body) };
}

export type Verdict = { ok: true; count: number; head: string } | { ok: false; seq: number; problem: string };

/**
 * Check events in `seq` order. Removing events from the END leaves a valid shorter chain, so pass an
 * `anchor` (a head recorded elsewhere) to detect that. Without one, `ok` does not rule it out.
 */
export function verifyChain(events: AuditEvent[], anchor?: { seq: number; hash: string }): Verdict {
  let seq = 0;
  let head = GENESIS;
  for (const e of events) {
    seq++;
    if (e.seq !== seq) return { ok: false, seq, problem: `event ${seq} is missing` };
    if (e.prev_hash !== head) return { ok: false, seq, problem: "does not follow the previous event" };
    if (e.hash !== eventHash(e)) return { ok: false, seq, problem: "contents were changed" };
    if (anchor?.seq === seq && anchor.hash !== e.hash) return { ok: false, seq, problem: "differs from the anchor" };
    head = e.hash;
  }
  if (anchor && anchor.seq > seq) return { ok: false, seq: seq + 1, problem: "events up to the anchor are missing" };
  return { ok: true, count: seq, head };
}
