import { describe, expect, it } from "vitest";
import { type AuditEvent, nextEvent, payloadHash, verifyChain } from "../src/audit/chain.ts";

const build = (n: number) => {
  const out: AuditEvent[] = [];
  for (let i = 0; i < n; i++) {
    out.push(nextEvent(out.at(-1) ?? null, { at: `t${i}`, actor: "a", action: "x", subject: `s${i}`, payload: { i } }));
  }
  return out;
};

describe("audit chain (ADR 0007)", () => {
  it("verifies, and hashes payloads regardless of key order", () => {
    expect(verifyChain(build(5))).toMatchObject({ ok: true, count: 5 });
    expect(payloadHash({ a: 1, b: { c: 2, d: 3 } })).toBe(payloadHash({ b: { d: 3, c: 2 }, a: 1 }));
  });

  it.each(["at", "actor", "action", "subject", "payload_hash", "hash"] as const)("detects an edit to %s", (field) => {
    const ev = build(3);
    ev[1] = { ...ev[1]!, [field]: "changed" };
    expect(verifyChain(ev)).toMatchObject({ ok: false, seq: 2 });
  });

  it("detects removal and reordering", () => {
    const [a, b, c] = build(3) as [AuditEvent, AuditEvent, AuditEvent];
    expect(verifyChain([a, c]).ok).toBe(false);
    expect(verifyChain([b, a, c]).ok).toBe(false);
  });

  it("detects removal from the end only with an anchor", () => {
    const ev = build(3);
    const anchor = { seq: 3, hash: ev[2]!.hash };
    expect(verifyChain(ev, anchor).ok).toBe(true);
    expect(verifyChain(ev.slice(0, 2)).ok).toBe(true);
    expect(verifyChain(ev.slice(0, 2), anchor).ok).toBe(false);
  });
});
