import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { verifyLog } from "../src/audit/log.ts";
import { type Declaration, snapshotPath, submit } from "../src/intake/submit.ts";
import { claim, MAX_ATTEMPTS } from "../src/jobs/queue.ts";
import { decide } from "../src/policy/decide.ts";
import { type ReviewRecord, reviewOff } from "../src/reviewer/review.ts";
import type { ScanResult } from "../src/scanners/reports.ts";
import { type Context, runOnce, runWorker } from "../src/worker/worker.ts";
import { startPostgres } from "./postgres.ts";
import { type Entry, zip } from "./zip.ts";

let db: Awaited<ReturnType<typeof startPostgres>>;
let data: string;
beforeAll(async () => { db = await startPostgres(); }, 120_000);
afterAll(() => db?.stop());
beforeEach(async () => {
  await db.reset();
  data = await mkdtemp(join(tmpdir(), "gate-data-"));
  return () => rm(data, { recursive: true, force: true });
});

const notes: Declaration = { purpose: "notes", users: 1, dataClass: "none", systems: [], writesCoreSystem: false, clientFacingOutput: false };
const ok = (tool: ScanResult["tool"]) => async (): Promise<ScanResult> => ({ tool, status: "complete", findings: [] });
const reviewed = (over: Partial<ReviewRecord> = {}) => async (): Promise<ScanResult> => ({
  tool: "ai-reviewer", status: "complete", findings: [],
  review: { summary: "Tidies notes.", confidence: "high", observations: [], modelVersion: "model-1", promptVersion: "prompt-1", sent: [], ...over },
});
const ctx = (scans: Partial<Context["scans"]> = {}): Context => ({
  pool: db.app, data, retryDelaySeconds: 0,
  scans: {
    scan_secrets: ok("gitleaks"), scan_code: ok("semgrep"),
    scan_dependencies: async () => ({ tool: "osv-scanner", status: "complete", findings: [], dbUpdatedAt: new Date().toISOString() }),
    review_ai: reviewed(),
    ...scans,
  },
});
const send = async (entries: Entry[] = [["a.py", "1"]], to: Declaration | { submissionId: string } = notes) => submit(db.app, data, "ana@x", await zip(entries), to);
const drain = async (c: Context) => { while (await runOnce(c)); };
const decisions = async () => (await db.app.query("SELECT * FROM decision")).rows;
const evidence = async (tool: string) => (await db.app.query("SELECT * FROM evidence WHERE tool = $1", [tool])).rows[0];

describe("worker", () => {
  it("takes a clean submission to one decision that can be replayed", async () => {
    await send();
    await drain(ctx());
    const [d, ...more] = await decisions();
    expect(more).toEqual([]);
    expect(d).toMatchObject({ outcome: "personal", matched_rules: ["R8"], model_version: "model-1", prompt_version: "prompt-1" });
    expect((await decide(d.input)).outcome).toBe(d.outcome); // replays from what was stored
    expect(await verifyLog(db.owner)).toMatchObject({ ok: true, count: 6 }); // submitted, three scans, reviewed, decided
  });

  it("decides exactly once when scans finish together", async () => {
    for (let i = 0; i < 8; i++) await send([["a.py", String(i)]]);
    const stop = new AbortController();
    const running = runWorker(ctx(), stop.signal, 12);
    await expect.poll(async () => (await decisions()).length, { timeout: 20_000 }).toBe(8);
    stop.abort();
    await running;
    expect(new Set((await decisions()).map((d) => d.version_id)).size).toBe(8);
    expect(await verifyLog(db.owner)).toMatchObject({ ok: true, count: 48 });
  });

  it("blocks on a secret, and a new version is judged on its own", async () => {
    const { submissionId, versionId } = await send();
    const leak = { source: "gitleaks", kind: "secret", severity: "critical", file: "a.py", line: 1, summary: "key" } as const;
    await drain(ctx({ scan_secrets: async () => ({ tool: "gitleaks", status: "complete", findings: [leak] }) }));
    expect(await decisions()).toMatchObject([{ version_id: versionId, outcome: "blocked", matched_rules: ["R1", "R3"] }]);
    const second = await send([["a.py", "2"]], { submissionId });
    await drain(ctx());
    expect((await decisions()).find((d) => d.version_id === second.versionId)).toMatchObject({ outcome: "personal" });
  });

  it("retries a failure that may pass, and records only the final result", async () => {
    await send();
    let calls = 0;
    await drain(ctx({ scan_code: async () => { if (++calls < 3) throw new Error("docker is down"); return ok("semgrep")(); } }));
    expect(calls).toBe(3);
    expect(await evidence("semgrep")).toMatchObject({ status: "complete" });
    expect(await decisions()).toHaveLength(1);
  });

  it("still decides when a scan never works, and does not retry what cannot change", async () => {
    await send();
    let [down, unpinned] = [0, 0];
    await drain(ctx({
      scan_code: async () => { down++; throw new Error("docker is down"); },
      scan_dependencies: async () => { unpinned++; return { tool: "osv-scanner", status: "incomplete", reason: "not pinned", findings: [] }; },
    }));
    expect([down, unpinned]).toEqual([MAX_ATTEMPTS, 1]);
    expect(await evidence("semgrep")).toMatchObject({ status: "incomplete", reason: expect.stringContaining("docker is down") });
    expect(await decisions()).toMatchObject([{ outcome: "human_review" }]);
  });

  it.each(["scan_secrets", "scan_code", "review_ai", "decide"])("still decides when the worker dies on every %s attempt", async (kind) => {
    await send();
    const before = { review_ai: 3, decide: 4 }[kind] ?? 0;
    for (let i = 0; i < before; i++) await runOnce(ctx());
    await db.owner.query("UPDATE job SET state = 'running', attempts = $2, locked_until = now() - interval '1 s' WHERE kind = $1", [kind, MAX_ATTEMPTS]);
    await drain(ctx());
    expect(await decisions()).toMatchObject([{ outcome: "human_review" }]);
  });

  it("sends nothing to the AI reviewer unless the secret scan is complete and clean", async () => {
    const leak = { source: "gitleaks", kind: "secret", severity: "critical", file: "a.py", line: 1, summary: "key" } as const;
    const bad: [ScanResult, RegExp][] = [
      [{ tool: "gitleaks", status: "complete", findings: [leak] }, /contains a secret/],
      [{ tool: "gitleaks", status: "incomplete", reason: "no canary", findings: [] }, /scan is incomplete/],
    ];
    for (const [i, [result, reason]] of bad.entries()) {
      const { versionId } = await send([["a.py", `leak${i}`]]);
      let sent = false;
      const c = ctx({ scan_secrets: async () => result, review_ai: async () => { sent = true; return reviewed()(); } });
      await drain(c);
      const row = async () => (await db.app.query("SELECT reason FROM evidence WHERE tool = 'ai-reviewer' AND version_id = $1", [versionId])).rows[0];
      expect((await row()).reason).toMatch(reason);
      expect((await decisions()).filter((d) => d.version_id === versionId)).toHaveLength(1);
      expect(sent).toBe(false);
    }
  });

  it("checks the secret scan again when the review job runs", async () => {
    const { versionId } = await send();
    await db.owner.query("INSERT INTO job (version_id, kind, created_at) VALUES ($1, 'review_ai', now() - interval '1 h')", [versionId]);
    let sent = false;
    await runOnce(ctx({ review_ai: async () => { sent = true; return reviewed()(); } }));
    expect(sent).toBe(false);
    expect(await evidence("ai-reviewer")).toMatchObject({ status: "incomplete", reason: expect.stringMatching(/scan is incomplete/) });
  });

  it("feeds what the AI saw into the rules, and keeps its words", async () => {
    await send();
    const observations = [{ fact: "uses_client_data", file: "a.py", line: 1, why: "reads deal terms" }, { fact: "uses_system:crm", file: "a.py", line: 1, why: "calls the CRM" }] as const;
    await drain(ctx({ review_ai: reviewed({ observations: [...observations] }) }));
    expect(await decisions()).toMatchObject([{ outcome: "human_review", matched_rules: ["R4", "R5"], input: { observed: { data_classes: ["client"], systems: ["crm"] } } }]);
    expect((await db.app.query("SELECT * FROM review")).rows).toMatchObject([{ summary: "Tidies notes.", observations }]);
  });

  it("sends everything to a human while the AI reviewer is off", async () => {
    await send();
    await drain(ctx({ review_ai: reviewOff }));
    expect(await decisions()).toMatchObject([{ outcome: "human_review", matched_rules: ["R3"] }]);
  });

  it("does not scan stored files that were altered", async () => {
    const { contentHash } = await send();
    await writeFile(join(snapshotPath(data, contentHash), "a.py"), "changed");
    let scanned = false;
    await drain(ctx({ scan_code: async () => { scanned = true; return ok("semgrep")(); } }));
    expect(scanned).toBe(false);
    expect(await evidence("semgrep")).toMatchObject({ status: "incomplete", reason: expect.stringContaining("not the ones") });
  });

  it("sends stale or undated vulnerability data to a human", async () => {
    const aged = (dbUpdatedAt: string) => ctx({ scan_dependencies: async () => ({ tool: "osv-scanner", status: "complete", findings: [], dbUpdatedAt }) });
    for (const [i, when] of [new Date(Date.now() - 8 * 86_400_000).toISOString(), "garbage"].entries()) {
      const { versionId } = await send([["a.py", `age${i}`]]);
      await drain(aged(when));
      const d = (await decisions()).find((x) => x.version_id === versionId);
      expect(d.reasons.map((r: { reason: string }) => r.reason)).toContainEqual(expect.stringMatching(/more than 7 days old/));
    }
  });

  it("ignores a late result after another worker took the job", async () => {
    await send();
    await runOnce(ctx({
      scan_secrets: async () => { await db.owner.query("UPDATE job SET attempts = attempts + 1 WHERE state = 'running'"); return ok("gitleaks")(); },
      scan_code: async () => { await db.owner.query("UPDATE job SET attempts = attempts + 1 WHERE state = 'running'"); return ok("semgrep")(); },
      scan_dependencies: async () => { await db.owner.query("UPDATE job SET attempts = attempts + 1 WHERE state = 'running'"); return ok("osv-scanner")(); },
    }));
    expect((await db.app.query("SELECT * FROM evidence")).rows).toEqual([]);
  });
});

describe("submit", () => {
  it("records nothing and leaves no files when the zip is refused", async () => {
    await expect(send([["node_modules/x.js", "1"]])).rejects.toThrow(/node_modules/);
    expect((await db.app.query("SELECT * FROM submission")).rows).toEqual([]);
    expect(await readdir(join(data, "snapshots"))).toEqual([]);
    expect(await db.app.connect().then(async (c) => { try { return await claim(c); } finally { c.release(); } })).toBeNull();
  });

  it("refuses a system name that is not on the list", async () => {
    await expect(send(undefined, { ...notes, systems: ["Salesforce" as never] })).rejects.toThrow(/Unknown system: Salesforce\. Choose from: .*crm/);
  });

  it("refuses an unchanged version, and someone else's submission", async () => {
    const { submissionId } = await send();
    await expect(send([["a.py", "1"]], { submissionId })).rejects.toThrow(/identical/);
    await expect(submit(db.app, data, "ben@x", await zip([["a.py", "2"]]), { submissionId })).rejects.toThrow(/no earlier submission/);
  });
});
