import { spawnSync } from "node:child_process";
import type pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { appendAudit, verifyLog } from "../src/audit/log.ts";
import { claim, enqueue, failAbandoned, finish, MAX_ATTEMPTS } from "../src/jobs/queue.ts";
import { inTransaction } from "../src/db.ts";
import { startPostgres } from "./postgres.ts";

let db: Awaited<ReturnType<typeof startPostgres>>;
let owner: pg.Client;
let app: pg.Pool;
beforeAll(async () => { db = await startPostgres(); ({ owner, app } = db); }, 120_000);
afterAll(() => db?.stop());
beforeEach(() => db.reset());

const tx = <T>(fn: (c: pg.PoolClient) => Promise<T>) => inTransaction(app, fn);

async function newVersion(): Promise<string> {
  const s = await app.query(
    `INSERT INTO submission (submitter, purpose, users, declared_data_class, writes_core_system, client_facing_output)
     VALUES ('Ana@x', 'p', 1, 'none', false, false) RETURNING id`);
  const v = await app.query("INSERT INTO version (submission_id, content_hash) VALUES ($1, $2) RETURNING id", [s.rows[0].id, "a".repeat(64)]);
  return v.rows[0].id;
}

const event = (n: number) => ({ actor: "a", action: "test", subject: String(n), payload: { n } });

describe("audit log", () => {
  it("keeps one unbroken chain under concurrent appends", async () => {
    await Promise.all(Array.from({ length: 40 }, (_, i) => tx((c) => appendAudit(c, event(i)))));
    expect(await verifyLog(owner)).toMatchObject({ ok: true, count: 40 });
  });

  it("rolls back with the change it records", async () => {
    await expect(tx(async (c) => { await appendAudit(c, event(1)); throw new Error("no"); })).rejects.toThrow("no");
    expect(await verifyLog(owner)).toMatchObject({ ok: true, count: 0 });
  });

  it.each(["UPDATE audit_event SET actor = 'x'", "DELETE FROM audit_event", "TRUNCATE audit_event", "UPDATE decision SET outcome = 'personal'"])(
    "the app role cannot run: %s", async (sql) => {
      await expect(app.query(sql)).rejects.toThrow(/permission denied/);
    });

  it("reveals an edit made by an administrator", async () => {
    for (let i = 0; i < 3; i++) await tx((c) => appendAudit(c, event(i)));
    await owner.query("UPDATE audit_event SET actor = 'someone else' WHERE seq = 2");
    expect(await verifyLog(owner)).toMatchObject({ ok: false, seq: 2 });
  });

  it("can be checked from the command line", async () => {
    const verify = () => spawnSync("node", ["src/audit/verify-cli.ts"], { env: { ...process.env, DATABASE_URL: db.url }, encoding: "utf8" });
    for (let i = 0; i < 2; i++) await tx((c) => appendAudit(c, event(i)));
    expect(verify()).toMatchObject({ status: 0, stdout: expect.stringContaining("OK: 2 events") });
    await owner.query("DELETE FROM audit_event WHERE seq = 1");
    expect(verify()).toMatchObject({ status: 1, stderr: expect.stringContaining("BROKEN at event 1") });
  });
});

it("a reviewer cannot sign off their own submission", async () => {
  const d = await app.query(
    "INSERT INTO decision (version_id, outcome, matched_rules, reasons, input, policy_version) VALUES ($1, 'team', '{R7}', '[]', '{}', '1') RETURNING id", [await newVersion()]);
  const sign = (who: string) => app.query("INSERT INTO signoff (decision_id, reviewer, verdict, reason) VALUES ($1, $2, 'approved', 'ok')", [d.rows[0].id, who]);
  await expect(sign("ana@X")).rejects.toThrow(/own submission/);
  await sign("ben@x");
});

describe("job queue", () => {
  const withClient = async <T>(fn: (c: pg.PoolClient) => Promise<T>) => {
    const c = await app.connect();
    try { return await fn(c); } finally { c.release(); }
  };
  const expire = () => owner.query("UPDATE job SET locked_until = now() - interval '1 second'");

  it("gives each job to exactly one worker", async () => {
    for (let i = 0; i < 10; i++) { const v = await newVersion(); await withClient((c) => enqueue(c, v, "scan_code")); }
    const got = await Promise.all(Array.from({ length: 20 }, () => withClient((c) => claim(c))));
    const ids = got.filter((j) => j !== null).map((j) => j.id);
    expect(new Set(ids).size).toBe(ids.length);
    while (await withClient((c) => claim(c))) ids.push("later");
    expect(ids.length).toBe(10);
  });

  it("hands over a dead worker's job and ignores its late result", async () => {
    const v = await newVersion();
    await withClient(async (c) => {
      await enqueue(c, v, "scan_code");
      const first = (await claim(c))!;
      expect(await claim(c)).toBeNull();
      await expire();
      const second = (await claim(c))!;
      expect(second.id).toBe(first.id);
      expect(await finish(c, first, true)).toBe(false);
      expect(await finish(c, second, true)).toBe(true);
    });
  });

  it("makes a failed job wait before its next attempt", async () => {
    const v = await newVersion();
    await withClient(async (c) => {
      await enqueue(c, v, "scan_code");
      await finish(c, (await claim(c))!, false);
      expect(await claim(c)).toBeNull();
      await expire();
      expect(await claim(c)).toMatchObject({ attempts: 2 });
    });
  });

  it("stops after the last attempt, whether it fails or its worker dies", async () => {
    const [v1, v2] = [await newVersion(), await newVersion()];
    await withClient(async (c) => {
      await enqueue(c, v1, "scan_code");
      for (let i = 0; i < MAX_ATTEMPTS; i++) await finish(c, (await claim(c))!, false, 0);
      expect(await claim(c)).toBeNull();
      await enqueue(c, v2, "scan_code");
      for (let i = 0; i < MAX_ATTEMPTS; i++) { await claim(c); await expire(); }
      expect(await claim(c)).toBeNull();
      expect((await failAbandoned(c))?.version_id).toBe(v2);
      expect(await failAbandoned(c)).toBeNull();
    });
    expect((await app.query("SELECT DISTINCT state FROM job")).rows).toEqual([{ state: "failed" }]);
  });
});
