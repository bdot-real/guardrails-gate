import { request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { verifyLog } from "../src/audit/log.ts";
import type { Finding, Outcome } from "../src/policy/decide.ts";
import { portal } from "../src/portal/server.ts";
import { status } from "../src/portal/status.ts";
import type { Detail, Row } from "../src/portal/store.ts";
import type { ReviewRecord } from "../src/reviewer/review.ts";
import type { ScanResult } from "../src/scanners/reports.ts";
import { runOnce } from "../src/worker/worker.ts";
import { startPostgres } from "./postgres.ts";
import { type Entry, zip } from "./zip.ts";

let db: Awaited<ReturnType<typeof startPostgres>>;
let data: string;
let server: Server;
let base: string;
beforeAll(async () => { db = await startPostgres(); }, 120_000);
afterAll(() => db?.stop());
beforeEach(async () => {
  await db.reset();
  data = await mkdtemp(join(tmpdir(), "gate-data-"));
  server = portal(db.app, data);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return async () => { server.closeAllConnections(); server.close(); await rm(data, { recursive: true, force: true }); };
});

type Who = "ana" | "ben" | "cam";
const as = (who: Who | null, extra: Record<string, string> = {}) => ({ origin: base, ...(who && { cookie: `gate_person=${who}%40example.com` }), ...extra });
async function call(who: Who | null, path: string, init: RequestInit = {}) {
  const res = await fetch(base + path, { ...init, headers: as(who, init.headers as Record<string, string>) });
  return { code: res.status, headers: res.headers, body: (await res.json().catch(() => null)) as any };
}
const FORM = { purpose: "Tidy notes", users: "1", dataClass: "none", writesCoreSystem: "no", clientFacingOutput: "no" };
async function upload(who: Who, entries: Entry[], fields: Record<string, string> = FORM) {
  const form = new FormData();
  for (const [k, v] of Object.entries(fields)) form.set(k, v);
  form.set("zip", new File([new Uint8Array(await zip(entries))], "t.zip"));
  return call(who, "/api/versions", { method: "POST", body: form });
}
const secret: Finding = { source: "gitleaks", kind: "secret", severity: "critical", file: "a.py", line: 1, summary: "Possible secret (aws)" };

/** Run the worker with made-up scans, so each test picks its outcome. */
async function check(over: { secrets?: Finding[]; observations?: ReviewRecord["observations"] } = {}) {
  const ok = (tool: ScanResult["tool"], more: object = {}) => async () => ({ tool, status: "complete", findings: [], ...more }) as ScanResult;
  const scans = {
    scan_secrets: ok("gitleaks", { findings: over.secrets ?? [] }), scan_code: ok("semgrep"),
    scan_dependencies: ok("osv-scanner", { dbUpdatedAt: new Date().toISOString() }),
    review_ai: ok("ai-reviewer", { review: { summary: "Tidies.", confidence: "high", observations: over.observations ?? [], modelVersion: "m", promptVersion: "p", sent: [{ path: "a.py", sha256: "x" }] } }),
  };
  while (await runOnce({ pool: db.app, data, scans, retryDelaySeconds: 0 }));
}
const get = async (who: Who, id: string): Promise<Detail> => (await call(who, `/api/versions/${id}`)).body;
const sign = (who: Who, id: string, verdict = "approved", reason = "Looks fine") =>
  call(who, `/api/versions/${id}/signoff`, { method: "POST", body: JSON.stringify({ verdict, reason }) });
const team = { ...FORM, users: "8", dataClass: "internal" };

describe("the demo, start to finish", () => {
  it("approves a personal tool with no one involved", async () => {
    const { code, body } = await upload("ana", [["a.py", "1"]]);
    expect(code).toBe(201);
    expect((await get("ana", body.versionId)).status).toBe("checking");
    await check();
    expect(await get("ana", body.versionId)).toMatchObject({ status: "approved_personal", review: { summary: "Tidies." }, brief: null, canSignOff: false });
  });

  it("gets a shared tool signed off once, by someone else, on the record", async () => {
    const { body: { versionId } } = await upload("ana", [["a.py", "1"]], team);
    await check();
    expect(await get("ben", versionId)).toMatchObject({ status: "needs_review", canSignOff: true });
    expect((await sign("ana", versionId)).code).toBe(409);
    expect((await sign("ben", versionId, "approved", "  ")).code).toBe(400);
    expect((await sign("ben", versionId, "maybe")).code).toBe(400);
    const both = await Promise.all([sign("ben", versionId), sign("cam", versionId, "rejected")]);
    expect(both.map((r) => r.code).sort()).toEqual([200, 409]);
    expect(await verifyLog(db.owner)).toMatchObject({ ok: true, count: 7 }); // six to decide, one sign-off
  });

  it("blocks a secret, then sends the fixed version to engineering with a brief", async () => {
    const client = { ...FORM, users: "5", dataClass: "client" };
    const { body: first } = await upload("ana", [["a.py", "key"], ["old.py", "1"]], client);
    await check({ secrets: [secret] });
    const blocked = await get("ana", first.versionId);
    expect(blocked).toMatchObject({ status: "blocked", findings: [{ file: "a.py", line: 1 }], brief: null });
    expect(blocked.advice).toEqual([{ rule: "R1", text: expect.stringMatching(/^Cancel the key/) }]);
    expect(blocked.decision!.reasons.map((r) => r.outcome)).toEqual(["blocked", "human_review", "engineering", "team"]);
    expect((await sign("ben", first.versionId)).code).toBe(409);

    const { body: second } = await upload("ana", [["a.py", "no key"], ["new.py", "1"]], { submissionId: first.submissionId });
    await check();
    const fixed = await get("ana", second.versionId);
    expect(fixed).toMatchObject({ status: "engineering", number: 2, latest: true, removed: ["old.py"], files: [{ path: "a.py", change: "changed" }, { path: "new.py", change: "new" }] });
    expect(fixed.brief).toMatch(/Engineering brief: Tidy notes[^]*Data: client[^]*R5: client or deal data/);
  });

  it("shows the audit log to reviewers, and says when it was altered", async () => {
    await upload("ana", [["a.py", "1"]]);
    expect((await call("ana", "/api/audit")).code).toBe(403);
    expect((await call("ben", "/api/audit")).body).toMatchObject({ check: { ok: true, count: 1 }, events: [{ actor: "ana@example.com", action: "version.submitted", purpose: "Tidy notes" }] });
    await db.owner.query("UPDATE audit_event SET actor = 'x'");
    expect((await call("ben", "/api/audit")).body.check).toMatchObject({ ok: false, seq: 1 });
  });
});

describe("sign-off limits", () => {
  it("refuses a reviewer's own tool and a superseded version", async () => {
    const own = (await upload("ben", [["a.py", "1"]], team)).body;
    await check();
    expect((await sign("ben", own.versionId)).body.error).toMatch(/your own tool/);
    await upload("ben", [["a.py", "2"]], { submissionId: own.submissionId });
    expect((await sign("cam", own.versionId)).body.error).toMatch(/newer version/);
  });

  it("sends a tool with an engineering match to engineering after approval, not into use", async () => {
    const { body } = await upload("ana", [["a.py", "1"]]);
    await check({ observations: [{ fact: "uses_client_data", file: "a.py", line: 1, why: "deals" }] });
    expect((await get("ben", body.versionId)).status).toBe("needs_review");
    expect((await sign("ben", body.versionId)).body).toMatchObject({ status: "engineering", brief: expect.stringContaining("ben@example.com approved") });
  });

  it.each(["blocked", "engineering", "personal"])("the database itself refuses a sign-off on %s", async (outcome) => {
    const { body } = await upload("ana", [["a.py", "1"]]);
    const { rows: [d] } = await db.app.query(
      "INSERT INTO decision (version_id, outcome, matched_rules, reasons, input, policy_version) VALUES ($1, $2, '{}', '[]', '{}', '1') RETURNING id", [body.versionId, outcome]);
    await expect(db.app.query("INSERT INTO signoff (decision_id, reviewer, verdict, reason) VALUES ($1, 'ben', 'approved', 'x')", [d.id])).rejects.toThrow(/does not take a sign-off/);
  });

  it("works out where a version stands", () => {
    const d = (outcome: Outcome, ...also: Outcome[]) => ({ outcome, reasons: [outcome, ...also].map((o) => ({ rule: "x", outcome: o, reason: "" })) });
    const yes = { verdict: "approved" } as const;
    expect(status(null, null, 1)).toBe("checking");
    expect(status(d("blocked"), yes, 1)).toBe("blocked");
    expect(status(d("team"), null, 8)).toBe("needs_review");
    expect(status(d("team"), yes, 8)).toBe("approved_team");
    expect(status(d("human_review"), yes, 1)).toBe("approved_personal");
    expect(status(d("human_review", "team"), yes, 1)).toBe("approved_team");
    expect(status(d("human_review", "engineering"), yes, 1)).toBe("engineering");
    expect(status(d("human_review"), { verdict: "rejected" }, 1)).toBe("rejected");
  });
});

describe("who can see what", () => {
  it("hides other people's tools from submitters", async () => {
    const { body } = await upload("ben", [["a.py", "1"]]);
    expect((await call("ana", "/api/versions")).body).toEqual([]);
    expect((await call("cam", "/api/versions")).body).toHaveLength(1);
    const theirs = await call("ana", `/api/versions/${body.versionId}`);
    const missing = await call("ana", "/api/versions/00000000-0000-0000-0000-000000000000");
    expect([theirs.code, theirs.body]).toEqual([404, missing.body]);
    expect((await call("ana", "/api/versions/x")).code).toBe(404);
    expect((await call("ana", `/api/versions`, {})).code).toBe(200);
    expect((await upload("ana", [["b.py", "1"]], { submissionId: body.submissionId })).body.error).toMatch(/no earlier submission/);
    for (const path of ["/api/versions", "/api/audit"]) expect((await call(null, path)).code).toBe(401);
  });

  it("lets a reviewer download a stored file, as a download only, and nothing else", async () => {
    const { body: { versionId } } = await upload("ana", [["web/é 'x'.html", "<script>1</script>"], ["deals.csv", "1"]]);
    const file = (who: Who, path: string) => fetch(`${base}/api/versions/${versionId}/file?path=${encodeURIComponent(path)}`, { headers: as(who) });
    expect((await file("ben", "deals.csv")).status).toBe(403); // still being checked
    await check();
    const res = await file("ben", "web/é 'x'.html");
    expect([res.status, res.headers.get("content-type"), await res.text()]).toEqual([200, "application/octet-stream", "<script>1</script>"]);
    expect(res.headers.get("content-disposition")).toMatch(/^attachment/);
    expect((await file("ana", "deals.csv")).status).toBe(403);
    for (const path of ["../../../etc/passwd", "/etc/passwd", "web", ""]) expect((await file("ben", path)).status).toBe(404);
    expect((await get("ben", versionId)).files).toContainEqual(expect.objectContaining({ path: "deals.csv", needsPerson: true }));
  });

  it("does not hand out files that contain a secret", async () => {
    const { body: { versionId } } = await upload("ana", [["a.py", "key"]]);
    await check({ secrets: [secret] });
    expect((await call("ben", `/api/versions/${versionId}/file?path=a.py`)).code).toBe(403);
  });
});

describe("requests", () => {
  it("refuses other sites and other host names", async () => {
    const post = (headers: Record<string, string>) => fetch(`${base}/api/session`, { method: "POST", headers, body: '{"email":"ben@example.com"}' });
    expect((await post({})).status).toBe(403);
    expect((await post({ origin: "https://evil.example" })).status).toBe(403);
    expect((await post({ origin: base })).headers.get("set-cookie")).toMatch(/HttpOnly; SameSite=Strict/);
    const spoofed = await new Promise((r) => request(`${base}/api/versions`, { headers: { ...as("ben"), host: "evil.example" } }, (res) => { res.resume(); r(res.statusCode); }).end());
    expect(spoofed).toBe(403);
  });

  it.each([
    ["no purpose", { purpose: " " }, /what the tool is for/], ["half a user", { users: "1.5" }, /whole number/],
    ["an unknown data class", { dataClass: "x" }, /kind of data/], ["an unanswered question", { writesCoreSystem: "" }, /Answer yes or no/],
    ["an unknown system", { systems: "SAP" }, /Unknown system/],
  ])("refuses a form with %s", async (_name, over, message) => {
    const { code, body } = await upload("ana", [["a.py", "1"]], { ...FORM, ...over } as Record<string, string>);
    expect([code, body.error]).toEqual([400, expect.stringMatching(message)]);
    expect((await call("ben", "/api/versions")).body).toEqual([]);
  });

  it("explains a bad zip, and refuses an oversized one", async () => {
    expect((await upload("ana", [["node_modules/x.js", "1"]])).body.error).toMatch(/node_modules/);
    const big = await call("ana", "/api/versions", { method: "POST", body: new Uint8Array((50 << 20) + 1) }).catch(() => ({ code: 413 }));
    expect(big.code).toBe(413);
    expect((await call("ana", "/api/versions", { method: "POST", body: "junk" })).code).toBe(400);
  });

  it("sends strict headers", async () => {
    const { headers } = await call("ana", "/api/session");
    expect(headers.get("content-security-policy")).toMatch(/default-src 'none'.*frame-ancestors 'none'/);
    expect(headers.get("x-content-type-options")).toBe("nosniff");
  });
});

it("lists the newest first", async () => {
  await upload("ana", [["a.py", "1"]]);
  await upload("ana", [["a.py", "1"]], { ...FORM, purpose: "Second" });
  expect(((await call("ana", "/api/versions")).body as Row[]).map((r) => r.purpose)).toEqual(["Second", "Tidy notes"]);
});
