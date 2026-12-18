import { execFile, spawn } from "node:child_process";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, it } from "vitest";
import { verifyLog } from "../src/audit/log.ts";
import { startPostgres } from "./postgres.ts";
import { DEMO, type Sample, summarizer } from "./samples.ts";
import { type Entry, fakeAwsKey, zip } from "./zip.ts";

// docs/demo-script.md, through the real commands and the real scanners.
const root = fileURLToPath(new URL("../", import.meta.url));
let db: Awaited<ReturnType<typeof startPostgres>>;
let data: string;
let worker: ReturnType<typeof spawn>;
let env: NodeJS.ProcessEnv;

beforeAll(async () => {
  db = await startPostgres();
  data = await mkdtemp(join(tmpdir(), "gate-data-"));
  for (const d of ["vuln-db", "semgrep-rules"]) await symlink(join(root, "data", d), join(data, d));
  env = { ...process.env, DATABASE_URL: db.url, GATE_DATA: data };
  worker = spawn("node", ["src/cli/worker.ts"], { cwd: root, env, stdio: "inherit" });
});
afterAll(async () => {
  const exited = new Promise((r) => worker.once("exit", r));
  worker.kill("SIGTERM");
  expect(await exited).toBe(0);
  await db.stop();
  await rm(data, { recursive: true, force: true });
});

async function submit(name: string, entries: Entry[], args: string[]) {
  const file = join(data, "upload.zip");
  await writeFile(file, await zip(entries));
  const start = Date.now();
  const out = await new Promise<string>((resolve, reject) =>
    execFile("node", ["src/cli/submit.ts", file, "--submitter", "ana@example.com", ...args], { cwd: root, env }, (err, o, e) => (err ? reject(new Error(e)) : resolve(o))));
  const seconds = (Date.now() - start) / 1000;
  console.log(`${name} (${seconds.toFixed(1)} s)\n${out}`);
  return { out, seconds, id: /submission (\S+)/.exec(out)![1]! };
}

// With GATE_AI_REVIEW=claude this calls the real API. Otherwise the missing review holds back all that is not blocked.
it("runs the four demo submissions", async () => {
  const ai = process.env.GATE_AI_REVIEW === "claude";
  const args = ({ to }: Sample) => ["--purpose", to.purpose, "--users", String(to.users), "--data-class", to.dataClass, ...to.systems.flatMap((s) => ["--system", s])];
  const notes = await submit("notes formatter", DEMO.notes.files, args(DEMO.notes));
  const fees = await submit("fee tracker", DEMO.fees.files, args(DEMO.fees));
  const deal = await submit("deal summarizer", summarizer(`"${fakeAwsKey()}"`), args(DEMO.deal));
  const fixed = await submit("deal summarizer, key removed", DEMO.deal.files, ["--submission", deal.id]);

  for (const [r, sample] of [[notes, DEMO.notes], [fees, DEMO.fees], [fixed, DEMO.deal]] as const) {
    expect(r.out.split("\n")[1]).toBe(ai ? sample.outcome : "human_review");
    if (!ai) expect(r.out).not.toMatch(/R3: (?!no complete evidence from ai-reviewer)|R9/);
  }
  expect(deal.out).toMatch(/blocked[^]*R1: exposed secret[^]*summarize\.py:4/);
  expect(await verifyLog(db.owner)).toMatchObject({ ok: true, count: 24 });
});
