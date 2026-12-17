import { execFile, spawn } from "node:child_process";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, it } from "vitest";
import { verifyLog } from "../src/audit/log.ts";
import { startPostgres } from "./postgres.ts";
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

it("runs the four demo submissions", async () => {
  const notes = await submit("notes formatter", [["notes.py", "def tidy(text):\n    return text.strip()\n"]],
    ["--purpose", "Tidy meeting notes", "--users", "1", "--data-class", "none"]);
  const fees = await submit("fee tracker", [["fees.py", "def total(fees):\n    return sum(fees)\n"], ["requirements.txt", "openpyxl==3.1.5\n"]],
    ["--purpose", "Track fees", "--users", "8", "--data-class", "internal"]);
  const summarizer = (key: string): Entry[] => [["summarize.py", `import os\n\nAPI_KEY = ${key}\n\n\ndef summarize(deal):\n    return deal[:200]\n`]];
  const deal = await submit("deal summarizer", summarizer(`"${fakeAwsKey()}"`), ["--purpose", "Summarize deals", "--users", "5", "--data-class", "client"]);
  const fixed = await submit("deal summarizer, key removed", summarizer('os.environ["API_KEY"]'), ["--submission", deal.id]);

  // Until the AI reviewer exists, R3 holds everything that is not blocked for a human.
  const onlyAiMissing = /R3: (?!no complete evidence from ai-reviewer)/;
  for (const r of [notes, fees, fixed]) {
    expect(r.out).toMatch(/human_review/);
    expect(r.out).not.toMatch(onlyAiMissing);
  }
  expect(fees.out).toMatch(/R7/);
  expect(deal.out).toMatch(/blocked[^]*R1: exposed secret[^]*summarize\.py:3/);
  expect(fixed.out).toMatch(/R5/);
  expect(await verifyLog(db.owner)).toMatchObject({ ok: true, count: 20 });
});
