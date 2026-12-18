// npm run demo   Everything for docs/demo-script.md: a temporary database, the worker and the portal.
// Nothing is kept after Ctrl-C. GATE_AI_REVIEW=claude turns on the AI reviewer, which sends code to the Claude API.
import { spawn } from "node:child_process";
import type { Server } from "node:http";
import { access, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_PORT, startPortal } from "../src/portal/start.ts";
import { startPostgres } from "../test/postgres.ts";
import { DEMO, summarizer } from "../test/samples.ts";
import { fakeAwsKey, zip } from "../test/zip.ts";

const root = fileURLToPath(new URL("../", import.meta.url));
for (const [path, fix] of [["data/vuln-db", "update:vuln-db"], ["data/semgrep-rules", "pack:semgrep-rules"], ["dist/index.html", "build"]] as const) {
  await access(join(root, path)).catch(() => { console.error(`${path} is missing. Run: npm run ${fix}`); process.exit(1); });
}
const samples = join(root, "data/demo");
await mkdir(samples, { recursive: true });
await writeFile(join(samples, "1-notes-formatter.zip"), await zip(DEMO.notes.files));
await writeFile(join(samples, "2-fee-tracker.zip"), await zip(DEMO.fees.files));
await writeFile(join(samples, "3-deal-summarizer.zip"), await zip(summarizer(`"${fakeAwsKey()}"`)));
await writeFile(join(samples, "4-deal-summarizer-fixed.zip"), await zip(DEMO.deal.files));

const db = await startPostgres();
const data = await mkdtemp(join(tmpdir(), "gate-demo-"));
for (const d of ["vuln-db", "semgrep-rules"]) await symlink(join(root, "data", d), join(data, d));
const worker = spawn("node", [join(root, "src/cli/worker.ts")], { env: { ...process.env, DATABASE_URL: db.url, GATE_DATA: data }, stdio: "inherit" });
let server: Server | undefined;
let stopping = false;
async function stop(): Promise<void> {
  if (stopping) return;
  stopping = true;
  server?.close();
  server?.closeAllConnections();
  if (worker.exitCode === null) {
    const gone = new Promise((r) => worker.once("exit", r));
    worker.kill("SIGTERM");
    await gone;
  }
  await db.stop().catch(() => {}); // Ctrl-C reaches Postgres too, so it may already be gone
  await rm(db.dir, { recursive: true, force: true });
  await rm(data, { recursive: true, force: true });
}
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.removeAllListeners(signal); // embedded-postgres adds its own, which exits before this has cleaned up
  process.on(signal, stop);
}
const lost = (err: Error) => { if (!stopping) console.error("database connection lost:", err.message); };
db.owner.on("error", lost);
db.app.on("error", lost);
worker.once("exit", () => { if (!stopping) { console.error("the worker stopped"); void stop(); } });

const port = Number(process.env.PORT ?? DEFAULT_PORT);
try {
  server = await startPortal(db.app, data, port);
  console.log(`sample zips: ${samples}\nCtrl-C to stop`);
} catch (err) {
  const busy = (err as NodeJS.ErrnoException).code === "EADDRINUSE";
  console.error(busy ? `Port ${port} is in use. Stop the other demo, or set PORT to another number.` : err);
  process.exitCode = 1;
  await stop();
}
