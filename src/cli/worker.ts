// npm run worker   Needs DATABASE_URL. Ctrl-C finishes the jobs in hand, then stops.
// GATE_AI_REVIEW=claude sends submitted source code to the Claude API. Without it nothing leaves this machine.
import pg from "pg";
import { realScans, runWorker } from "../worker/worker.ts";

const data = process.env.GATE_DATA ?? new URL("../../data", import.meta.url).pathname;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
pool.on("error", (err) => console.error("database connection lost:", err.message));
const stop = new AbortController();
for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => stop.abort());
const ai = process.env.GATE_AI_REVIEW ?? "off";
if (!["off", "claude"].includes(ai)) throw new Error('GATE_AI_REVIEW must be "claude" or "off"');
console.log(`worker started, AI reviewer: ${ai}`);
await runWorker({ pool, data, scans: realScans(data, ai === "claude") }, stop.signal);
await pool.end();
