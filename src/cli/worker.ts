// npm run worker   Needs DATABASE_URL. Ctrl-C finishes the jobs in hand, then stops.
import pg from "pg";
import { containerScans, runWorker } from "../worker/worker.ts";

const data = process.env.GATE_DATA ?? new URL("../../data", import.meta.url).pathname;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
pool.on("error", (err) => console.error("database connection lost:", err.message));
const stop = new AbortController();
for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => stop.abort());
console.log("worker started");
await runWorker({ pool, data, scans: containerScans(data) }, stop.signal);
await pool.end();
