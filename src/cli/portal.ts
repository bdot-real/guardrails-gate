// npm run portal   Needs DATABASE_URL and `npm run build`. Open to this machine only: there is no real sign-in.
import pg from "pg";
import { DEFAULT_PORT, startPortal } from "../portal/start.ts";

const data = process.env.GATE_DATA ?? new URL("../../data", import.meta.url).pathname;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
pool.on("error", (err) => console.error("database connection lost:", err.message));
const server = await startPortal(pool, data, Number(process.env.PORT ?? DEFAULT_PORT));
for (const signal of ["SIGINT", "SIGTERM"] as const) process.once(signal, () => { server.close(() => pool.end()); server.closeIdleConnections(); });
