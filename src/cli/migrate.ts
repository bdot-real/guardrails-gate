// npm run db:migrate   Applies new files in db/migrations. DATABASE_URL must be the owner, not the app role.
import { readdir, readFile } from "node:fs/promises";
import pg from "pg";

const dir = new URL("../../db/migrations/", import.meta.url);
const db = new pg.Client({ connectionString: process.env.DATABASE_URL });
await db.connect();
try {
  await db.query("CREATE TABLE IF NOT EXISTS schema_migration (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
  const done = new Set((await db.query("SELECT name FROM schema_migration")).rows.map((r) => r.name));
  for (const name of (await readdir(dir)).filter((n) => /^\d+.*\.sql$/.test(n) && !done.has(n)).sort()) {
    await db.query("BEGIN");
    await db.query(await readFile(new URL(name, dir), "utf8"));
    await db.query("INSERT INTO schema_migration (name) VALUES ($1)", [name]);
    await db.query("COMMIT");
    console.log(`applied ${name}`);
  }
} finally {
  await db.end();
}
