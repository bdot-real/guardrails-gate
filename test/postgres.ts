import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import EmbeddedPostgres from "embedded-postgres";
import pg from "pg";

const run = promisify(execFile);

const freePort = () => new Promise<number>((resolve) => {
  const s = createServer().listen(0, "127.0.0.1", () => {
    const { port } = s.address() as { port: number };
    s.close(() => resolve(port));
  });
});

/** A real, temporary Postgres server: role grants, locks and SKIP LOCKED are part of what is tested. */
export async function startPostgres() {
  const dir = await mkdtemp(join(tmpdir(), "gate-pg-"));
  const port = await freePort();
  const server = new EmbeddedPostgres({ databaseDir: join(dir, "data"), port, user: "postgres", password: "test", persistent: false, onLog: () => {} });
  await server.initialise();
  await server.start();
  const owner = new pg.Client({ host: "127.0.0.1", port, user: "postgres", password: "test", database: "postgres" });
  await owner.connect();
  const migrate = () => run("node", [fileURLToPath(new URL("../src/cli/migrate.ts", import.meta.url))], {
    env: { ...process.env, DATABASE_URL: `postgres://postgres:test@127.0.0.1:${port}/postgres` },
  });
  await migrate();
  await migrate(); // a second run must change nothing
  await owner.query("CREATE ROLE app LOGIN PASSWORD 'test' IN ROLE gate_app");
  const url = `postgres://app:test@127.0.0.1:${port}/postgres`;
  const app = new pg.Pool({ connectionString: url, max: 20 });
  return {
    owner, app, url, dir,
    reset: () => owner.query("TRUNCATE submission, version, job, evidence, finding, decision, signoff, audit_event, review"),
    stop: async () => {
      await app.end();
      await owner.end();
      await server.stop();
      await rm(dir, { recursive: true, force: true });
    },
  };
}
