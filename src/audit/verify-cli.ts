// npm run audit:verify [-- <seq>:<hash>]   Checks the chain, against a separately stored head if given.
import pg from "pg";
import { verifyLog } from "./log.ts";

const [seq, hash] = (process.argv[2] ?? "").split(":");
if (process.argv[2] && !(Number(seq) >= 1 && /^[0-9a-f]{64}$/.test(hash ?? ""))) {
  console.error("The anchor must look like <seq>:<hash>.");
  process.exit(2);
}
const db = new pg.Client({ connectionString: process.env.DATABASE_URL });
await db.connect();
const result = await verifyLog(db, hash ? { seq: Number(seq), hash } : undefined);
await db.end();
if (result.ok) {
  console.log(`OK: ${result.count} events. Head ${result.count}:${result.head}`);
  if (!hash) console.log("No anchor given, so events removed from the end would not be noticed.");
} else {
  console.error(`BROKEN at event ${result.seq}: ${result.problem}`);
  process.exit(1);
}
