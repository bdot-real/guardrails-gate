import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import type { Pool } from "pg";
import { portal } from "./server.ts";

export const DEFAULT_PORT = 4310;

/** Loopback only, on purpose, until people.ts is replaced by real sign-in. */
export async function startPortal(pool: Pool, data: string, port: number): Promise<Server> {
  const server = portal(pool, data);
  await new Promise<void>((resolve, reject) => server.once("error", reject).listen(port, "127.0.0.1", resolve));
  console.log(`portal: http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  return server;
}
