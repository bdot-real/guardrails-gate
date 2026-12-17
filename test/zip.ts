import { randomInt } from "node:crypto";
import yazl from "yazl";

export type Entry = [path: string, body: string | Buffer, mode?: number];

export function zip(entries: Entry[]): Promise<Buffer> {
  const z = new yazl.ZipFile();
  for (const [path, body, mode] of entries) z.addBuffer(Buffer.from(body), path, { mode: mode ?? 0o100644 });
  z.end();
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    z.outputStream.on("data", (c: Buffer) => chunks.push(c)).on("end", () => resolve(Buffer.concat(chunks))).on("error", reject);
  });
}

/** yazl refuses to write unsafe names, so write a safe one of equal length and patch the bytes. */
export async function zipWithRawName(name: string): Promise<Buffer> {
  const placeholder = "x".repeat(Buffer.byteLength(name));
  const buf = await zip([[placeholder, "x"]]);
  for (let i = buf.indexOf(placeholder); i !== -1; i = buf.indexOf(placeholder, i + 1)) buf.write(name, i);
  return buf;
}

/** Shaped like an AWS key but random, and built at run time so no scanner flags this repository. */
export function fakeAwsKey(): string {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  return "AKIA" + Array.from({ length: 16 }, () => chars[randomInt(chars.length)]).join("");
}
