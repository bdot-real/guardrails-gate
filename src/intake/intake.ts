import { createHash } from "node:crypto";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import yauzl from "yauzl";

export interface Limits {
  files: number;
  fileBytes: number;
  totalBytes: number;
}

export const DEFAULT_LIMITS: Limits = { files: 5_000, fileBytes: 20 << 20, totalBytes: 200 << 20 };

export interface Snapshot {
  contentHash: string;
  files: { path: string; sha256: string; bytes: number }[];
}

/** A submission we will not accept. The message is written for the submitter. */
export class IntakeError extends Error {}

const S_IFMT = 0o170000;
const S_IFREG = 0o100000;
const S_IFDIR = 0o040000;

const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

/** Characters some filesystems (HFS+) ignore when comparing names, so `.g<ZWNJ>it` opens `.git`. */
const IGNORABLE = /[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;

function checkPath(raw: string): string {
  const path = raw.normalize("NFC");
  const bad = (why: string) => new IntakeError(`The zip contains a path we cannot accept (${why}): ${JSON.stringify(raw)}`);
  if (path.includes("\\") || /[\u0000-\u001f\u007f]/.test(path)) throw bad("unusual characters");
  if (path.startsWith("/") || /^[a-z]:/i.test(path)) throw bad("absolute path");
  const parts = path.replace(/\/$/, "").split("/");
  if (parts.some((p) => p === "" || p === "." || p === "..")) throw bad("it could escape its folder");
  for (const p of parts) {
    const name = p.replace(IGNORABLE, "").toLowerCase().replace(/[. ]+$/, "");
    // Submitted git metadata could run hooks, and git skips the contents of a nested repository.
    if (name === ".git" || name === "git~1") {
      throw new IntakeError("The zip contains a .git folder. Delete that folder, or export the code without it, and zip again.");
    }
    if (name === "node_modules") {
      throw new IntakeError("The zip contains a node_modules folder. Delete that folder and zip again. Keep package.json and package-lock.json: they are enough for us to check your dependencies.");
    }
  }
  return path;
}

/** Unpack into `dest`, which must be empty, and hash exactly what was written. */
export async function intakeZip(zip: Buffer, dest: string, limits: Limits = DEFAULT_LIMITS): Promise<Snapshot> {
  await mkdir(dest, { recursive: true });
  if ((await readdir(dest)).length > 0) throw new Error(`intake destination is not empty: ${dest}`);

  const files: Snapshot["files"] = [];
  const seen = new Set<string>();
  let total = 0;
  let entries = 0;

  const archive = await open(zip);
  for await (const entry of readable(archive.eachEntry())) {
    if (++entries > limits.files) throw new IntakeError(`The zip has more than ${limits.files} entries.`);
    const path = checkPath(entry.fileName);

    const type = (entry.externalFileAttributes >>> 16) & S_IFMT;
    if (type !== 0 && type !== S_IFREG && type !== S_IFDIR) {
      throw new IntakeError(`The zip contains a link or special file: ${JSON.stringify(path)}`);
    }
    if (path.endsWith("/")) continue;
    if (type === S_IFDIR) throw new IntakeError(`The zip is malformed at ${JSON.stringify(path)}`);

    // Two names that differ only by case or accents would overwrite each other on some disks.
    const key = path.replace(IGNORABLE, "").toLowerCase();
    if (seen.has(key)) throw new IntakeError(`The zip contains two files with the same name: ${JSON.stringify(path)}`);
    seen.add(key);

    // Count real bytes. The size stated in the zip can be a lie.
    const chunks: Buffer[] = [];
    let bytes = 0;
    try {
      for await (const chunk of await archive.openReadStreamPromise(entry)) {
        bytes += chunk.length;
        total += chunk.length;
        if (bytes > limits.fileBytes) throw new IntakeError(`File is too large: ${JSON.stringify(path)}`);
        if (total > limits.totalBytes) throw new IntakeError("The zip is too large once unpacked.");
        chunks.push(chunk);
      }
    } catch (err) {
      if (err instanceof IntakeError) throw err;
      throw new IntakeError(`Could not read ${JSON.stringify(path)} (damaged or password-protected).`);
    }

    const body = Buffer.concat(chunks);
    const target = join(dest, path);
    try {
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, body, { flag: "wx", mode: 0o644 });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "EEXIST" || code === "ENOTDIR" || code === "EISDIR") {
        throw new IntakeError(`The zip uses one name for two things: ${JSON.stringify(path)}`);
      }
      throw err;
    }
    files.push({ path, sha256: sha256(body), bytes });
  }
  if (files.length === 0) throw new IntakeError("The zip has no files in it.");
  return snapshot(files);
}

/** yauzl rejects some unsafe or damaged entries itself. Report those as a refusal, not a crash. */
async function* readable<T>(entries: AsyncIterableIterator<T>): AsyncGenerator<T> {
  while (true) {
    let next: IteratorResult<T>;
    try {
      next = await entries.next();
    } catch (err) {
      throw new IntakeError(`The zip is damaged or contains an unsafe path (${(err as Error).message}).`);
    }
    if (next.done) return;
    yield next.value;
  }
}

async function open(zip: Buffer): Promise<yauzl.ZipFile> {
  try {
    return await yauzl.fromBufferPromise(zip, { lazyEntries: true, strictFileNames: true });
  } catch {
    throw new IntakeError("This is not a readable zip file.");
  }
}

/**
 * The hash covers paths and contents in a fixed order, not the zip itself, so re-zipping the same
 * files gives the same hash. JSON framing keeps a path from being confused with its neighbour.
 */
function snapshot(files: Snapshot["files"]): Snapshot {
  const sorted = [...files].sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  return { contentHash: sha256(JSON.stringify(sorted.map((f) => [f.path, f.sha256]))), files: sorted };
}

/** Re-hash a folder on disk, to prove that what gets scanned is what was submitted. */
export async function hashTree(root: string): Promise<Snapshot> {
  const files: Snapshot["files"] = [];
  const walk = async (rel: string): Promise<void> => {
    for (const e of await readdir(join(root, rel), { withFileTypes: true })) {
      const path = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) await walk(path);
      else if (e.isFile()) {
        const body = await readFile(join(root, path));
        files.push({ path: path.normalize("NFC"), sha256: sha256(body), bytes: body.length });
      } else throw new Error(`unexpected file type in snapshot: ${path}`);
    }
  };
  await walk("");
  return snapshot(files);
}
