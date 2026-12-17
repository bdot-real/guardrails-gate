import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_LIMITS, hashTree, IntakeError, intakeZip } from "../src/intake/intake.ts";
import { zip, zipWithRawName } from "./zip.ts";

let dir: string;
beforeEach(async () => { dir = await mkdtemp(join(tmpdir(), "gate-")); });
afterEach(() => rm(dir, { recursive: true, force: true }));
const take = (b: Buffer, sub = "t", limits = DEFAULT_LIMITS) => intakeZip(b, join(dir, sub), limits);

describe("content hash (ADR 0008)", () => {
  it("ignores zip order, and matches the tree on disk", async () => {
    const a = await take(await zip([["b.txt", "2"], ["a/x.txt", "1"], ["é.txt", "3"]]), "a");
    const b = await take(await zip([["é.txt", "3"], ["a/x.txt", "1"], ["b.txt", "2"]]), "b");
    expect(a.contentHash).toBe(b.contentHash);
    expect((await hashTree(join(dir, "a"))).contentHash).toBe(a.contentHash);
  });

  it("changes with content, with a name, and when the tree is altered", async () => {
    const a = await take(await zip([["a", "1"]]), "a");
    expect((await take(await zip([["a", "2"]]), "b")).contentHash).not.toBe(a.contentHash);
    expect((await take(await zip([["b", "1"]]), "c")).contentHash).not.toBe(a.contentHash);
    await writeFile(join(dir, "a", "extra"), "x");
    expect((await hashTree(join(dir, "a"))).contentHash).not.toBe(a.contentHash);
  });
});

describe("refusals", () => {
  it.each(["../evil", "a/../../evil", "/etc/evil", "C:/evil", "a\\..\\evil", "a//b", "./a"])("path %s", async (name) => {
    await expect(take(await zipWithRawName(name))).rejects.toThrow(IntakeError);
    expect(await readdir(dir)).toEqual(["t"]);
    expect(await readdir(join(dir, "t"))).toEqual([]);
  });

  it.each([".git/config", "sub/.GIT/hooks/pre-commit", ".g\u200cit/config", "git~1/config"])("git metadata %s", async (name) => {
    await expect(take(await zip([[name, "x"]]))).rejects.toThrow(/\.git folder/);
  });

  it("node_modules, with advice on what to do", async () => {
    await expect(take(await zip([["web/node_modules/x/index.js", "x"]]))).rejects.toThrow(/Delete that folder.*package-lock\.json/);
  });

  it("links", async () => {
    await expect(take(await zip([["l", "/etc/passwd", 0o120777]]))).rejects.toThrow(/link/);
  });

  it("names that collide", async () => {
    await expect(take(await zip([["A.txt", "1"], ["a.txt", "2"]]))).rejects.toThrow(/same name/);
    await expect(take(await zip([["a", "1"], ["a/b", "2"]]), "u")).rejects.toThrow(IntakeError);
  });

  it("too many files, too large a file, too large in total", async () => {
    const two = await zip([["a", "x".repeat(60)], ["b", "x".repeat(60)]]);
    await expect(take(two, "1", { files: 1, fileBytes: 100, totalBytes: 1000 })).rejects.toThrow(/more than 1/);
    await expect(take(two, "2", { files: 9, fileBytes: 50, totalBytes: 1000 })).rejects.toThrow(/too large/);
    await expect(take(two, "3", { files: 9, fileBytes: 100, totalBytes: 100 })).rejects.toThrow(/too large/);
  });

  it("empty and unreadable files", async () => {
    await expect(take(await zip([]), "1")).rejects.toThrow(IntakeError);
    await expect(take(Buffer.from("not a zip"), "2")).rejects.toThrow(IntakeError);
  });
});
