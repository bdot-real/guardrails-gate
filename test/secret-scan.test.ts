import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { intakeZip } from "../src/intake/intake.ts";
import { parseGitleaks } from "../src/scanners/reports.ts";
import { gitleaksArgs } from "../src/scanners/run.ts";
import { makeSecretsRepo } from "../src/scanners/secrets-repo.ts";
import { type Entry, fakeAwsKey, zip } from "./zip.ts";

const root = fileURLToPath(new URL("../", import.meta.url));
const gitleaks = join(root, ".tools/gitleaks");

let dir: string;
beforeEach(async () => { dir = await mkdtemp(join(tmpdir(), "gate-")); });
afterEach(() => rm(dir, { recursive: true, force: true }));

/** The real path from zip to findings, with the pinned Gitleaks binary in place of the container. */
async function scan(entries: Entry[]) {
  if (!existsSync(gitleaks)) throw new Error("run `npm run setup:tools` first"); // fail, never skip
  const snap = await intakeZip(await zip(entries), join(dir, "tree"));
  const repo = join(dir, "repo");
  await makeSecretsRepo(join(dir, "tree"), snap.files.length, repo);
  await mkdir(join(dir, "out"));
  const [, ...args] = gitleaksArgs({ src: repo, out: join(dir, "out"), config: join(root, "config"), rules: "" });
  const r = spawnSync(gitleaks, args, { encoding: "utf8", cwd: dir });
  const report = await readFile(join(dir, "out/gitleaks.json"), "utf8").catch(() => null);
  return { report, repo, result: parseGitleaks({ exitCode: r.status, report, stderr: r.stderr }) };
}

const leak = (key: string): Entry => ["src/app.py", `import os\n\naws_key = "${key}"\n`];

describe("secrets in an uploaded zip", () => {
  it("are found, with file and line, and the value never reaches the report", async () => {
    const key = fakeAwsKey();
    const { result, report } = await scan([leak(key), ["README.md", "hi"]]);
    expect(result).toMatchObject({ status: "complete", findings: [{ kind: "secret", file: "src/app.py", line: 3 }] });
    expect(report).not.toContain(key);
  });

  it("a clean zip is complete with no findings", async () => {
    expect((await scan([["a.py", "print(1)\n"]])).result).toEqual({ tool: "gitleaks", status: "complete", findings: [] });
  });

  it.each<[string, (key: string) => Entry[]]>([
    [".gitignore", (k) => [leak(k), [".gitignore", "*\n"]]],
    [".gitattributes -diff", (k) => [leak(k), [".gitattributes", "* -diff\n*.py binary\n"]]],
    ["nested .gitattributes", (k) => [leak(k), ["src/.gitattributes", "app.py -diff\n"]]],
    [".gitleaks.toml", (k) => [leak(k), [".gitleaks.toml", "[allowlist]\npaths = ['''.*''']\n"]]],
    [".gitleaksignore", (k) => [leak(k), [".gitleaksignore", "src/app.py:aws-access-token:3\n"]]],
    ["gitleaks:allow comment", (k) => [["src/app.py", `\n\naws_key = "${k}" # gitleaks:allow\n`]]],
    ["a NUL byte", (k) => [["src/app.py", `\0\n\naws_key = "${k}"\n`]]],
  ])("cannot be hidden by %s", async (_name, entries) => {
    const { result } = await scan(entries(fakeAwsKey()));
    expect(result.status).toBe("complete");
    expect(result.findings.map((f) => f.file)).toContain("src/app.py");
  });

  // Gitleaks' own default config skips all of these paths without reporting it.
  it.each([
    "bower_components/x.js", "vendor/github.com/x/a.go", "jquery-app.js", "logo.svg",
    "package-lock.json", "go.mod", "venv/lib/x.py", "gitleaks.toml", "data.xlsx",
  ])("are found in %s", async (path) => {
    const { result } = await scan([[path, `aws_key = "${fakeAwsKey()}"\n`]]);
    expect(result).toMatchObject({ status: "complete", findings: [{ file: path }] });
  });

  it("are not falsely reported in a real lockfile", async () => {
    const { result } = await scan([["package-lock.json", await readFile(join(root, "package-lock.json"))]]);
    expect(result).toEqual({ tool: "gitleaks", status: "complete", findings: [] });
  });

  it("uses a repository that does not depend on where it was made", async () => {
    const { repo } = await scan([["a", "1"]]);
    expect(await readFile(join(repo, ".git/config"), "utf8")).not.toMatch(/worktree/);
  });

  it("commits the submitted bytes unchanged", async () => {
    const { repo } = await scan([["w.txt", "a\r\n$Id$\r\n"], [".gitattributes", "* text=auto ident\n"]]);
    expect(execFileSync("git", ["--git-dir", join(repo, ".git"), "show", "HEAD:w.txt"], { encoding: "utf8" })).toBe("a\r\n$Id$\r\n");
  });
});
