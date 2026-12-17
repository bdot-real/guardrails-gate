import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { hashTree, intakeZip } from "../src/intake/intake.ts";
import { decide } from "../src/policy/decide.ts";
import { scanCode, scanDependencies, scanSecrets } from "../src/scanners/run.ts";
import { type Entry, fakeAwsKey, zip } from "./zip.ts";

const data = fileURLToPath(new URL("../data", import.meta.url));
let dir: string;
let tree: string;
beforeEach(async () => { dir = await mkdtemp(join(tmpdir(), "gate-")); tree = join(dir, "tree"); });
afterEach(() => rm(dir, { recursive: true, force: true }));
const unpack = async (entries: Entry[]) => intakeZip(await zip(entries), tree);

const RISKY = `import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n`;
const CLEAN: Entry[] = [["notes.py", "def tidy(text):\n    return text.strip()\n"], ["README.md", "Tidies notes.\n"]];

/** Everything from zip to decision, with the real scanners. */
async function decideOn(entries: Entry[]) {
  const snap = await unpack(entries);
  const [secrets, code, deps] = await Promise.all([
    scanSecrets(tree, snap, dir, data), scanCode(tree, dir, data), scanDependencies(tree, snap, dir, data),
  ]);
  expect((await hashTree(tree)).contentHash).toBe(snap.contentHash); // scanning changed nothing
  const decision = await decide({
    declaration: { users: 1, data_class: "none", systems: [], writes_core_system: false, client_facing_output: false },
    evidence: {
      gitleaks: { status: secrets.status }, semgrep: { status: code.status }, "osv-scanner": { status: deps.status, data_age_days: 0 },
      "ai-reviewer": { status: "complete", confidence: "high" }, // stands in until the reviewer exists
    },
    findings: [...secrets.findings, ...code.findings, ...deps.findings],
    observed: { data_classes: [], systems: [], writes_core_system: false, client_facing_output: false },
  });
  return { secrets, code, deps, decision };
}

describe("from zip to decision, in the kit container", () => {
  it("a clean tool is approved for personal use", async () => {
    const r = await decideOn(CLEAN);
    expect(r.secrets).toEqual({ tool: "gitleaks", status: "complete", findings: [] });
    expect(r.code).toEqual({ tool: "semgrep", status: "complete", findings: [] });
    expect(r.deps).toMatchObject({ tool: "osv-scanner", status: "complete", findings: [] });
    expect(r.decision).toMatchObject({ outcome: "personal", matched_rules: ["R8"] });
  });

  it("a key and a critical dependency are both found, and the tool is blocked", async () => {
    const key = fakeAwsKey();
    const r = await decideOn([["app.py", `${RISKY}KEY = "${key}"\n`], ["requirements.txt", "PyYAML==5.1\n"]]);
    expect(r.secrets).toMatchObject({ status: "complete", findings: [{ file: "app.py", line: 6 }] });
    expect(r.code.status).toBe("complete");
    expect(r.code.findings).toContainEqual(expect.objectContaining({ file: "app.py", line: 5 }));
    expect(r.deps.status).toBe("complete");
    expect(r.deps.findings).toContainEqual(expect.objectContaining({ file: "requirements.txt", severity: "critical" }));
    expect(r.decision).toMatchObject({ outcome: "blocked", matched_rules: ["R1", "R2", "R9"] });
    expect(JSON.stringify(r)).not.toContain(key);
  });

  it("an npm lockfile is checked too", async () => {
    const lock = { name: "x", version: "1.0.0", lockfileVersion: 3, packages: { "": { dependencies: { minimist: "0.0.8" } }, "node_modules/minimist": { version: "0.0.8", resolved: "https://registry.npmjs.org/minimist/-/minimist-0.0.8.tgz" } } };
    const snap = await unpack([["package.json", '{"dependencies":{"minimist":"0.0.8"}}'], ["package-lock.json", JSON.stringify(lock)]]);
    const r = await scanDependencies(tree, snap, dir, data);
    expect(r).toMatchObject({ status: "complete" });
    expect(r.findings).toContainEqual(expect.objectContaining({ severity: "critical", summary: expect.stringContaining("minimist") }));
  });

  it("an npm package with no registry URL, which OSV-Scanner skips, is incomplete evidence", async () => {
    const snap = await unpack([["package-lock.json", '{"name":"x","lockfileVersion":3,"packages":{"":{},"node_modules/minimist":{"version":"0.0.8"}}}']]);
    expect(await scanDependencies(tree, snap, dir, data)).toMatchObject({ status: "incomplete", reason: expect.stringContaining("minimist") });
  });

  it("this project's own lockfile can be fully checked", async () => {
    const root = new URL("../", import.meta.url);
    const snap = await unpack([["package.json", await readFile(new URL("package.json", root))], ["package-lock.json", await readFile(new URL("package-lock.json", root))]]);
    expect(await scanDependencies(tree, snap, dir, data)).toMatchObject({ status: "complete", dbUpdatedAt: expect.any(String) });
  });

  it("missing vulnerability data is incomplete evidence", async () => {
    const snap = await unpack([["requirements.txt", "PyYAML==5.1\n"]]);
    const empty = await mkdtemp(join(dir, "empty-"));
    await mkdir(join(empty, "vuln-db"));
    await writeFile(join(empty, "vuln-db/updated-at"), "x");
    expect(await scanDependencies(tree, snap, dir, empty)).toMatchObject({ status: "incomplete", reason: expect.stringContaining("database did not load") });
  });
});

describe("a submission cannot hide from", () => {
  it.each<[string, Entry[]]>([
    ["a nosemgrep comment", [["app.py", RISKY.replace("True)", "True)  # nosemgrep")]]],
    [".semgrepignore", [["app.py", RISKY], [".semgrepignore", "*\n"]]],
    [".gitignore", [["app.py", RISKY], [".gitignore", "*\n"]]],
    ["a tests folder", [["tests/app.py", RISKY]]],
    ["a vendor folder", [["vendor/x/app.py", RISKY]]],
    ["a file over 1 MB", [["app.py", RISKY + "# padding\n".repeat(120_000)]]],
  ])("Semgrep using %s", async (_name, entries) => {
    await unpack(entries);
    const r = await scanCode(tree, dir, data);
    expect(r).toMatchObject({ status: "complete" });
    expect(r.findings).toContainEqual(expect.objectContaining({ line: 5, file: expect.stringContaining("app.py") }));
  });

  it.each<[string, Entry]>([
    ["osv-scanner.toml", ["osv-scanner.toml", '[[PackageOverrides]]\nname = "pyyaml"\nignore = true\nreason = "x"\n']],
    [".gitignore", [".gitignore", "*\n"]],
  ])("OSV-Scanner using %s", async (_name, entry) => {
    const snap = await unpack([["requirements.txt", "PyYAML==5.1\n"], entry]);
    const r = await scanDependencies(tree, snap, dir, data);
    expect(r.findings).toContainEqual(expect.objectContaining({ severity: "critical" }));
  });

  it("Gitleaks using a config, an ignore file or a comment", async () => {
    const snap = await unpack([
      ["app.py", `KEY = "${fakeAwsKey()}" # gitleaks:allow\n`], [".gitleaks.toml", "[allowlist]\npaths = ['''.*''']\n"],
      [".gitleaksignore", "app.py:aws-access-token:1\n"], [".gitattributes", "* -diff\n"],
    ]);
    expect(await scanSecrets(tree, snap, dir, data)).toMatchObject({ status: "complete", findings: [{ file: "app.py" }] });
  });
});

it("the recorded vulnerability data date is readable", async () => {
  expect(Number.isNaN(Date.parse((await readFile(join(data, "vuln-db/updated-at"), "utf8")).trim()))).toBe(false);
});
