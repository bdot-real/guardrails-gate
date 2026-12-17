import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { intakeZip } from "../src/intake/intake.ts";
import { parseGitleaks, parseOsv, parseSemgrep } from "../src/scanners/reports.ts";
import { hasUnpinned, scanSecrets, unlockedManifests } from "../src/scanners/run.ts";
import { type Entry, zip } from "./zip.ts";

const raw = (report: unknown, exitCode: number | null = 0, stderr = "") => ({
  exitCode, stderr, report: report === null ? null : typeof report === "string" ? report : JSON.stringify(report),
});
const osv = (r: ReturnType<typeof raw>) => parseOsv(r, []);

describe.each([["gitleaks", parseGitleaks], ["semgrep", parseSemgrep], ["osv-scanner", osv]] as const)("%s", (_n, parse) => {
  it.each([
    ["timeout", raw([], null)], ["bad exit", raw([], 2)], ["no report", raw(null)], ["empty file", raw("")],
    ["truncated", raw('[{"File":')], ["null", raw("null")], ["wrong shape", raw({ nope: 1 })], ["wrong items", raw([{}])],
  ])("%s is incomplete, never clean", (_case, r) => expect(parse(r).status).toBe("incomplete"));
});

it("gitleaks: an empty report without the canary is incomplete", () => {
  expect(parseGitleaks(raw([]))).toMatchObject({ status: "incomplete", reason: expect.stringContaining("planted") });
});

describe("semgrep", () => {
  const report = (over = {}) => ({ results: [], errors: [], paths: { scanned: ["/src/a.py"] }, ...over });
  it("maps findings without copying source lines or messages", () => {
    const r = parseSemgrep(raw(report({ results: [{ check_id: "py.eval", path: "/src/a.py", start: { line: 4 }, extra: { severity: "ERROR", message: "SECRET", lines: "SECRET" } }] })));
    expect(r).toEqual({ tool: "semgrep", status: "complete", findings: [{ source: "semgrep", kind: "code", severity: "high", file: "a.py", line: 4, summary: "py.eval" }] });
  });
  it("caps findings that are not about security", () => {
    const sev = (category?: string) => parseSemgrep(raw(report({ results: [{ check_id: "x", path: "/src/a", start: { line: 1 }, extra: { severity: "ERROR", metadata: { category } } }] }))).findings[0]?.severity;
    expect([sev("security"), sev("best-practice"), sev()]).toEqual(["high", "medium", "high"]);
  });
  it("is incomplete if nothing was scanned or it hit errors", () => {
    expect(parseSemgrep(raw(report({ paths: { scanned: [] } }))).status).toBe("incomplete");
    expect(parseSemgrep(raw(report({ errors: [{ level: "error" }] }))).status).toBe("incomplete");
    expect(parseSemgrep(raw(report({ errors: [{ level: "warn", type: "Timeout" }] }))).status).toBe("incomplete");
    expect(parseSemgrep(raw(report({ errors: [{ level: "warn", type: "Syntax error" }] }))).status).toBe("complete");
  });
});

describe("osv-scanner", () => {
  const vuln = (ids: string[], max_severity: string) => ({
    results: [{ source: { path: "/src/package-lock.json" }, packages: [{ package: { name: "p", version: "1" }, groups: [{ ids, max_severity }] }] }],
  });
  it.each([["9.8", "critical"], ["7.0", "high"], ["5", "medium"], ["", "unknown"]])("score %j is %s", (score, sev) => {
    expect(osv(raw(vuln(["GHSA-1"], score), 1)).findings[0]?.severity).toBe(sev);
  });
  it("treats a known-malicious package as critical although it has no score", () => {
    expect(osv(raw(vuln(["MAL-2025-1"], ""), 1)).findings[0]?.severity).toBe("critical");
  });
  it("is incomplete when a package was listed but never looked up", () => {
    const pkg = (p: object) => osv(raw({ results: [{ source: { path: "/src/package-lock.json" }, packages: [{ package: p }] }] }));
    expect(pkg({ name: "p", version: "1", purl: "pkg:npm/p@1?source=PUBLIC_REGISTRY" }).status).toBe("complete");
    expect(pkg({ name: "p", version: "1", purl: "pkg:npm/p@1?source=LOCAL" }).status).toBe("incomplete");
    expect(pkg({ name: "p", version: "" }).status).toBe("incomplete");
  });
  it("is incomplete when its database did not load, though it exits 0 and looks clean", () => {
    expect(osv(raw({ results: [] }, 0, "could not load db for npm")).status).toBe("incomplete");
  });
  it("finding no packages is fine unless a manifest has no lockfile", () => {
    expect(parseOsv(raw(null, 128), []).status).toBe("complete");
    expect(parseOsv(raw(null, 128), ["package.json"])).toMatchObject({ status: "incomplete", reason: expect.stringContaining("package.json") });
  });
});

it("finds manifests that no lockfile covers", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gate-"));
  const deps = JSON.stringify({ dependencies: { x: "1" } });
  const check = async (sub: string, entries: Entry[]) => unlockedManifests(join(dir, sub), await intakeZip(await zip(entries), join(dir, sub)));
  expect(await check("1", [["package.json", deps]])).toEqual(["package.json"]);
  expect(await check("2", [["package.json", "{}"]])).toEqual([]);
  expect(await check("3", [["package-lock.json", "{}"], ["apps/a/package.json", deps]])).toEqual([]);
  expect(await check("4", [["a/package-lock.json", "{}"], ["b/package.json", deps]])).toEqual(["b/package.json"]);
  expect(await check("5", [["requirements.txt", "requests\n"]])).toEqual(["requirements.txt"]);
  expect(await check("6", [["requirements.txt", "requests==2.32.0\n"], ["pyproject.toml", ""]])).toEqual([]);
  expect(await check("7", [["Gemfile", ""], ["composer.json", "{}"], ["Cargo.toml", ""]])).toHaveLength(3);
  await rm(dir, { recursive: true });
});

it.each([
  ["a==1.0\nb[x]==2 ; python_version > '3'\n# c\n\n--index-url https://x", false],
  ["a==1.0 \\\n  --hash=sha256:abc", false],
  ["a", true], ["a>=1", true], ["a==1.*", true], ["a==1,<2", true], ["-r other.txt", true], ["git+https://x/y", true],
])("requirements %j unpinned: %s", (text, want) => expect(hasUnpinned(text)).toBe(want));

it("a scan that cannot even start is incomplete evidence, not an exception", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gate-"));
  // A submission using the planted secret's own file name breaks the file count.
  const snap = await intakeZip(await zip([["~gate-canary.txt", "x"]]), join(dir, "tree"));
  expect(await scanSecrets(join(dir, "tree"), snap, join(dir, "work"), dir)).toMatchObject({ status: "incomplete", reason: expect.stringContaining("expected 2 files") });
  await rm(dir, { recursive: true });
});
