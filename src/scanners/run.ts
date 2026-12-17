import { execFile, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Snapshot } from "../intake/intake.ts";
import type { Source } from "../policy/decide.ts";
import { parseGitleaks, parseOsv, parseSemgrep, type RawRun, type ScanResult } from "./reports.ts";
import { makeSecretsRepo } from "./secrets-repo.ts";

const CONFIG = fileURLToPath(new URL("../../config", import.meta.url));
const IMAGE = process.env.GATE_SCANNER_IMAGE ?? "code-audit-kit/static:0.1.0";
const TIMEOUT_MS = 5 * 60_000;

type Paths = { src: string; out: string; config: string; rules: string };
const IN_CONTAINER: Paths = { src: "/src", out: "/out", config: "/config", rules: "/rules" };

export const gitleaksArgs = (p: Paths) => [
  "gitleaks", "git", p.src, "--config", `${p.config}/gitleaks.toml`, "--ignore-gitleaks-allow", "--redact",
  "--no-banner", "--exit-code", "0", "--report-format", "json", "--report-path", `${p.out}/gitleaks.json`,
];

export const semgrepArgs = (p: Paths) => [
  "semgrep", "scan", "--metrics=off", "--disable-version-check", "--quiet", "--disable-nosem", "--no-git-ignore",
  "--max-target-bytes", "0",
  "--json", "-o", `${p.out}/semgrep.json`, "--no-rewrite-rule-ids", "--config", `${p.rules}/rules.json`, p.src,
];

export const osvArgs = (p: Paths) => [
  "osv-scanner", "scan", "source", "-r", "--offline-vulnerabilities", "--no-resolve", "--no-ignore", "--all-packages",
  "--config", `${p.config}/osv-scanner.toml`, "--format", "json", "--output-file", `${p.out}/osv.json`, p.src,
];

/**
 * `data` is the folder that `update:vuln-db` and `pack:semgrep-rules` fill.
 * Same isolation as code-audit-kit/kit/scan.py: no network, no capabilities, submission read-only.
 */
async function inContainer(argv: string[], src: string, out: string, data: string, report: string): Promise<RawRun> {
  await mkdir(out, { recursive: true });
  const name = `gate-${randomUUID()}`;
  const args = [
    "run", "--rm", "--name", name, "--pull", "never", "--network", "none", "--read-only",
    "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--memory", "4g", "--pids-limit", "512",
    "--user", `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`,
    "-v", `${src}:/src:ro`, "-v", `${out}:/out:rw`, "-v", `${CONFIG}:/config:ro`, "-v", `${data}/vuln-db:/cache:ro`,
    "-v", `${data}/semgrep-rules:/rules:ro`,
    "--tmpfs", "/tmp:rw,size=1g,mode=1777", "-e", "HOME=/tmp", "-w", "/config", // Semgrep reads .semgrepignore from here
    "-e", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/cache/osv",
    "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
    IMAGE, ...argv,
  ];
  const { exitCode, stderr } = await new Promise<{ exitCode: number | null; stderr: string }>((resolve) => {
    const child = spawn("docker", args, { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      execFile("docker", ["kill", name], { timeout: 10_000 }, () => {}); // stopping the client leaves the container running
      child.kill("SIGKILL");
    }, TIMEOUT_MS);
    child.stderr.on("data", (d) => { if (stderr.length < 1 << 20) stderr += d; });
    child.on("error", () => { clearTimeout(timer); resolve({ exitCode: null, stderr }); });
    child.on("close", (code) => { clearTimeout(timer); resolve({ exitCode: timedOut ? null : code, stderr }); });
  });
  return { exitCode, stderr, report: await readFile(join(out, report), "utf8").catch(() => null) };
}

const NPM_LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"];

/** Other ecosystems: a manifest, and the files that would pin its dependencies. */
const LOCKS: Record<string, string[]> = {
  "pyproject.toml": ["poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "requirements.txt"],
  Pipfile: ["Pipfile.lock"],
  Gemfile: ["Gemfile.lock"],
  "composer.json": ["composer.lock"],
  "Cargo.toml": ["Cargo.lock"],
};

/** True if any requirement lacks an exact `==` version. Such lines give OSV-Scanner nothing to look up. */
export function hasUnpinned(requirements: string): boolean {
  return requirements
    .replace(/\\\r?\n/g, " ") // a trailing backslash continues the line
    .split(/\r?\n/)
    .map((l) => l.replace(/(^|\s)#.*$/, "").trim())
    // Options such as --hash and --index-url are not requirements. -r, -c and -e pull in others, so they count.
    .filter((l) => l !== "" && !(l.startsWith("-") && !/^(-[rce]|--(requirement|constraint|editable))\b/.test(l)))
    .some((l) => !/^[A-Za-z0-9._-]+(\[[^\]]*\])?\s*===?\s*[^\s*,;]+\s*(;|--|$)/.test(l));
}

/** Manifests with dependencies that nothing pins to an exact version. */
export async function unlockedManifests(tree: string, snapshot: Snapshot): Promise<string[]> {
  const paths = new Set(snapshot.files.map((f) => f.path));
  const covered = (dir: string, locks: string[]): boolean =>
    locks.some((l) => paths.has(dir === "." ? l : `${dir}/${l}`)) || (dir !== "." && covered(dirname(dir), locks));
  const missing: string[] = [];
  for (const path of paths) {
    const [dir, name] = [dirname(path), path.split("/").at(-1)];
    if (name === "package.json" && !covered(dir, NPM_LOCKS)) {
      const pkg = await readFile(join(tree, path), "utf8").then(JSON.parse).catch(() => null);
      const none = pkg && ["dependencies", "devDependencies", "optionalDependencies"].every((k) => Object.keys(pkg[k] ?? {}).length === 0);
      if (!none) missing.push(path);
    }
    const locks = LOCKS[name ?? ""];
    if (locks && !covered(dir, locks)) missing.push(path);
    if (/^requirements.*\.txt$/i.test(name ?? "") && hasUnpinned(await readFile(join(tree, path), "utf8"))) missing.push(path);
  }
  return missing;
}

/** ADR 0006: whatever goes wrong here is incomplete evidence, never an exception for a caller to miss. */
async function orIncomplete(tool: Source, scan: () => Promise<ScanResult>): Promise<ScanResult> {
  try {
    return await scan();
  } catch (err) {
    return { tool, status: "incomplete", retryable: true, reason: `could not run: ${(err as Error).message.slice(0, 300)}`, findings: [] };
  }
}

/** Secrets only. This must be complete before anything is sent to the AI reviewer. */
export async function scanSecrets(tree: string, snapshot: Snapshot, work: string, data: string): Promise<ScanResult> {
  return orIncomplete("gitleaks", async () => {
    const repo = join(work, "secrets-repo");
    await makeSecretsRepo(tree, snapshot.files.length, repo);
    return parseGitleaks(await inContainer(gitleaksArgs(IN_CONTAINER), repo, join(work, "out-gitleaks"), data, "gitleaks.json"));
  });
}

export async function scanCode(tree: string, work: string, data: string): Promise<ScanResult> {
  return orIncomplete("semgrep", async () =>
    parseSemgrep(await inContainer(semgrepArgs(IN_CONTAINER), tree, join(work, "out-semgrep"), data, "semgrep.json")));
}

export async function scanDependencies(tree: string, snapshot: Snapshot, work: string, data: string): Promise<ScanResult> {
  return orIncomplete("osv-scanner", async () => {
    const raw = await inContainer(osvArgs(IN_CONTAINER), tree, join(work, "out-osv"), data, "osv.json");
    const dbUpdatedAt = (await readFile(join(data, "vuln-db/updated-at"), "utf8")).trim();
    return { ...parseOsv(raw, await unlockedManifests(tree, snapshot)), dbUpdatedAt };
  });
}
