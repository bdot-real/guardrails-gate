import { execFile } from "node:child_process";
import { randomInt } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

/** Sorts after ordinary names, so a scan that stops early misses it. */
export const CANARY_PATH = "~gate-canary.txt";

/** A random string shaped like a GitHub token. Generated each time so none is stored in this repo. */
function canarySecret(): string {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  return "ghp_" + Array.from({ length: 36 }, () => chars[randomInt(chars.length)]).join("");
}

/**
 * `gitleaks git` reads history, and a zip has none, so commit the snapshot to a new repository.
 *
 * - The repository has no working files. A `.gitleaksignore`, `.gitleaks.toml` or `.gitattributes` in
 *   the submission exists only inside the commit, where it is scanned but not obeyed.
 * - A known fake secret is committed alongside. If the report lacks it, the scan did not work.
 */
export async function makeSecretsRepo(tree: string, fileCount: number, dest: string): Promise<void> {
  const gitDir = join(dest, ".git");
  await mkdir(dest, { recursive: true });
  const git = (args: string[]) => {
    const child = run("git", ["--git-dir", gitDir, "--work-tree", tree, ...args], {
      maxBuffer: 64 << 20,
      env: {
        PATH: process.env.PATH,
        HOME: "/nonexistent",
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_AUTHOR_NAME: "gate", GIT_AUTHOR_EMAIL: "gate@localhost", GIT_AUTHOR_DATE: "2000-01-01T00:00:00Z",
        GIT_COMMITTER_NAME: "gate", GIT_COMMITTER_EMAIL: "gate@localhost", GIT_COMMITTER_DATE: "2000-01-01T00:00:00Z",
      },
    });
    return child;
  };

  await git(["init", "--quiet", "--template=", "--initial-branch=main"]);
  // init records the host path of the tree. Inside the container that path does not exist, and git fails.
  await git(["config", "--unset", "core.worktree"]);
  await mkdir(join(gitDir, "info"), { recursive: true });
  // This file outranks any .gitattributes in the submission. It keeps the committed bytes exact, and
  // makes git show every file as text. Otherwise one NUL byte turns a file into "Binary files differ"
  // and Gitleaks never sees its contents.
  await writeFile(join(gitDir, "info", "attributes"), "* diff -text -filter -ident -working-tree-encoding\n");
  for (const [k, v] of [["core.hooksPath", "/dev/null"], ["core.autocrlf", "false"], ["core.fsmonitor", "false"]] as const) {
    await git(["config", k, v]);
  }
  await git(["add", "--force", "--all", "."]); // --force: a submitted .gitignore must not hide files

  const canary = join(gitDir, "canary");
  await writeFile(canary, `token = "${canarySecret()}"\n`);
  const { stdout: blob } = await git(["hash-object", "-w", "--no-filters", canary]);
  await git(["update-index", "--add", "--cacheinfo", `100644,${blob.trim()},${CANARY_PATH}`]);

  const { stdout } = await git(["ls-files", "-z"]);
  const committed = stdout.split("\0").length - 1;
  if (committed !== fileCount + 1) {
    throw new Error(`expected ${fileCount + 1} files in the secrets repository, found ${committed}`);
  }
  await git(["commit", "--quiet", "--no-verify", "--no-gpg-sign", "-m", "snapshot"]);
}
