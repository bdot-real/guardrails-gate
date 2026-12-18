import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { Snapshot } from "../intake/intake.ts";

/** Roughly 150,000 tokens. Larger submissions go to a person; nothing is ever cut short. */
export const MAX_SOURCE_BYTES = 500_000;

const SOURCE = new Set(("py pyw js jsx mjs cjs ts tsx mts cts html htm vue svelte astro java kt kts scala go rs rb php cs vb fs " +
  "swift m mm c h cc cpp hpp sh bash zsh fish ps1 psm1 bat cmd sql r jl lua pl pm dart ex exs groovy gs bas cls frm vbs applescript tf hcl svg")
  .split(" "));
const SOURCE_NAMES = /^(dockerfile|makefile|procfile|gemfile|pipfile|rakefile|package\.json|pyproject\.toml|cargo\.toml|go\.mod|composer\.json|requirements.*\.txt)$/i;

/** Not sent and not a gap: these do not decide what the tool does. The scanners still read them. */
const HARMLESS = new Set("css scss sass less png jpg jpeg gif ico webp woff woff2 ttf otf lock".split(" "));
const HARMLESS_NAMES = /^(readme|license|licence|changelog|notice)(\.(md|txt|rst))?$|^(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|go\.sum|pylock\.toml|tsconfig.*\.json|\.gitignore|\.gitattributes|\.editorconfig|\.semgrepignore|\.gitleaksignore)$/i;

export type Kind = "source" | "harmless" | "withheld";

/** Anything not recognised is withheld, because it may hold client data. */
export function classify(path: string): Kind {
  const name = path.split("/").at(-1)!;
  if (SOURCE_NAMES.test(name)) return "source";
  if (HARMLESS_NAMES.test(name)) return "harmless";
  const ext = name.includes(".") ? name.split(".").at(-1)!.toLowerCase() : "";
  return SOURCE.has(ext) ? "source" : HARMLESS.has(ext) ? "harmless" : "withheld";
}

export interface SourceFile { path: string; sha256: string; lines: string[] }
export interface Selection {
  files: SourceFile[];
  /** Files nobody has looked at for client data. Any of these makes the review incomplete. */
  withheld: string[];
}

/** Read the files to send. Each must still match the hash the secret scan saw. */
export async function selectFiles(tree: string, snapshot: Snapshot): Promise<Selection> {
  const files: SourceFile[] = [];
  const withheld: string[] = [];
  let total = 0;
  for (const f of snapshot.files) {
    const kind = classify(f.path);
    if (kind === "withheld") withheld.push(f.path);
    if (kind !== "source") continue;
    if ((total += f.bytes) > MAX_SOURCE_BYTES) throw new Unreviewable(`more than ${MAX_SOURCE_BYTES / 1000} KB of source code`);
    const body = await readFile(join(tree, f.path));
    if (createHash("sha256").update(body).digest("hex") !== f.sha256) throw new Unreviewable("a file changed while it was being read");
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    } catch {
      throw new Unreviewable(`a source file is not UTF-8 text: ${f.path}`);
    }
    files.push({ path: f.path, sha256: f.sha256, lines: text.split(/\r\n|\r|\n/) });
  }
  return { files, withheld };
}

/** The submission cannot be reviewed by the model, and trying again would not help. */
export class Unreviewable extends Error {}
