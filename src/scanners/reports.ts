import type { Finding, Severity, Source } from "../policy/decide.ts";
import type { ReviewRecord } from "../reviewer/review.ts";
import { CANARY_PATH } from "./secrets-repo.ts";

export type ScanResult = {
  tool: Source;
  findings: Finding[];
  /** Age of vulnerability data (ADR 0004). */
  dbUpdatedAt?: string;
  /** Only the AI reviewer sets this. */
  review?: ReviewRecord;
} & (
  | { status: "complete" }
  | { status: "incomplete"; reason: string; /** True if another attempt might succeed. */ retryable?: boolean }
);

/** What a scanner process left behind. `report` is null when the file does not exist. */
export interface RawRun {
  exitCode: number | null;
  report: string | null;
  stderr: string;
}

/*
 * Every parser treats anything unexpected as incomplete, never as clean (ADR 0004, ADR 0006).
 * Findings already in hand are kept, because a partial report can still justify blocking.
 * Summaries use rule names only. Scanner messages and matched lines can contain the secret itself.
 */

const incomplete = (tool: Source, reason: string, findings: Finding[] = []): ScanResult => ({
  tool, status: "incomplete", reason, findings,
});

const relative = (path: string) => path.replace(/^\/src\//, "");

/** Run a parser; a report with the wrong shape is incomplete evidence. */
function guarded(tool: Source, raw: RawRun, okCodes: number[], parse: (json: any) => ScanResult): ScanResult {
  const failed = (reason: string): ScanResult => ({ tool, status: "incomplete", reason, findings: [], retryable: true });
  if (raw.exitCode === null) return failed("timed out or could not start");
  if (!okCodes.includes(raw.exitCode)) return failed(`exited with code ${raw.exitCode}`);
  if (raw.report === null) return failed("wrote no report");
  try {
    return parse(JSON.parse(raw.report));
  } catch {
    return failed("wrote an invalid report");
  }
}

const str = (v: unknown): string => {
  if (typeof v !== "string" || v === "") throw new Error("expected text");
  return v;
};
const arr = (v: unknown): any[] => {
  if (!Array.isArray(v)) throw new Error("expected a list");
  return v;
};
const line = (v: unknown): number | null => (Number.isInteger(v) ? (v as number) : null);

export function parseGitleaks(raw: RawRun): ScanResult {
  return guarded("gitleaks", raw, [0], (json) => {
    const all = arr(json).map((f): Finding => ({
      source: "gitleaks", kind: "secret", severity: "critical",
      file: str(f.File), line: line(f.StartLine), summary: `Possible secret (${str(f.RuleID)})`,
    }));
    const findings = all.filter((f) => f.file !== CANARY_PATH);
    if (findings.length === all.length) {
      return incomplete("gitleaks", "did not find the planted test secret, so its result cannot be trusted", findings);
    }
    return { tool: "gitleaks", status: "complete", findings };
  });
}

const SEMGREP_SEVERITY: Record<string, Severity> = {
  CRITICAL: "critical", ERROR: "high", HIGH: "high", WARNING: "medium", MEDIUM: "medium", INFO: "low", LOW: "low",
};

/** Semgrep also rates style and reliability advice as errors. Only a security rule can be more than medium. */
function semgrepSeverity(extra: any): Severity {
  const severity = SEMGREP_SEVERITY[str(extra.severity)] ?? "unknown";
  const category = extra.metadata?.category;
  return category && category !== "security" && severity !== "low" ? "medium" : severity;
}

export function parseSemgrep(raw: RawRun): ScanResult {
  return guarded("semgrep", raw, [0], (json) => {
    const findings = arr(json.results).map((r): Finding => ({
      source: "semgrep", kind: "code", severity: semgrepSeverity(r.extra),
      file: relative(str(r.path)), line: line(r.start?.line), summary: str(r.check_id),
    }));
    if (arr(json.paths.scanned).length === 0) return incomplete("semgrep", "scanned no files", findings);
    // A timeout or memory limit is only a warning to Semgrep, but it means a file was not fully checked.
    const errors = arr(json.errors).filter((e) => e.level === "error" || /timeout|memory/i.test(JSON.stringify(e.type))).length;
    if (errors > 0) return incomplete("semgrep", `reported ${errors} error(s)`, findings);
    return { tool: "semgrep", status: "complete", findings };
  });
}

const DB_FAILED = /vulnmatch\/osvlocal|could not load db|unable to fetch OSV database/;

function osvSeverity(ids: string[], score: unknown): Severity {
  if (ids.some((id) => id.startsWith("MAL-"))) return "critical"; // known-malicious package; these carry no score
  const n = typeof score === "string" && score !== "" ? Number(score) : NaN;
  if (!(n >= 0 && n <= 10)) return "unknown";
  return n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : "low";
}

/** `unlocked` lists dependency manifests with no lockfile. OSV-Scanner cannot check those. */
export function parseOsv(raw: RawRun, unlocked: string[]): ScanResult {
  const tool = "osv-scanner";
  // It exits 0 with an empty report when its database does not load.
  if (DB_FAILED.test(raw.stderr)) return incomplete(tool, "vulnerability database did not load");
  const gap = unlocked.length > 0 ? `dependencies are not pinned to exact versions: ${unlocked.join(", ")}` : null;
  if (raw.exitCode === 128) {
    return gap ? incomplete(tool, gap) : { tool, status: "complete", findings: [] }; // 128: no packages found
  }
  return guarded(tool, raw, [0, 1], (json) => {
    const unchecked: string[] = [];
    const findings = arr(json.results).flatMap((r) =>
      arr(r.packages).flatMap((p) => {
        const name = `${str(p.package.name)} ${p.package.version ?? ""}`.trim();
        // It lists these but never looks them up, and says nothing. LOCAL is an npm lockfile entry with no
        // registry URL.
        if (!p.package.version || /[?&]source=LOCAL\b/.test(p.package.purl ?? "")) unchecked.push(name);
        return arr(p.groups ?? []).map((g): Finding => {
          const ids = arr(g.ids).map(str);
          return {
            source: tool, kind: "vulnerability", severity: osvSeverity([...ids, ...arr(g.aliases ?? [])], g.max_severity),
            file: relative(str(r.source.path)), line: null, summary: `${name}: ${ids.join(", ")}`,
          };
        });
      }),
    );
    if (raw.exitCode === 1 && findings.length === 0) return incomplete(tool, "signalled vulnerabilities but listed none");
    if (unchecked.length > 0) {
      return incomplete(tool, `${unchecked.length} package(s) could not be checked: ${unchecked.slice(0, 5).join(", ")}`, findings);
    }
    return gap ? incomplete(tool, gap, findings) : { tool, status: "complete", findings };
  });
}
