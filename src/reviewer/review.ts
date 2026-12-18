import Anthropic from "@anthropic-ai/sdk";
import type { Snapshot } from "../intake/intake.ts";
import type { Finding, Observed } from "../policy/decide.ts";
import type { ScanResult } from "../scanners/reports.ts";
import type { System } from "../systems.ts";
import { selectFiles, type SourceFile, Unreviewable } from "./files.ts";
import { PROMPT_VERSION, request, Review } from "./prompt.ts";

/** What is kept from a review, besides its findings. */
export interface ReviewRecord {
  summary: string;
  confidence: Review["confidence"];
  observations: Review["observations"];
  modelVersion: string;
  promptVersion: string;
  sent: { path: string; sha256: string }[];
}

const TOOL = "ai-reviewer" as const;
const DEADLINE_MS = 8 * 60_000; // must end before the job's ten-minute lock lapses

const incomplete = (reason: string, retryable = false): ScanResult => ({ tool: TOOL, status: "incomplete", reason, retryable, findings: [] });

/** The reviewer is off unless asked for, so credentials on a machine never cause code to be sent. */
export async function reviewOff(): Promise<ScanResult> {
  return incomplete("the AI reviewer is turned off");
}

/**
 * Send the source files to Claude and turn the answer into evidence. The caller must first have a complete
 * secret scan with no findings. The model has no tools, and every unexpected result is incomplete (ADR 0005, 0006).
 */
export async function reviewWithClaude(tree: string, snapshot: Snapshot, client?: Anthropic): Promise<ScanResult> {
  let files: SourceFile[], withheld: string[];
  try {
    ({ files, withheld } = await selectFiles(tree, snapshot));
  } catch (err) {
    if (err instanceof Unreviewable) return incomplete(`not sent to the AI reviewer: ${err.message}`);
    throw err;
  }
  if (files.length === 0) return incomplete("there are no source files the AI reviewer can read");

  let message;
  try {
    client ??= new Anthropic(); // here, not at start-up, so missing credentials do not stop the scanners
    message = await client.messages.stream(request(files), { signal: AbortSignal.timeout(DEADLINE_MS) }).finalMessage();
  } catch (err) {
    return failure(err);
  }
  if (message.stop_reason !== "end_turn") return incomplete(`the AI reviewer stopped early (${message.stop_reason})`);

  const text = message.content.flatMap((b) => (b.type === "text" ? [b.text] : [])).join("");
  let review: Review;
  try {
    review = check(Review.parse(JSON.parse(text)), files);
  } catch {
    return incomplete("the AI reviewer gave an invalid answer", true);
  }

  const record: ReviewRecord = {
    summary: review.summary, confidence: review.confidence, observations: review.observations,
    modelVersion: message.model, promptVersion: PROMPT_VERSION, sent: files.map(({ path, sha256 }) => ({ path, sha256 })),
  };
  const findings = review.findings.map((f): Finding => ({ source: TOOL, ...f }));
  if (withheld.length > 0) {
    // What the model did see still counts. A person has to look at the rest.
    const names = withheld.slice(0, 5).map(clean).join(", ");
    return { tool: TOOL, status: "incomplete", findings, review: record,
      reason: `${withheld.length} file(s) were not sent because they may hold data, so a person must check them: ${names}` };
  }
  return { tool: TOOL, status: "complete", findings, review: record };
}

/** Never pass on the error text: it can repeat part of the request. */
function failure(err: unknown): ScanResult {
  if (err instanceof Anthropic.APIConnectionError || err instanceof Anthropic.APIUserAbortError) {
    return incomplete("could not reach the AI reviewer in time", true);
  }
  if (err instanceof Anthropic.AuthenticationError || err instanceof Anthropic.PermissionDeniedError) {
    return incomplete("the AI reviewer's credentials were refused");
  }
  if (err instanceof Anthropic.APIError) {
    const passing = err.status === undefined || err.status === 408 || err.status === 409 || err.status === 429 || err.status >= 500;
    return incomplete(`the AI reviewer returned an error (${err.status ?? "during the answer"})`, passing);
  }
  if (err instanceof Anthropic.AnthropicError) return incomplete("the AI reviewer could not be called. Check its credentials");
  throw err;
}

/** Control and invisible formatting characters could disguise text on a terminal or a page. */
const clean = (s: string) => s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ").trim().slice(0, 1_000);

/** A citation must point at something that was sent. An answer that invents one cannot be relied on. */
function check(r: Review, files: SourceFile[]): Review {
  const lengths = new Map(files.map((f) => [f.path, f.lines.length]));
  for (const { file, line } of [...r.observations, ...r.findings]) {
    const length = lengths.get(file);
    if (length === undefined || (line !== null && (line < 1 || line > length))) throw new Error("cites something that was not sent");
  }
  if (clean(r.summary) === "") throw new Error("no summary");
  return {
    ...r, summary: clean(r.summary),
    observations: r.observations.map((o) => ({ ...o, why: clean(o.why) })),
    findings: r.findings.map((f) => ({ ...f, summary: clean(f.summary) })),
  };
}

/** The part of a review the policy can use. */
export function observed(observations: ReviewRecord["observations"]): Observed {
  const facts = new Set(observations.map((o) => o.fact));
  return {
    data_classes: [...(facts.has("uses_internal_data") ? ["internal" as const] : []), ...(facts.has("uses_client_data") ? ["client" as const] : [])],
    systems: [...facts].flatMap((f) => (f.startsWith("uses_system:") ? [f.slice("uses_system:".length) as System] : [])).sort(),
    writes_core_system: facts.has("writes_core_system"),
    client_facing_output: facts.has("output_goes_to_client"),
  };
}
