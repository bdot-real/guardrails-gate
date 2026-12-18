import type { Decision, Outcome } from "../policy/decide.ts";

export type Status =
  | "checking" | "blocked" | "needs_review" | "rejected" | "engineering" | "approved_team" | "approved_personal";

/**
 * Where a version stands once any sign-off is counted. A reviewer settles only the question they were asked:
 * approving a tool that also matched an engineering rule sends it to engineering, not into use.
 */
export function status(
  decision: { outcome: Outcome; reasons: Decision["reasons"] } | null,
  signoff: { verdict: "approved" | "rejected" } | null,
  users: number,
): Status {
  if (!decision) return "checking";
  const { outcome, reasons } = decision;
  if (outcome === "blocked") return "blocked";
  if (outcome === "engineering") return "engineering";
  if (outcome === "personal") return "approved_personal";
  if (!signoff) return "needs_review";
  if (signoff.verdict === "rejected") return "rejected";
  if (reasons.some((r) => r.outcome === "engineering")) return "engineering";
  return users > 1 || reasons.some((r) => r.outcome === "team") ? "approved_team" : "approved_personal";
}
