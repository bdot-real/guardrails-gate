import type { Status } from "../src/portal/status.ts";

export const STATUS: Record<Status, { label: string; tone: "good" | "wait" | "bad" | "eng"; say: string }> = {
  checking: { label: "Checking", tone: "wait", say: "The checks are running. This usually takes under a minute." },
  blocked: { label: "Blocked", tone: "bad", say: "Do not use this version. Fix the problem below and submit it again." },
  needs_review: { label: "Waiting for a reviewer", tone: "wait", say: "A person needs to look at this before anyone uses it." },
  rejected: { label: "Not approved", tone: "bad", say: "A reviewer turned this version down. Their reason is below." },
  engineering: { label: "Engineering", tone: "eng", say: "Good candidate, but engineering needs to take it on. The brief below is ready to hand over." },
  approved_team: { label: "Approved for the team", tone: "good", say: "Your team can use this exact version. Any change needs a new check." },
  approved_personal: { label: "Approved for personal use", tone: "good", say: "You can use this exact version yourself. Any change needs a new check." },
};
export const DATA = { none: "No sensitive data", internal: "Internal data", client: "Client or deal data" } as const;
export const TOOL: Record<string, string> = {
  gitleaks: "Secrets", semgrep: "Code problems", "osv-scanner": "Vulnerable dependencies", "ai-reviewer": "AI reviewer",
};
/** Rule reasons name the scanners. Show the names this site uses. */
export const plain = (reason: string) => {
  const tool = /^no complete evidence from (\S+)$/.exec(reason)?.[1];
  const text = tool ? `The "${TOOL[tool] ?? tool}" check is not complete` : reason;
  return text[0]!.toUpperCase() + text.slice(1);
};
export const when = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
