/**
 * What happens next, or what the submitter can do, for the rules that decided the outcome. Fixed text, so the
 * same result always gives the same advice.
 */
export const ADVICE: Record<string, string> = {
  R1: "Cancel the key with whoever issued it, because it has already been copied into this file. Then have the tool read the new key from an environment variable or a password manager, and submit again.",
  R2: "Update the dependency to a version without the vulnerability, then submit again. The details are under Findings.",
  R3: "Something could not be checked automatically, so a person will look. Checks below says what, and whether you can fix it.",
  R4: "The code seems to do something the form did not mention. A reviewer will ask you about it. If the form was wrong, submit again with the right answers.",
  R5: "Tools that handle client or deal data are taken on by engineering. They start from the brief below.",
  R6: "Tools that change core systems or send output to clients are taken on by engineering. They start from the brief below.",
  R7: "Shared tools and internal data need a named reviewer to sign off.",
  R9: "Fix the serious findings listed below and submit again, or leave it for a reviewer to judge.",
};
