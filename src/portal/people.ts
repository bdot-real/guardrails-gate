/**
 * Demo only. Anyone can act as anyone, because company sign-in is out of scope for version one. This file is
 * the one place to replace, and server.ts listens on this machine only until it is.
 */
export interface Person { email: string; name: string; role: "submitter" | "reviewer" }

export const PEOPLE: Person[] = [
  { email: "ana@example.com", name: "Ana", role: "submitter" },
  { email: "ben@example.com", name: "Ben", role: "reviewer" },
  { email: "cam@example.com", name: "Cam", role: "reviewer" },
];
