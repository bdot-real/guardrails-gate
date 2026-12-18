import type { Detail, Row } from "../src/portal/store.ts";
import type { Person } from "../src/portal/people.ts";
import type { AuditEvent, Verdict } from "../src/audit/chain.ts";

export type { Detail, Person, Row };
export interface Session { person: Person | null; people: Person[]; systems: Record<string, string> }
export interface Audit { check: Verdict; events: (Pick<AuditEvent, "seq" | "at" | "actor" | "action" | "subject" | "hash"> & { purpose: string | null })[] }

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, init).catch(() => { throw new Error("The portal is not responding. Check that it is still running."); });
  const body = await res.json().catch(() => ({ error: "Something went wrong here. Try again." }));
  if (!res.ok) throw new Error(body.error);
  return body;
}
const post = (body: unknown): RequestInit => ({ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

export const api = {
  session: () => call<Session>("/session"),
  become: (email: string) => call("/session", post({ email })),
  list: () => call<Row[]>("/versions"),
  detail: (id: string) => call<Detail>(`/versions/${id}`),
  upload: (form: FormData) => call<{ versionId: string }>("/versions", { method: "POST", body: form }),
  signOff: (id: string, verdict: "approved" | "rejected", reason: string) => call<Detail>(`/versions/${id}/signoff`, post({ verdict, reason })),
  audit: () => call<Audit>("/audit"),
  fileUrl: (id: string, path: string) => `/api/versions/${id}/file?path=${encodeURIComponent(path)}`,
};
