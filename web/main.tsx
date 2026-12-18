import { type ReactNode, StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, type Session } from "./api.ts";
import { AuditPage } from "./audit.tsx";
import { ListPage } from "./list.tsx";
import { ResultPage } from "./result.tsx";
import { SubmitPage } from "./submit.tsx";
import "./style.css";

/** Fetch on mount, and again on `reload`. The old value stays on screen while the next one loads. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[]) {
  const [value, setValue] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let current = true;
    load().then((v) => { if (current) { setValue(v); setError(""); } }, (e: Error) => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [...deps, turn]);
  return { value, error, reload: useCallback(() => setTurn((t) => t + 1), []) };
}

export const Problem = ({ text }: { text: string }) => (text ? <p className="problem" role="alert">{text}</p> : null);

function useRoute(): string[] {
  const read = () => location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const change = () => { setRoute(read()); scrollTo(0, 0); };
    addEventListener("hashchange", change);
    return () => removeEventListener("hashchange", change);
  }, []);
  return route;
}

function App() {
  const { value: session, error, reload } = useLoad<Session>(api.session, []);
  const [page, arg] = useRoute();
  if (!session) return <main><Problem text={error} /></main>;
  const { person, people } = session;
  const become = async (email: string) => { await api.become(email); location.hash = "#/"; reload(); };

  if (!person) {
    return (
      <main className="narrow">
        <h1>Tool review gate</h1>
        <p>Submit a tool you built with AI and find out whether you can use it, share it, or need engineering.</p>
        <p className="note">This is a demo. There is no sign-in, so choose who to act as.</p>
        <div className="people">
          {people.map((p) => <button key={p.email} onClick={() => become(p.email)}><strong>{p.name}</strong><span>{p.role === "reviewer" ? "Reviews tools" : "Builds tools"}</span></button>)}
        </div>
      </main>
    );
  }

  const link = (to: string, name: string, on: boolean) => <a href={to} aria-current={on ? "page" : undefined}>{name}</a>;
  const key = person.email; // a different person starts with a fresh page
  let body: ReactNode = <ListPage key={key} me={person} />;
  if (page === "new") body = <SubmitPage key={`${key}${arg ?? ""}`} systems={session.systems} submissionId={arg} />;
  if (page === "tool" && arg) body = <ResultPage key={`${key}${arg}`} id={arg} me={person} systems={session.systems} />;
  if (page === "audit") body = <AuditPage key={key} />;
  return (
    <>
      <header>
        <a className="brand" href="#/">Tool review gate</a>
        <nav>
          {link("#/", person.role === "reviewer" ? "Tools" : "My tools", !page)}
          {link("#/new", "Submit a tool", page === "new")}
          {person.role === "reviewer" && link("#/audit", "Audit log", page === "audit")}
        </nav>
        <label className="acting">Demo: acting as{" "}
          <select value={person.email} onChange={(e) => become(e.target.value)}>
            {people.map((p) => <option key={p.email} value={p.email}>{p.name} ({p.role})</option>)}
          </select>
        </label>
      </header>
      <main>{body}</main>
    </>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
