import { useEffect } from "react";
import { api, type Person, type Row } from "./api.ts";
import { Problem, useLoad } from "./main.tsx";
import { STATUS, when } from "./words.ts";

export const Badge = ({ status }: { status: Row["status"] }) => <span className={`badge ${STATUS[status].tone}`}>{STATUS[status].label}</span>;

function Table({ rows, me }: { rows: Row[]; me: Person }) {
  return (
    <div className="scroll">
      <table>
        <thead><tr><th>Tool</th><th>Status</th>{me.role === "reviewer" && <th>From</th>}<th>Submitted</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.versionId}>
              <td><a href={`#/tool/${r.versionId}`}>{r.purpose}</a>{r.number > 1 && <small> version {r.number}</small>}</td>
              <td><Badge status={r.status} /></td>
              {me.role === "reviewer" && <td>{r.submitter}</td>}
              <td>{when(r.createdAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ListPage({ me }: { me: Person }) {
  const { value, error, reload } = useLoad(api.list, []);
  useEffect(() => { const t = setInterval(reload, 3_000); return () => clearInterval(t); }, [reload]);
  if (!value) return <Problem text={error} />;
  // Only the newest version of each tool. Earlier ones are linked from it.
  const rows = value.filter((r) => r.latest);
  const waiting = me.role === "reviewer" ? rows.filter((r) => r.status === "needs_review" && r.submitter !== me.email) : [];
  const rest = rows.filter((r) => !waiting.includes(r));
  return (
    <>
      <Problem text={error} />
      {me.role === "reviewer" && (
        <section>
          <h1>Waiting for you</h1>
          {waiting.length > 0 ? <Table rows={waiting} me={me} /> : <p className="empty">Nothing needs a sign-off.</p>}
        </section>
      )}
      <section>
        {me.role === "reviewer" ? <h2>Everything else</h2> : <h1>My tools</h1>}
        {rest.length > 0 ? <Table rows={rest} me={me} /> : <p className="empty">Nothing here yet. <a href="#/new">Submit a tool</a></p>}
      </section>
    </>
  );
}
