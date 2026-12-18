import { api } from "./api.ts";
import { Problem, useLoad } from "./main.tsx";
import { when } from "./words.ts";

const ACTION: Record<string, string> = {
  "version.submitted": "Submitted", "evidence.recorded": "Check recorded", "decision.made": "Rules applied",
  "signoff.approved": "Approved", "signoff.rejected": "Rejected",
};

export function AuditPage() {
  const { value, error, reload } = useLoad(api.audit, []);
  if (!value) return <Problem text={error} />;
  const { check, events } = value;
  return (
    <>
      <Problem text={error} />
      <div className="row"><h1>Audit log</h1><button onClick={reload}>Check again</button></div>
      <section className={`verdict ${check.ok ? "good" : "bad"}`}>
        {check.ok
          ? <><p><strong>No edits found in {check.count.toLocaleString()} events.</strong> Each one is sealed to the one before it.</p>
            <p><small>Latest seal <code>{check.count > 0 ? check.head : "none"}</code>. Keep a copy somewhere else: without one, removing events from the end would not show here.</small></p></>
          : <p><strong>The log has been altered at event {check.seq}:</strong> {check.problem}.</p>}
      </section>
      <div className="scroll">
        <table>
          <thead><tr><th>#</th><th>When</th><th>Who</th><th>What</th><th>Tool</th><th>Seal</th></tr></thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.seq}><td>{e.seq}</td><td>{when(e.at)}</td><td>{e.actor}</td><td>{ACTION[e.action] ?? e.action}</td>
                <td><a href={`#/tool/${e.subject}`}>{e.purpose ?? e.subject}</a></td><td><code title={e.hash}>{e.hash.slice(0, 10)}</code></td></tr>
            ))}
          </tbody>
        </table>
      </div>
      {check.ok && check.count > events.length && <p className="note">Showing the latest {events.length}.</p>}
    </>
  );
}
