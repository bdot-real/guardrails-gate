import { useEffect, useState } from "react";
import { api, type Detail, type Person } from "./api.ts";
import { Badge } from "./list.tsx";
import { Problem, useLoad } from "./main.tsx";
import { DATA, plain, STATUS, TOOL, when } from "./words.ts";

const at = (x: { file: string; line: number | null }) => `${x.file}${x.line ? `:${x.line}` : ""}`;
const SERIOUS = new Set(["critical", "high", "unknown"]);

function Findings({ d }: { d: Detail }) {
  const serious = d.findings.filter((f) => SERIOUS.has(f.severity));
  const minor = d.findings.filter((f) => !SERIOUS.has(f.severity));
  const items = (fs: Detail["findings"]) => (
    <ul className="findings">
      {fs.map((f, i) => <li key={i}><span className={`severity ${SERIOUS.has(f.severity) ? "bad" : ""}`}>{f.severity}</span><code>{at(f)}</code><span>{f.summary}</span><small>{TOOL[f.source]}</small></li>)}
    </ul>
  );
  return (
    <section>
      <h2>Findings</h2>
      {d.findings.length === 0 && <p className="empty">The checks that finished found nothing.</p>}
      {serious.length > 0 && items(serious)}
      {minor.length > 0 && <details><summary>{minor.length} minor</summary>{items(minor)}</details>}
    </section>
  );
}

function SignOff({ d, done }: { d: Detail; done: () => void }) {
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const toEngineering = d.decision!.reasons.some((r) => r.outcome === "engineering");
  const decide = async (verdict: "approved" | "rejected") => {
    setBusy(true);
    try { await api.signOff(d.versionId, verdict, reason); setError(""); done(); } catch (e) { setError((e as Error).message); }
    setBusy(false);
  };
  return (
    <section className="panel">
      <h2>Your sign-off</h2>
      <p>{toEngineering ? "If you approve, this goes to engineering, because it also matched an engineering rule." : `If you approve, ${d.users > 1 ? "the team" : "the submitter"} can use this exact version.`} Your name and reason go on the record and cannot be changed.</p>
      <label className="field"><span>Reason</span><textarea rows={3} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
      <Problem text={error} />
      <div className="actions">
        <button className="primary" disabled={busy || !reason.trim()} onClick={() => decide("approved")}>{toEngineering ? "Approve for engineering" : "Approve"}</button>
        <button disabled={busy || !reason.trim()} onClick={() => decide("rejected")}>Reject</button>
      </div>
    </section>
  );
}

function Brief({ text }: { text: string }) {
  const [copied, setCopied] = useState("");
  const copy = () => navigator.clipboard.writeText(text).then(() => setCopied("Copied"), () => setCopied("Could not copy. Select the text instead."));
  return (
    <section>
      <div className="row"><h2>Engineering brief</h2><button onClick={copy}>Copy</button><small role="status">{copied}</small></div>
      <pre>{text}</pre>
    </section>
  );
}

export function ResultPage({ id, me, systems }: { id: string; me: Person; systems: Record<string, string> }) {
  const { value: d, error, reload } = useLoad(() => api.detail(id), [id]);
  const { value: all } = useLoad(api.list, [id, d?.status]);
  const checking = d?.status === "checking";
  useEffect(() => {
    if (!checking) return;
    const t = setInterval(reload, 1_000);
    return () => clearInterval(t);
  }, [checking, reload]);
  if (!d) return <Problem text={error} />;

  const s = STATUS[d.status];
  const mine = d.submitter === me.email;
  const versions = (all ?? []).filter((r) => r.submissionId === d.submissionId);
  const newest = versions.find((r) => r.latest);
  const ai = d.evidence.find((e) => e.tool === "ai-reviewer");
  const aiOff = ai?.reason === "the AI reviewer is turned off";
  // R3 for the AI reviewer alone is about this demo's settings, not about the tool.
  const onlyAiOff = aiOff && d.decision?.reasons.filter((r) => r.outcome === "human_review").every((r) => r.reason === "no complete evidence from ai-reviewer");
  const toCheck = d.files.filter((f) => f.needsPerson);

  return (
    <>
      <Problem text={error} />
      <section className={`verdict ${s.tone}`} aria-live="polite">
        <Badge status={d.status} />
        <h1>{d.purpose}</h1>
        <p>{s.say}</p>
        {onlyAiOff && d.status === "needs_review" && <p><strong>The AI reviewer is turned off, so every tool goes to a person.</strong> The other checks did not ask for one.</p>}
        {!d.latest && newest && <p>This is an old version. <a href={`#/tool/${newest.versionId}`}>See the newest</a></p>}
        {mine && d.latest && d.status !== "checking" && <a className="button" href={`#/new/${d.submissionId}`}>Submit a new version</a>}
      </section>

      {d.decision && (
        <section>
          <h2>Why</h2>
          <ul className="reasons">{d.decision.reasons.map((r, i) => <li key={i}><code>{r.rule}</code> {plain(r.reason)}</li>)}</ul>
          {d.advice.length > 0 && !onlyAiOff && <><h3>What to do</h3><ul>{d.advice.map((a) => <li key={a.rule}>{a.text}</li>)}</ul></>}
        </section>
      )}
      {d.signoff && (
        <section>
          <h2>Sign-off</h2>
          <p><strong>{d.signoff.reviewer}</strong> {d.signoff.verdict} this on {when(d.signoff.at)}.</p>
          <blockquote>{d.signoff.reason}</blockquote>
        </section>
      )}
      {d.decision && <Findings d={d} />}
      {d.review && (
        <section>
          <h2>What the AI reviewer saw</h2>
          <p>{d.review.summary}</p>
          <ul className="findings">{d.review.observations.map((o, i) => <li key={i}><code>{at(o)}</code><span>{o.why}</span><small>{o.fact.replace("uses_system:", "system: ").replaceAll("_", " ")}</small></li>)}</ul>
          <small>Confidence: {d.review.confidence}. It can ask for more review, never less.</small>
        </section>
      )}
      <section>
        <h2>Checks</h2>
        {d.evidence.length === 0 && <p className="empty">None have finished yet.</p>}
        <ul className="checks">{d.evidence.map((e) => <li key={e.tool}><strong>{TOOL[e.tool]}</strong> <span>{e.status === "complete" ? "Finished" : `Not complete: ${e.reason}`}</span></li>)}</ul>
      </section>
      <section>
        <h2>What was declared</h2>
        <dl>
          <dt>From</dt><dd>{d.submitter}, {when(d.createdAt)}</dd>
          <dt>Users</dt><dd>{d.users.toLocaleString()}</dd>
          <dt>Data</dt><dd>{DATA[d.declaration.dataClass]}</dd>
          <dt>Systems</dt><dd>{d.declaration.systems.map((x) => systems[x] ?? x).join(", ") || "None"}</dd>
          <dt>Changes company records</dt><dd>{d.declaration.writesCoreSystem ? "Yes" : "No"}</dd>
          <dt>Output goes to clients</dt><dd>{d.declaration.clientFacingOutput ? "Yes" : "No"}</dd>
        </dl>
      </section>
      <section>
        <h2>Files</h2>
        {toCheck.length > 0 && <p className="note">{toCheck.length === 1 ? "One file" : `${toCheck.length} files`} may hold data and {toCheck.length === 1 ? "is" : "are"} never shown to the AI reviewer. A person should open {toCheck.length === 1 ? "it" : "them"}.</p>}
        <ul className="files">
          {d.files.map((f) => (
            <li key={f.path}>
              {d.canDownload ? <a href={api.fileUrl(d.versionId, f.path)} download><code>{f.path}</code></a> : <code>{f.path}</code>}
              {f.change && <small className="tag">{f.change}</small>}
              {f.needsPerson && <small className="tag wait">check by hand</small>}
              {f.shownToAi && <small className="tag">sent to AI reviewer</small>}
            </li>
          ))}
          {d.removed.map((p) => <li key={p}><code><s>{p}</s></code><small className="tag">removed</small></li>)}
        </ul>
      </section>
      {d.brief && <Brief text={d.brief} />}
      {d.canSignOff && <SignOff d={d} done={reload} />}
      {mine && me.role === "reviewer" && d.status === "needs_review" && <p className="note">You cannot sign off your own tool. Another reviewer has to.</p>}
      <footer>
        {versions.length > 1 && <p>Versions: {[...versions].reverse().map((v) => <span key={v.versionId}>{v.versionId === id ? <strong>{v.number}</strong> : <a href={`#/tool/${v.versionId}`}>{v.number}</a>} </span>)}</p>}
        <p>Version fingerprint <code>{d.contentHash}</code></p>
        {d.decision && <p>Decided {when(d.decision.at)} under rules {d.decision.policyVersion}{d.review && `, model ${d.review.modelVersion}, prompt ${d.review.promptVersion}`}</p>}
      </footer>
    </>
  );
}
