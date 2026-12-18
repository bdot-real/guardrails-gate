import { type FormEvent, useState } from "react";
import { api } from "./api.ts";
import { Problem } from "./main.tsx";

const YesNo = ({ name, legend, hint }: { name: string; legend: string; hint: string }) => (
  <fieldset>
    <legend>{legend}</legend>
    <small>{hint}</small>
    <div className="choices">
      <label><input type="radio" name={name} value="no" required /> No</label>
      <label><input type="radio" name={name} value="yes" /> Yes</label>
    </div>
  </fieldset>
);

export function SubmitPage({ systems, submissionId }: { systems: Record<string, string>; submissionId: string | undefined }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const { versionId } = await api.upload(new FormData(e.currentTarget));
      location.hash = `#/tool/${versionId}`;
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }
  return (
    <form className="narrow" onSubmit={send}>
      <h1>{submissionId ? "Submit a new version" : "Submit a tool"}</h1>
      {submissionId && <><p>Your earlier answers about the tool still apply. If they have changed, <a href="#/new">submit it as a new tool</a>.</p><input type="hidden" name="submissionId" value={submissionId} /></>}
      <label className="field">
        <span>The tool, as a zip file</span>
        <small>Leave out real client files. Nothing in the zip is run. Source code may be sent to an AI model for review, after a check for passwords and keys.</small>
        <input type="file" name="zip" accept=".zip,application/zip" required />
      </label>
      {!submissionId && (
        <>
          <label className="field"><span>What is it for?</span><input name="purpose" maxLength={500} required placeholder="Tidy my meeting notes" /></label>
          <label className="field"><span>How many people will use it?</span><input name="users" type="number" min={1} max={1000000} required className="short" /></label>
          <fieldset>
            <legend>What data does it use?</legend>
            <div className="stack">
              <label><input type="radio" name="dataClass" value="none" required /> Nothing sensitive</label>
              <label><input type="radio" name="dataClass" value="internal" /> Internal information, such as fees or staff</label>
              <label><input type="radio" name="dataClass" value="client" /> Client or deal information</label>
            </div>
          </fieldset>
          <fieldset>
            <legend>Which systems does it connect to?</legend>
            <small>Leave all unticked if it only works with files on your computer.</small>
            <div className="grid">
              {Object.entries(systems).map(([k, v]) => <label key={k}><input type="checkbox" name="systems" value={k} /> {v[0]!.toUpperCase() + v.slice(1)}</label>)}
            </div>
          </fieldset>
          <YesNo name="writesCoreSystem" legend="Does it add, change or delete records in a company system?" hint="Saving a file on your computer does not count." />
          <YesNo name="clientFacingOutput" legend="Does its output go to clients?" hint="For example, it emails them or produces something you send on." />
        </>
      )}
      <Problem text={error} />
      <button className="primary" disabled={busy}>{busy ? "Sending…" : "Submit for checking"}</button>
    </form>
  );
}
