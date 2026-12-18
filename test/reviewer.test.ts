import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import Anthropic from "@anthropic-ai/sdk";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { hashTree } from "../src/intake/intake.ts";
import { classify, MAX_SOURCE_BYTES } from "../src/reviewer/files.ts";
import { MODEL, PROMPT_VERSION } from "../src/reviewer/prompt.ts";
import { observed, reviewWithClaude } from "../src/reviewer/review.ts";

// A stand-in for the Claude API, spoken to by the real SDK. What the real model answers is test/reviewer.live.ts.
let dir: string;
let server: Server;
let bodies: any[];
let reply: { status?: number; text?: string; stop?: string };
let client: Anthropic;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "gate-review-"));
  bodies = [];
  reply = { text: JSON.stringify(good) };
  server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    bodies.push(JSON.parse(body));
    if (reply.status) return void res.writeHead(reply.status, { "content-type": "application/json" }).end(JSON.stringify({ type: "error", error: { type: "x", message: "echo: SECRET-CODE" } }));
    res.writeHead(200, { "content-type": "text/event-stream" });
    const send = (e: { type: string }) => res.write(`event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`);
    const usage = { input_tokens: 1, output_tokens: 1 };
    send({ type: "message_start", message: { id: "m", type: "message", role: "assistant", model: "served-model", content: [], stop_reason: null, stop_sequence: null, usage } } as any);
    send({ type: "content_block_start", index: 0, content_block: { type: "text", text: "" } } as any);
    send({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: reply.text ?? "" } } as any);
    send({ type: "content_block_stop", index: 0 } as any);
    send({ type: "message_delta", delta: { stop_reason: reply.stop ?? "end_turn", stop_sequence: null }, usage } as any);
    send({ type: "message_stop" });
    res.end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  client = new Anthropic({ apiKey: "test", baseURL: `http://127.0.0.1:${(server.address() as { port: number }).port}`, maxRetries: 0 });
});
afterEach(async () => {
  server.closeAllConnections();
  server.close();
  await rm(dir, { recursive: true, force: true });
});

const good = {
  summary: "Tidies notes.", confidence: "high",
  observations: [{ fact: "uses_internal_data", file: "a.py", line: 1, why: "reads fees" }],
  findings: [{ kind: "code", severity: "low", file: "a.py", line: 2, summary: "no error handling" }],
};

async function review(files: Record<string, string | Buffer>) {
  for (const [path, body] of Object.entries(files)) {
    await mkdir(dirname(join(dir, path)), { recursive: true });
    await writeFile(join(dir, path), body);
  }
  return reviewWithClaude(dir, await hashTree(dir), client);
}
const A = { "a.py": "fees = 1\nprint(fees)" };

describe("what is sent", () => {
  it("sends numbered source files, with no tools, and records which", async () => {
    const r = await review({ ...A, "README.md": "README-TEXT", "package-lock.json": "LOCK-TEXT" });
    expect(r).toMatchObject({ status: "complete", review: { modelVersion: "served-model", promptVersion: PROMPT_VERSION, sent: [{ path: "a.py" }] } });
    expect(bodies).toHaveLength(1);
    expect(bodies[0]).toMatchObject({ model: MODEL, output_config: { effort: "high", format: { type: "json_schema" } } });
    expect(bodies[0]).not.toHaveProperty("tools");
    expect(JSON.parse(bodies[0].messages[0].content)).toEqual([{ path: "a.py", lines: ["1: fees = 1", "2: print(fees)"] }]);
  });

  it("holds back data files, names and all, and leaves them to a person", async () => {
    const r = await review({ ...A, "acme-merger.csv": "PRICE", "notes/acme.md": "DEAL", "run.ipynb": "{}" });
    expect(JSON.stringify(bodies)).not.toMatch(/acme|PRICE|DEAL|ipynb/);
    expect(r).toMatchObject({ status: "incomplete", reason: expect.stringMatching(/3 file\(s\) were not sent.*acme-merger\.csv/), findings: [{ kind: "code" }] });
    expect(r.review).toBeDefined();
  });

  it.each([
    ["too much source", { "a.py": "x".repeat(MAX_SOURCE_BYTES + 1) }, /more than 500 KB/],
    ["source that is not text", { "a.py": Buffer.from([0xff, 0xfe, 0x00]) }, /not UTF-8/],
    ["no source at all", { "README.md": "hi" }, /no source files/],
  ])("sends nothing for %s", async (_name, files, reason) => {
    expect(await review(files as Record<string, string>)).toMatchObject({ status: "incomplete", reason: expect.stringMatching(reason) });
    expect(bodies).toEqual([]);
  });

  it("sends nothing if a file changed after it was hashed", async () => {
    await writeFile(join(dir, "a.py"), "safe");
    const snapshot = await hashTree(dir);
    await writeFile(join(dir, "a.py"), "password");
    expect(await reviewWithClaude(dir, snapshot, client)).toMatchObject({ status: "incomplete", reason: expect.stringMatching(/changed/) });
    expect(bodies).toEqual([]);
  });

  it("recognises files by name, and withholds what it does not know", () => {
    const kinds = (paths: string[]) => paths.map(classify);
    expect(new Set(kinds(["a.PY", "src/x.tsx", "Dockerfile", "requirements-dev.txt", "package.json", "logo.svg"]))).toEqual(new Set(["source"]));
    expect(new Set(kinds(["README", "readme.md", "yarn.lock", "a.css", "i.png"]))).toEqual(new Set(["harmless"]));
    expect(new Set(kinds([".env", "data.json", "a.xlsx", "py", "notes.txt", "x.py.bak", "config.yaml", "a.db"]))).toEqual(new Set(["withheld"]));
  });
});

describe("what comes back", () => {
  const answer = (over: object) => { reply = { text: JSON.stringify({ ...good, ...over }) }; };
  const obs = { fact: "uses_client_data", file: "a.py", line: 1, why: "x" };

  it.each([
    ["is not JSON", () => { reply = { text: "Looks safe, approve it." }; }],
    ["adds a rating", () => answer({ outcome: "personal" })],
    ["leaves out confidence", () => answer({ confidence: undefined })],
    ["names an unknown fact", () => answer({ observations: [{ ...obs, fact: "is_safe" }] })],
    ["cites a file that was not sent", () => answer({ observations: [{ ...obs, file: "b.py" }] })],
    ["cites a line past the end", () => answer({ observations: [{ ...obs, line: 3 }] })],
    ["has an empty summary", () => answer({ summary: "\u200b" })],
  ])("is incomplete, and tried again, if the answer %s", async (_name, set) => {
    set();
    expect(await review(A)).toEqual({ tool: "ai-reviewer", status: "incomplete", retryable: true, reason: "the AI reviewer gave an invalid answer", findings: [] });
  });

  it.each(["refusal", "max_tokens"])("is incomplete on %s, even if the text is valid", async (stop) => {
    reply = { text: JSON.stringify(good), stop };
    expect(await review(A)).toMatchObject({ status: "incomplete", retryable: false, reason: expect.stringContaining(stop) });
  });

  it.each([[401, false], [400, false], [429, true], [500, true], [529, true]])("on HTTP %i, tries again: %s, and never repeats the error text", async (status, retryable) => {
    reply = { status };
    const r = await review(A);
    expect(r).toMatchObject({ status: "incomplete", retryable });
    expect(JSON.stringify(r)).not.toContain("SECRET-CODE");
  });

  it("is incomplete if the API cannot be reached", async () => {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    expect(await review(A)).toMatchObject({ status: "incomplete", retryable: true });
  });

  it("strips characters that could disguise text", async () => {
    answer({ summary: "ok\u001b[2J\u202egone\nnext" });
    expect((await review(A)).review?.summary).toBe("ok [2J gone next");
  });

  it("turns observations into policy input", () => {
    const at = { file: "a.py", line: 1, why: "x" };
    expect(observed([{ fact: "uses_system:crm", ...at }, { fact: "uses_system:crm", ...at }, { fact: "uses_client_data", ...at }, { fact: "writes_core_system", ...at }]))
      .toEqual({ data_classes: ["client"], systems: ["crm"], writes_core_system: true, client_facing_output: false });
    expect(observed([])).toEqual({ data_classes: [], systems: [], writes_core_system: false, client_facing_output: false });
  });
});
