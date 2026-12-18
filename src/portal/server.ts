import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { fileURLToPath } from "node:url";
import type { Pool } from "pg";
import { verifyLog } from "../audit/log.ts";
import { IntakeError } from "../intake/intake.ts";
import { type Declaration, submit } from "../intake/submit.ts";
import type { DataClass } from "../policy/decide.ts";
import { SYSTEMS, type System } from "../systems.ts";
import { PEOPLE, type Person } from "./people.ts";
import { detail, fileFor, list, Refused, signOff } from "./store.ts";

const DIST = fileURLToPath(new URL("../../dist/", import.meta.url));
const MAX_UPLOAD = 50 << 20;

const HEADERS = {
  "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "cache-control": "no-store",
};
const TYPES: Record<string, string> = { html: "text/html; charset=utf-8", js: "text/javascript", css: "text/css" };

export function portal(pool: Pool, data: string): Server {
  return createServer((req, res) => {
    for (const [k, v] of Object.entries(HEADERS)) res.setHeader(k, v);
    handle(pool, data, req, res).catch((err) => {
      const known = err instanceof Refused || err instanceof IntakeError;
      if (!known) console.error("request failed:", err);
      if (res.headersSent) return void res.destroy();
      json(res, err instanceof Refused ? err.code : known ? 400 : 500, { error: known ? err.message : "Something went wrong here. Try again." });
    });
  });
}

function json(res: ServerResponse, code: number, body: unknown): void {
  res.writeHead(code, { "content-type": "application/json" }).end(JSON.stringify(body));
}

/**
 * There is no real sign-in, so any web page open on this machine could otherwise act for the user. The Host
 * check stops another site's name from being pointed at this address; the Origin check stops its requests.
 */
function checkSource(req: IncomingMessage): void {
  const host = req.headers.host ?? "";
  if (!/^(127\.0\.0\.1|localhost):\d+$/.test(host)) throw new Refused(403, "Unexpected host.");
  if (req.method !== "GET" && req.headers.origin !== `http://${host}`) throw new Refused(403, "Unexpected origin.");
}

const person = (req: IncomingMessage): Person | undefined => {
  const email = /(?:^|;\s*)gate_person=([^;]*)/.exec(req.headers.cookie ?? "")?.[1];
  return PEOPLE.find((p) => encodeURIComponent(p.email) === email);
};

async function handle(pool: Pool, data: string, req: IncomingMessage, res: ServerResponse): Promise<void> {
  checkSource(req);
  const url = new URL(req.url ?? "/", "http://gate");
  if (!url.pathname.startsWith("/api/")) return sendPage(url.pathname, req, res);
  const route = `${req.method} ${url.pathname}`;
  const who = person(req);

  if (route === "GET /api/session") return json(res, 200, { person: who ?? null, people: PEOPLE, systems: SYSTEMS });
  if (route === "POST /api/session") {
    const { email } = await readJson(req);
    const p = PEOPLE.find((x) => x.email === email);
    if (!p) throw new Refused(400, "Choose one of the people listed.");
    res.setHeader("set-cookie", `gate_person=${encodeURIComponent(p.email)}; Path=/; HttpOnly; SameSite=Strict`);
    return json(res, 200, { person: p });
  }
  if (!who) throw new Refused(401, "Choose who you are first.");

  if (route === "GET /api/versions") return json(res, 200, await list(pool, who));
  if (route === "POST /api/versions") return json(res, 201, await upload(pool, data, who, req));
  if (route === "GET /api/audit") {
    if (who.role !== "reviewer") throw new Refused(403, "Only reviewers can see the audit log.");
    const { rows } = await pool.query(`SELECT e.seq::int, e.at, e.actor, e.action, e.subject, e.hash, s.purpose
      FROM audit_event e LEFT JOIN version v ON v.id::text = e.subject LEFT JOIN submission s ON s.id = v.submission_id
      ORDER BY e.seq DESC LIMIT 500`);
    const client = await pool.connect();
    try { return json(res, 200, { check: await verifyLog(client), events: rows }); } finally { client.release(); }
  }
  const [, versionId, rest] = /^\/api\/versions\/([^/]+)(\/signoff|\/file)?$/.exec(url.pathname) ?? [];
  if (versionId && !rest && req.method === "GET") return json(res, 200, await detail(pool, data, who, versionId));
  if (versionId && rest === "/signoff" && req.method === "POST") {
    const body = await readJson(req);
    await signOff(pool, who, versionId, body.verdict, body.reason);
    return json(res, 200, await detail(pool, data, who, versionId));
  }
  if (versionId && rest === "/file" && req.method === "GET") {
    const path = url.searchParams.get("path") ?? "";
    const file = await fileFor(pool, data, who, versionId, path);
    // Always a download, so a submitted page or script never runs here.
    res.writeHead(200, { "content-type": "application/octet-stream", "content-disposition": `attachment; filename*=UTF-8''${encodeURIComponent(path.split("/").at(-1)!).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16)}`)}` });
    createReadStream(file).on("error", () => res.destroy()).pipe(res);
    return;
  }
  throw new Refused(404, "There is nothing here.");
}

async function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    if ((size += c.length) > limit) throw new Refused(413, `That is larger than ${limit >> 20} MB.`);
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  try {
    const v = JSON.parse((await readBody(req, 1 << 20)).toString("utf8"));
    if (v && typeof v === "object") return v;
  } catch (err) {
    if (err instanceof Refused) throw err;
  }
  throw new Refused(400, "That request was not understood.");
}

async function upload(pool: Pool, data: string, who: Person, req: IncomingMessage) {
  const body = await readBody(req, MAX_UPLOAD);
  let form: FormData;
  try {
    form = await new Response(new Uint8Array(body), { headers: { "content-type": req.headers["content-type"] ?? "" } }).formData();
  } catch {
    throw new Refused(400, "That request was not understood.");
  }
  const file = form.get("zip");
  if (!(file instanceof File) || file.size === 0) throw new Refused(400, "Choose a zip file.");
  const submissionId = form.get("submissionId");
  const to = typeof submissionId === "string" && submissionId ? { submissionId: uuid(submissionId) } : declaration(form);
  return submit(pool, data, who.email, Buffer.from(await file.arrayBuffer()), to);
}

const uuid = (s: string) => {
  if (!/^[0-9a-f-]{36}$/.test(s)) throw new Refused(400, "You have no earlier submission with that id.");
  return s;
};

function declaration(form: FormData): Declaration {
  const text = (k: string) => { const v = form.get(k); return typeof v === "string" ? v.trim() : ""; };
  const purpose = text("purpose");
  const users = Number(text("users"));
  const dataClass = text("dataClass");
  if (purpose === "" || purpose.length > 500) throw new Refused(400, "Say what the tool is for, in up to 500 characters.");
  if (!Number.isInteger(users) || users < 1 || users > 1_000_000) throw new Refused(400, "Say how many people will use it, as a whole number.");
  if (!["none", "internal", "client"].includes(dataClass)) throw new Refused(400, "Choose the kind of data it uses.");
  // Both must be answered. A missing answer must not count as "no".
  const answer = (k: string, question: string) => {
    if (!["yes", "no"].includes(text(k))) throw new Refused(400, `Answer yes or no: ${question}`);
    return text(k) === "yes";
  };
  return {
    purpose, users, dataClass: dataClass as DataClass, systems: form.getAll("systems").map(String) as System[], // submit() refuses unknown names
    writesCoreSystem: answer("writesCoreSystem", "does it change records in a company system?"),
    clientFacingOutput: answer("clientFacingOutput", "does its output go to clients?"),
  };
}

async function sendPage(pathname: string, req: IncomingMessage, res: ServerResponse): Promise<void> {
  if (req.method !== "GET") throw new Refused(405, "Not allowed.");
  const asset = /^\/assets\/([\w-]+\.(js|css))$/.exec(pathname);
  const type = asset ? TYPES[asset[2]!]! : TYPES.html!;
  const body = await readFile(asset ? `${DIST}assets/${asset[1]}` : `${DIST}index.html`).catch(() => null);
  if (!body) throw new Refused(404, asset ? "There is nothing here." : "The portal is not built. Run npm run build.");
  res.writeHead(200, { "content-type": type }).end(body);
}
