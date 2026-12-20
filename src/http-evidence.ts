/**
 * http-evidence — operator sends the request itself, so a finding's evidence is the
 * exact bytes that went to the target and what came back, not the agent's retelling.
 *
 * One HTTP/1.1 request per connection, written straight to a TCP or TLS socket: the
 * request text stored is byte for byte what was sent. Certificates are not checked
 * (like curl -k): targets are often staging hosts with self-signed certs, and the point
 * is to record the exchange, not to vouch for the host. A proxy from OPERATOR_HTTP_PROXY,
 * or the usual HTTPS_PROXY / HTTP_PROXY (NO_PROXY respected), is used with CONNECT, so
 * the target still receives exactly the stored request.
 *
 * The response is kept as received, with two readability fixes that are noted on the
 * exchange: chunked transfer coding is joined, and gzip/deflate/br bodies are decoded.
 */
import { connect as netConnect, isIP, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";
import { ipInCidr } from "./scope.ts";

export interface HttpRequestInput {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  /** A complete request (request line, headers, blank line, body) sent as is to the url's host and port. */
  raw?: string;
  timeoutMs?: number;
}
export interface HttpExchange {
  method: string;
  url: string;
  status: number | null;
  request: string;
  response: string;
  /** Body size as received, before any decoding, in bytes. */
  bytes: number;
  durationMs: number;
  notes: string[];
  /** A shell command that sends the same request again. */
  reproduce: string;
}

const READ_CAP = 2 * 1024 * 1024;   // stop reading a response past 2 MiB
const BODY_KEEP = 256 * 1024;       // keep at most 256 KiB of decoded body text
const UA = "Mozilla/5.0 (compatible; operator)";

/** Build the request text for structured input (method, url, headers, body). */
export function buildRequest(inp: HttpRequestInput, u: URL): string {
  if (inp.raw != null) return normalizeRaw(inp.raw);
  const method = (inp.method || "GET").toUpperCase();
  const headers = Object.entries(inp.headers ?? {});
  const has = (n: string) => headers.some(([k]) => k.toLowerCase() === n);
  const lines = [`${method} ${u.pathname || "/"}${u.search} HTTP/1.1`];
  if (!has("host")) lines.push(`Host: ${u.host}`);
  for (const [k, v] of headers) lines.push(`${k}: ${v}`);
  if (!has("user-agent")) lines.push(`User-Agent: ${UA}`);
  if (!has("accept")) lines.push(`Accept: */*`);
  const body = inp.body ?? "";
  if (body && !has("content-length") && !has("transfer-encoding")) lines.push(`Content-Length: ${Buffer.byteLength(body)}`);
  if (!has("connection")) lines.push(`Connection: close`);
  return lines.join("\r\n") + "\r\n\r\n" + body;
}

/** Raw input: CRLF line endings in the head (LF-only text is converted), and a head that ends. */
function normalizeRaw(raw: string): string {
  let r = raw;
  if (!r.includes("\r\n")) {
    const cut = r.indexOf("\n\n");
    r = cut < 0 ? r.replace(/\n/g, "\r\n") : r.slice(0, cut).replace(/\n/g, "\r\n") + "\r\n\r\n" + r.slice(cut + 2);
  }
  if (!r.includes("\r\n\r\n")) r = r.replace(/(\r\n)?$/, "\r\n\r\n");
  return r;
}

export async function sendHttp(inp: HttpRequestInput): Promise<HttpExchange> {
  let u: URL;
  try { u = new URL(inp.url); } catch { throw new Error(`not a URL: ${inp.url}`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("only http:// and https:// URLs");
  const tls = u.protocol === "https:";
  const host = u.hostname.replace(/^\[|\]$/g, "");
  const port = Number(u.port || (tls ? 443 : 80));
  const request = buildRequest(inp, u);
  const method = inp.raw != null ? (request.split(" ", 1)[0] || "?") : (inp.method || "GET").toUpperCase();
  const timeoutMs = Math.min(Math.max(inp.timeoutMs ?? 20000, 1000), 120000);

  const t0 = performance.now();
  const sock = await open(host, port, tls, timeoutMs);
  const raw = await exchange(sock, request, method, timeoutMs);
  const durationMs = Math.round(performance.now() - t0);

  const parsed = parseResponse(raw.data);
  const notes = [...parsed.notes];
  if (raw.capped) notes.push(`response cut off after ${fmtBytes(READ_CAP)}`);
  if (raw.timedOut) notes.push(`no end of response after ${Math.round(timeoutMs / 1000)}s; kept what arrived`);
  return {
    method, url: u.href, status: parsed.status, request, response: parsed.text,
    bytes: parsed.bodyBytes, durationMs, notes,
    reproduce: inp.raw != null ? rawCommand(request, host, port, tls) : curlCommand(inp, u),
  };
}

// ---- connection ---------------------------------------------------------------------

function proxyFor(host: string, tls: boolean): URL | null {
  const env = process.env;
  const p = env.OPERATOR_HTTP_PROXY || (tls ? env.HTTPS_PROXY || env.https_proxy : env.HTTP_PROXY || env.http_proxy) || "";
  if (!p) return null;
  const no = (env.NO_PROXY || env.no_proxy || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const h = host.toLowerCase();
  for (const n of no) {
    if (n === "*") return null;
    if (n.includes("/")) { if (isIP(h) === 4 && ipInCidr(h, n)) return null; continue; }
    const base = n.replace(/^\*?\./, "");
    if (h === base || h.endsWith("." + base)) return null;
  }
  try { return new URL(p.includes("://") ? p : "http://" + p); } catch { return null; }
}

function connected(s: Socket, event: string, timeoutMs: number, what: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => { s.destroy(); reject(new Error(`${what}: no connection after ${Math.round(timeoutMs / 1000)}s`)); }, timeoutMs);
    s.once(event, () => { clearTimeout(t); resolve(s); });
    s.once("error", (e) => { clearTimeout(t); reject(new Error(`${what}: ${e.message}`)); });
  });
}

async function open(host: string, port: number, tls: boolean, timeoutMs: number): Promise<Socket> {
  const proxy = proxyFor(host, tls);
  let base: Socket | undefined;
  if (proxy) {
    const pport = Number(proxy.port || (proxy.protocol === "https:" ? 443 : 80));
    base = await connected(netConnect(pport, proxy.hostname), "connect", timeoutMs, `proxy ${proxy.host}`);
    const auth = proxy.username ? `Proxy-Authorization: Basic ${Buffer.from(decodeURIComponent(proxy.username) + ":" + decodeURIComponent(proxy.password)).toString("base64")}\r\n` : "";
    const target = `${isIP(host) === 6 ? `[${host}]` : host}:${port}`;
    base.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n${auth}\r\n`);
    const head = await readHead(base, timeoutMs);
    const code = Number(head.split(" ")[1]);
    if (code !== 200) { base.destroy(); throw new Error(`proxy ${proxy.host} refused CONNECT ${target}: ${head.split("\r\n")[0]}`); }
  }
  if (!tls) return base ?? connected(netConnect(port, host), "connect", timeoutMs, `${host}:${port}`);
  const s = tlsConnect({
    host, port, socket: base, rejectUnauthorized: false, ALPNProtocols: ["http/1.1"],
    servername: isIP(host) ? undefined : host,
  });
  return connected(s, "secureConnect", timeoutMs, `${host}:${port} (TLS)`);
}

function readHead(s: Socket, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => { s.destroy(); reject(new Error("proxy did not answer CONNECT")); }, timeoutMs);
    const on = (d: Buffer) => {
      buf += d.toString("latin1");
      const i = buf.indexOf("\r\n\r\n");
      if (i >= 0) { clearTimeout(t); s.off("data", on); resolve(buf.slice(0, i)); }
    };
    s.on("data", on);
    s.once("error", (e) => { clearTimeout(t); reject(e); });
  });
}

/** Write the request and read until the response is complete, the peer closes, or the cap/timeout. */
function exchange(s: Socket, request: string, method: string, timeoutMs: number): Promise<{ data: Buffer; capped: boolean; timedOut: boolean }> {
  return new Promise((resolve, reject) => {
    const parts: Buffer[] = [];
    let size = 0, finished = false;
    const done = (capped: boolean, timedOut: boolean) => {
      if (finished) return;
      finished = true; clearTimeout(t); s.destroy();
      const data = Buffer.concat(parts);
      if (!data.length && timedOut) return reject(new Error(`no response after ${Math.round(timeoutMs / 1000)}s`));
      resolve({ data, capped, timedOut });
    };
    const t = setTimeout(() => done(false, true), timeoutMs);
    s.on("data", (d: Buffer) => {
      parts.push(d); size += d.length;
      if (size >= READ_CAP) return done(true, false);
      if (complete(Buffer.concat(parts), method)) done(false, false);
    });
    s.on("end", () => done(false, false));
    s.on("close", () => done(false, false));
    s.on("error", (e) => {
      if (finished) return;
      if (size) return done(false, false); // a reset after the response is common; keep what came
      finished = true; clearTimeout(t); reject(e);
    });
    s.write(request);
  });
}

/** Is a full response already in the buffer? (So a server that ignores Connection: close doesn't stall us.) */
function complete(buf: Buffer, method: string): boolean {
  const i = buf.indexOf("\r\n\r\n");
  if (i < 0) return false;
  const head = buf.subarray(0, i).toString("latin1");
  const status = Number(head.split(" ")[1]);
  const body = buf.subarray(i + 4);
  if (status >= 100 && status < 200 && status !== 101) return complete(body, method); // interim (100 Continue): the real one follows
  if (method === "HEAD" || status === 204 || status === 304 || status === 101) return true;
  if (/\r\ntransfer-encoding:[^\r]*chunked/i.test(head)) return walkChunks(body).ended;
  const cl = head.match(/\r\ncontent-length:\s*(\d+)/i);
  if (cl) return body.length >= Number(cl[1]);
  return false;
}

// ---- response -----------------------------------------------------------------------

function parseResponse(data: Buffer): { status: number | null; text: string; bodyBytes: number; notes: string[] } {
  const notes: string[] = [];
  // Skip interim 1xx responses to find the final one; they stay in the text as received.
  let off = 0, i = data.indexOf("\r\n\r\n");
  while (i >= 0 && /^HTTP\/[\d.]+ 1(?!01)\d\d/.test(data.subarray(off, i).toString("latin1")) && data.indexOf("\r\n\r\n", i + 4) >= 0) {
    off = i + 4; i = data.indexOf("\r\n\r\n", off);
  }
  if (i < 0) {
    const t = data.toString("utf8");
    return { status: Number(t.match(/^HTTP\/[\d.]+ (\d{3})/)?.[1]) || null, text: t || "(empty response)", bodyBytes: 0, notes: data.length ? ["response headers never ended"] : [] };
  }
  const interim = data.subarray(0, off).toString("latin1");
  const head = data.subarray(off, i).toString("latin1");
  let body = data.subarray(i + 4);
  const bodyBytes = body.length;
  const status = Number(head.match(/^HTTP\/[\d.]+ (\d{3})/)?.[1]) || null;
  if (/\r\ntransfer-encoding:[^\r]*chunked/i.test(head)) {
    const w = walkChunks(body);
    if (w.ok) { body = w.body; notes.push("chunked transfer coding joined for reading"); }
  }
  const enc = head.match(/\r\ncontent-encoding:\s*([^\r]+)/i)?.[1]?.trim().toLowerCase();
  if (enc && body.length) {
    try {
      const out = enc.includes("gzip") ? gunzipSync(body) : enc.includes("br") ? brotliDecompressSync(body) : enc.includes("deflate") ? inflateSync(body) : null;
      if (out) { body = out; notes.push(`${enc} body decoded for reading`); }
    } catch { notes.push(`${enc} body could not be decoded; shown as received`); }
  }
  let shown: string;
  if (!body.length) shown = "";
  else if (looksBinary(body)) shown = `[${fmtBytes(body.length)} of binary data not shown]`;
  else {
    shown = body.subarray(0, BODY_KEEP).toString("utf8");
    if (body.length > BODY_KEEP) { shown += `\n[… ${fmtBytes(body.length - BODY_KEEP)} more not kept]`; notes.push(`body kept to the first ${fmtBytes(BODY_KEEP)}`); }
  }
  return { status, text: interim + head + "\r\n\r\n" + shown, bodyBytes, notes };
}

/** Join a chunked body. ended: the last chunk and the trailer section have arrived. */
function walkChunks(b: Buffer): { ok: boolean; ended: boolean; body: Buffer } {
  const out: Buffer[] = [];
  let p = 0;
  while (p < b.length) {
    const eol = b.indexOf("\r\n", p);
    if (eol < 0) break;
    const n = parseInt(b.subarray(p, eol).toString("latin1").split(";")[0]!.trim(), 16);
    if (!Number.isFinite(n) || n < 0) return { ok: false, ended: false, body: b };
    if (n === 0) {
      const rest = b.subarray(eol + 2);
      const ended = rest.subarray(0, 2).toString("latin1") === "\r\n" || rest.indexOf("\r\n\r\n") >= 0;
      return { ok: true, ended, body: Buffer.concat(out) };
    }
    out.push(b.subarray(eol + 2, Math.min(eol + 2 + n, b.length)));
    p = eol + 2 + n + 2;
  }
  return { ok: true, ended: false, body: Buffer.concat(out) }; // cut off mid-stream: keep what arrived
}

function looksBinary(b: Buffer): boolean {
  const s = b.subarray(0, 4096);
  let odd = 0;
  for (const c of s) { if (c === 0) return true; if (c < 9 || (c > 13 && c < 32)) odd++; }
  return odd > s.length / 20;
}

export function fmtBytes(n: number): string {
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(1)} MiB`;
}

// ---- reproduction -------------------------------------------------------------------

/** Quote for bash: '...' when plain, $'...' when it holds quotes, CR/LF or other controls. */
export function sh(s: string): string {
  if (/^[\x20-\x7e]*$/.test(s) && !s.includes("'")) return `'${s}'`;
  return "$'" + [...s].map((ch) => {
    const c = ch.codePointAt(0)!;
    if (ch === "\\") return "\\\\";
    if (ch === "'") return "\\'";
    if (ch === "\r") return "\\r";
    if (ch === "\n") return "\\n";
    if (ch === "\t") return "\\t";
    if (c < 0x20 || c === 0x7f) return "\\x" + c.toString(16).padStart(2, "0");
    return ch;
  }).join("") + "'";
}

function curlCommand(inp: HttpRequestInput, u: URL): string {
  const method = (inp.method || "GET").toUpperCase();
  const parts = ["curl", "-sk", "-i", "--path-as-is"];
  if (method !== "GET" || inp.body) parts.push("-X", method);
  parts.push(sh(u.href));
  for (const [k, v] of Object.entries(inp.headers ?? {})) {
    if (/^(content-length|connection)$/i.test(k)) continue;
    if (/^host$/i.test(k) && v === u.host) continue;
    parts.push("-H", sh(`${k}: ${v}`));
  }
  if (!Object.keys(inp.headers ?? {}).some((k) => /^user-agent$/i.test(k))) parts.push("-A", sh(UA));
  if (inp.body) parts.push("--data-binary", sh(inp.body));
  return parts.join(" ");
}

function rawCommand(request: string, host: string, port: number, tls: boolean): string {
  const send = `printf '%s' ${sh(request)}`;
  return tls
    ? `${send} | openssl s_client -quiet -connect ${sh(`${host}:${port}`)}${isIP(host) ? "" : ` -servername ${sh(host)}`}`
    : `${send} | nc ${sh(host)} ${port}`;
}
