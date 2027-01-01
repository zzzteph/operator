/**
 * spec — turn an API description the agent already has (OpenAPI/Swagger JSON, or a GraphQL
 * __schema introspection result) into app-map nodes: one feature per endpoint/operation, plus
 * IDOR-candidate objects for id-bearing paths and args. This is the fact-grained attack surface
 * that lets the frontier mint a concrete intent PER ENDPOINT × class instead of one generic
 * "cover injection" per target — the gap the Boxcutter runs exposed (the agent held the schema
 * and still tested only a handful of operations). Fact-grained spec ingestion.
 *
 * Pure: JSON in, { features, objects } out. No DB, no I/O, no network. The shapes are structurally
 * AppFeature / AppObject (store.setAppMap merges them), but we don't import store so this stays
 * standalone and trivially testable.
 */

export interface SpecEndpoint {
  method: string;        // GET/POST/PUT/PATCH/DELETE, or GRAPHQL
  path: string;          // "/api/products"  or  "query user"
  params: string[];      // parameter / argument names
  summary?: string;
}
export interface SpecFeature { name: string; note?: string }
export interface SpecObject { type: string; note?: string }
export interface SpecMap { features: SpecFeature[]; objects: SpecObject[]; endpoints: SpecEndpoint[] }

const MAX_ENDPOINTS = 150;          // bound a huge spec
const HTTP_METHODS = ["get", "post", "put", "patch", "delete"];
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");
const dedupeStr = (a: string[]): string[] => [...new Set(a.filter(Boolean))];

/** A path param placeholder in any common notation → its raw name. "/o/{orderId}" → ["orderId"]. */
function pathParams(path: string): string[] {
  const out: string[] = [];
  for (const m of path.matchAll(/\{([^}]+)\}/g)) out.push(m[1]!);     // OpenAPI {id}
  for (const m of path.matchAll(/:([A-Za-z_][\w-]*)/g)) out.push(m[1]!); // :id
  return out.map((s) => s.trim()).filter(Boolean);
}

/** Collect parameter names from one OpenAPI operation (v2 and v3): declared params, a v2 body
 *  schema's properties, and a v3 requestBody schema's properties. Best-effort, never throws. */
function operationParams(op: Record<string, unknown>, pathLevel: unknown[]): string[] {
  const names: string[] = [];
  const params = [...(Array.isArray(pathLevel) ? pathLevel : []), ...(Array.isArray(op.parameters) ? op.parameters : [])];
  for (const p of params) {
    if (!isObj(p)) continue;
    const nm = str(p.name);
    if (nm && p.in !== "header" && p.in !== "body") names.push(nm); // skip header params, and the body wrapper's own name
    if (p.in === "body" && isObj(p.schema)) names.push(...schemaProps(p.schema)); // swagger 2 body → its fields
  }
  // OpenAPI 3 requestBody
  if (isObj(op.requestBody) && isObj(op.requestBody.content)) {
    for (const media of Object.values(op.requestBody.content)) {
      if (isObj(media) && isObj(media.schema)) names.push(...schemaProps(media.schema));
    }
  }
  return dedupeStr(names);
}

/** Top-level property names of a JSON schema object (one level — enough to name the inputs). */
function schemaProps(schema: Record<string, unknown>): string[] {
  if (isObj(schema.properties)) return Object.keys(schema.properties);
  if (isObj(schema.items) && isObj(schema.items.properties)) return Object.keys(schema.items.properties);
  return [];
}

/** Parse an OpenAPI 2 (Swagger) or OpenAPI 3 document into endpoints. Unknown shapes → []. */
export function parseOpenApi(doc: unknown): SpecEndpoint[] {
  if (!isObj(doc) || !isObj(doc.paths)) return [];
  const basePath = str(doc.basePath).replace(/\/$/, ""); // swagger 2 basePath
  const out: SpecEndpoint[] = [];
  for (const [rawPath, item] of Object.entries(doc.paths)) {
    if (!isObj(item)) continue;
    const path = (basePath + rawPath) || rawPath;
    for (const method of HTTP_METHODS) {
      const op = item[method];
      if (!isObj(op)) continue;
      out.push({
        method: method.toUpperCase(),
        path,
        params: dedupeStr([...pathParams(path), ...operationParams(op, item.parameters as unknown[])]),
        summary: str(op.summary) || str(op.operationId) || undefined,
      });
      if (out.length >= MAX_ENDPOINTS) return out;
    }
  }
  return out;
}

/** Parse a GraphQL introspection result (__schema) into endpoints — one per Query/Mutation field,
 *  with its argument names. Accepts {data:{__schema}}, {__schema}, or the schema object itself. */
export function parseGraphQL(doc: unknown): SpecEndpoint[] {
  let schema: unknown = doc;
  if (isObj(doc) && isObj(doc.data) && isObj(doc.data.__schema)) schema = doc.data.__schema;
  else if (isObj(doc) && isObj(doc.__schema)) schema = doc.__schema;
  if (!isObj(schema) || !Array.isArray(schema.types)) return [];
  const typeByName = new Map<string, Record<string, unknown>>();
  for (const t of schema.types) if (isObj(t) && str(t.name)) typeByName.set(str(t.name), t);
  const roots: [string, string][] = [
    ["query", isObj(schema.queryType) ? str(schema.queryType.name) : ""],
    ["mutation", isObj(schema.mutationType) ? str(schema.mutationType.name) : ""],
  ];
  const out: SpecEndpoint[] = [];
  for (const [word, typeName] of roots) {
    const t = typeName ? typeByName.get(typeName) : undefined;
    if (!t || !Array.isArray(t.fields)) continue;
    for (const f of t.fields) {
      if (!isObj(f) || !str(f.name)) continue;
      const args = Array.isArray(f.args) ? f.args.filter(isObj).map((a) => str(a.name)).filter(Boolean) : [];
      out.push({ method: "GRAPHQL", path: `${word} ${str(f.name)}`, params: dedupeStr(args), summary: str(f.description) || undefined });
      if (out.length >= MAX_ENDPOINTS) return out;
    }
  }
  return out;
}

const idParam = /^(id|uuid|guid)$|_id$|Id$/;
/** Singularize a path segment for an object type label: "orders" → "order". Crude but fine for a label. */
function singular(seg: string): string {
  const s = seg.replace(/[{}:]/g, "");
  if (/ies$/i.test(s)) return s.replace(/ies$/i, "y");
  if (/ses$/i.test(s)) return s.replace(/es$/i, "");
  if (/s$/i.test(s) && !/ss$/i.test(s)) return s.replace(/s$/i, "");
  return s;
}

/** IDOR-candidate objects: one per id-bearing REST path (typed from the preceding path segment)
 *  and one per GraphQL field that takes an id argument. Deduped by type. */
export function deriveObjects(endpoints: SpecEndpoint[]): SpecObject[] {
  const byType = new Map<string, SpecObject>();
  const add = (type: string, note: string) => { if (type && !byType.has(type.toLowerCase())) byType.set(type.toLowerCase(), { type, note }); };
  for (const e of endpoints) {
    if (e.method === "GRAPHQL") {
      if (e.params.some((p) => idParam.test(p))) {
        const field = e.path.split(/\s+/).pop() || "object";
        add(`${field}Id`, `GraphQL ${e.path}(${e.params.filter((p) => idParam.test(p)).join(",")}) — swap the id for another owner's`);
      }
      continue;
    }
    const segs = e.path.split("/").filter(Boolean);
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]!;
      if (/^\{.*\}$|^:/.test(s) || idParam.test(s)) {           // this segment is an id placeholder
        const owner = i > 0 ? singular(segs[i - 1]!) : "resource";
        add(`${owner}Id`, `path id in ${e.method} ${e.path} — request another owner's`);
      }
    }
  }
  return [...byType.values()];
}

const epFeatureName = (e: SpecEndpoint): string => `${e.method} ${e.path}`;
function epNote(e: SpecEndpoint): string {
  const bits: string[] = [];
  if (e.params.length) bits.push(`params: ${e.params.slice(0, 12).join(", ")}`);
  if (e.summary) bits.push(e.summary.slice(0, 120));
  return bits.join(" — ");
}

/** Full ingestion: endpoints → { features (one per endpoint), objects (IDOR candidates), endpoints }. */
export function specToMap(endpoints: SpecEndpoint[]): SpecMap {
  const features = endpoints.map((e) => ({ name: epFeatureName(e), note: epNote(e) || undefined }));
  return { features, objects: deriveObjects(endpoints), endpoints };
}

/** Convenience: parse a raw spec of a given kind straight into a map. kind "openapi" | "graphql". */
export function ingest(kind: string, doc: unknown): SpecMap {
  const endpoints = kind === "graphql" ? parseGraphQL(doc) : parseOpenApi(doc);
  return specToMap(endpoints);
}

/** True when an app-map feature name is an ingested endpoint (shaped "METHOD path"). The frontier
 *  uses this to route endpoint features to per-endpoint intent derivation. */
export const ENDPOINT_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|GRAPHQL) /;
export const isEndpointName = (name: string): boolean => ENDPOINT_RE.test(name || "");

// ---- crawl ingestion: raw crawler/brute output → endpoints ----
// katana, gau, waybackurls, ffuf, hakrawler, a browser's XHR list — turn their output into tracked
// endpoints so the frontier grows from the crawl itself, not only the hand-built map. Each line may
// be a bare URL, a bare "/path", or "METHOD <url-or-/path>". Numeric / uuid / long-hex id path
// segments collapse to {id} (so /orders/1001 and /orders/1002 become ONE /orders/{id} lead and
// deriveObjects sees the id), query-param names become the endpoint's params, static assets are
// dropped, and (method, path) is deduped with params merged. Pure; bounded by `cap`.
const CRAWL_METHOD_RE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|GRAPHQL)\s+/i;
const CRAWL_URL_RE = /https?:\/\/[^\s"'<>)\]}]+/i;
const STATIC_EXT_RE = /\.(?:js|mjs|cjs|css|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|map|mp4|webm|ogg|mp3|wav|zip|gz|tar|pdf|docx?|xlsx?)$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isIdSeg = (s: string): boolean => /^\d+$/.test(s) || UUID_RE.test(s) || /^[0-9a-f]{12,}$/i.test(s);

export function crawlToEndpoints(text: string, cap = MAX_ENDPOINTS): SpecEndpoint[] {
  const byKey = new Map<string, SpecEndpoint>();
  const consider = (method: string, rawPath: string, query: string) => {
    let path = (rawPath || "/").split("#")[0]!.split("?")[0] || "/";
    if (!path.startsWith("/")) path = "/" + path;
    const segs = path.split("/").filter(Boolean);
    if (STATIC_EXT_RE.test(segs[segs.length - 1] ?? "")) return;     // skip .js/.css/images/fonts/...
    const norm = "/" + segs.map((s) => (isIdSeg(s) ? "{id}" : s)).join("/");
    const key = `${method} ${norm}`;
    let params: string[] = [];
    if (query) { try { params = [...new URLSearchParams(query).keys()]; } catch { /* bad query */ } }
    const cur = byKey.get(key);
    if (cur) { cur.params = dedupeStr([...cur.params, ...params]); return; }
    if (byKey.size >= cap) return;
    byKey.set(key, { method, path: norm, params: dedupeStr([...params, ...pathParams(norm)]) });
  };
  for (const raw of (text || "").split(/\r?\n/)) {
    let line = raw.trim();
    if (!line) continue;
    let method = "GET";
    const mm = line.match(CRAWL_METHOD_RE);
    if (mm) { method = mm[1]!.toUpperCase(); line = line.slice(mm[0].length).trim(); }
    const um = line.match(CRAWL_URL_RE);
    if (um) { try { const u = new URL(um[0]); consider(method, u.pathname, u.search.replace(/^\?/, "")); } catch { /* not a url */ } }
    else if (line.startsWith("/") && !/\s/.test(line)) { const [p, q = ""] = line.split("?"); consider(method, p!, q); }
    if (byKey.size >= cap) break;
  }
  return [...byKey.values()];
}

/** Convenience: raw crawl output → an app-map fragment (features + IDOR objects). */
export function crawlToMap(text: string, cap = MAX_ENDPOINTS): SpecMap {
  return specToMap(crawlToEndpoints(text, cap));
}
