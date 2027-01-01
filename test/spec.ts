// spec.ts — OpenAPI/Swagger + GraphQL introspection → app-map nodes (pure). No DB needed.
//   OPERATOR_DB=<scratch>/spec.db bun run test/spec.ts
import { parseOpenApi, parseGraphQL, deriveObjects, specToMap, ingest, isEndpointName, crawlToEndpoints, crawlToMap } from "../src/spec.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };
const find = <T extends { method: string; path: string }>(a: T[], method: string, path: string) => a.find((e) => e.method === method && e.path === path);

// ---------- OpenAPI 3 ----------
const oa3 = {
  openapi: "3.0.0",
  paths: {
    "/api/products": { get: { summary: "list products", parameters: [{ name: "q", in: "query" }, { name: "category", in: "query" }] } },
    "/api/orders/{id}": {
      get: { parameters: [{ name: "id", in: "path" }] },
      put: { requestBody: { content: { "application/json": { schema: { properties: { status: {}, note: {} } } } } } },
    },
    "/api/internal/fetch": { get: { parameters: [{ name: "url", in: "query" }] } },
  },
};
const e3 = parseOpenApi(oa3);
ok("openapi3: parses every operation", e3.length === 4);
ok("openapi3: query params captured", [...(find(e3, "GET", "/api/products")?.params ?? [])].sort().join(",") === "category,q");
ok("openapi3: path param captured", find(e3, "GET", "/api/orders/{id}")?.params.includes("id") === true);
ok("openapi3: requestBody props captured", (() => { const p = find(e3, "PUT", "/api/orders/{id}")?.params ?? []; return p.includes("status") && p.includes("note") && p.includes("id"); })());
ok("openapi3: summary kept", find(e3, "GET", "/api/products")?.summary === "list products");

// ---------- Swagger 2 (basePath + body schema) ----------
const sw2 = { swagger: "2.0", basePath: "/v1", paths: { "/login": { post: { parameters: [{ name: "body", in: "body", schema: { properties: { user: {}, pass: {} } } }] } } } };
const e2 = parseOpenApi(sw2);
ok("swagger2: basePath is applied", !!find(e2, "POST", "/v1/login"));
ok("swagger2: body schema props captured", [...(find(e2, "POST", "/v1/login")?.params ?? [])].sort().join(",") === "pass,user");

// ---------- GraphQL introspection ----------
const gql = { data: { __schema: {
  queryType: { name: "Query" }, mutationType: { name: "Mutation" },
  types: [
    { name: "Query", fields: [{ name: "user", args: [{ name: "id" }] }, { name: "products", args: [] }] },
    { name: "Mutation", fields: [{ name: "setRole", args: [{ name: "userId" }, { name: "role" }] }] },
  ],
} } };
const eg = parseGraphQL(gql);
ok("graphql: one endpoint per query/mutation field", eg.length === 3);
ok("graphql: method is GRAPHQL, path names the op", !!find(eg, "GRAPHQL", "query user") && !!find(eg, "GRAPHQL", "mutation setRole"));
ok("graphql: field args captured", [...(find(eg, "GRAPHQL", "mutation setRole")?.params ?? [])].sort().join(",") === "role,userId");
ok("graphql: accepts a bare __schema too", parseGraphQL({ __schema: (gql.data as any).__schema }).length === 3);

// ---------- objects (IDOR candidates) ----------
const o3 = deriveObjects(e3);
ok("objects: id-bearing REST path → typed object", o3.some((o) => o.type === "orderId"));
const og = deriveObjects(eg);
ok("objects: GraphQL id arg → object", og.some((o) => o.type === "userId"));

// ---------- specToMap + ingest ----------
const map = specToMap(e3);
ok("map: one feature per endpoint", map.features.length === e3.length);
ok("map: feature name is METHOD path", map.features.some((f) => f.name === "GET /api/products"));
ok("map: feature note lists params", (() => { const n = map.features.find((f) => f.name === "GET /api/products")?.note ?? ""; return n.includes("params:") && n.includes("q") && n.includes("category"); })());
ok("ingest dispatches openapi", ingest("openapi", oa3).endpoints.length === 4);
ok("ingest dispatches graphql", ingest("graphql", gql).endpoints.length === 3);

// ---------- robustness ----------
ok("garbage openapi → []", parseOpenApi({}).length === 0 && parseOpenApi(null).length === 0 && parseOpenApi("x").length === 0);
ok("garbage graphql → []", parseGraphQL({}).length === 0 && parseGraphQL("x").length === 0);
ok("isEndpointName distinguishes endpoints from human features", isEndpointName("GET /api/x") && isEndpointName("GRAPHQL query user") && !isEndpointName("checkout flow"));

// ---------- crawlToEndpoints: raw crawler/brute output → endpoints ----------
const crawl = crawlToEndpoints([
  "https://shop.acme.test/api/orders/1001?expand=items",
  "https://shop.acme.test/api/orders/1002",               // same template as above → collapses
  "https://shop.acme.test/assets/app.9f8e.js",            // static → dropped
  "https://shop.acme.test/img/logo.png",                  // static → dropped
  "POST https://shop.acme.test/api/login",                // method preserved
  "/admin/users/42",                                      // bare path, numeric id
  "https://shop.acme.test/search?q=x&page=2",             // query params captured
  "not a url or path",                                    // ignored
].join("\n"));
const cpaths = crawl.map((e) => `${e.method} ${e.path}`);
ok("crawl: numeric-id segments collapse to {id}", cpaths.includes("GET /api/orders/{id}"));
ok("crawl: the two /orders/N rows dedupe to one", crawl.filter((e) => e.path === "/api/orders/{id}").length === 1);
ok("crawl: merged query+path params on the collapsed endpoint", (() => { const e = crawl.find((e) => e.path === "/api/orders/{id}")!; return e.params.includes("expand") && e.params.includes("id"); })());
ok("crawl: static assets (.js/.png) are dropped", !cpaths.some((p) => /\.js|\.png/.test(p)));
ok("crawl: a leading METHOD token is honoured", cpaths.includes("POST /api/login"));
ok("crawl: a bare /path with a numeric id works", cpaths.includes("GET /admin/users/{id}"));
ok("crawl: query-only endpoint keeps its param names", (() => { const e = crawl.find((e) => e.path === "/search")!; return e.params.includes("q") && e.params.includes("page"); })());
ok("crawl: non-url/path lines are ignored", !cpaths.some((p) => /not a url/.test(p)));
ok("crawl: empty/garbage input → []", crawlToEndpoints("").length === 0 && crawlToEndpoints("   \n  ").length === 0);
const cmap = crawlToMap("https://shop.acme.test/api/invoices/77\nhttps://shop.acme.test/api/users/5");
ok("crawlToMap: id endpoints yield IDOR objects", cmap.objects.some((o) => o.type === "invoiceId") && cmap.objects.some((o) => o.type === "userId"));
ok("crawlToMap: one feature per collapsed endpoint, endpoint-shaped", cmap.features.length === 2 && cmap.features.every((f) => isEndpointName(f.name)));

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
