// spec.ts — OpenAPI/Swagger + GraphQL introspection → app-map nodes (pure). No DB needed.
//   OPERATOR_DB=<scratch>/spec.db bun run test/spec.ts
import { parseOpenApi, parseGraphQL, deriveObjects, specToMap, ingest, isEndpointName } from "../src/spec.ts";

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

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
