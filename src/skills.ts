/**
 * skills — short, checklist-style attack playbooks the agent loads for a matching stack.
 *
 * Why: operator drives a cheap, non-frontier model. An open-ended "think like a pentester"
 * briefing assumes reasoning it doesn't have, so it finds step 1 (an introspection leak, an
 * exposed version) and stops. We moved MEMORY (the ledger) and COVERAGE (the gate) out of the
 * model; skills move TECHNIQUE out too. A skill is a terse checklist for one stack/technique that
 * ends in an escalate-and-record step. The coverage checklist says WHAT to cover; a skill says HOW.
 *
 * These DEFAULT_SKILLS seed an editable `skills` table (store.ts) the first time the DB opens;
 * after that the DB is the source of truth, so skills can be added/edited in the UI without a
 * redeploy. The matching and resolution logic here is pure — it runs over whatever list the store
 * passes in (DB rows, or these defaults as a fallback) — so it stays unit-testable with no I/O.
 *
 * Idea borrowed from artex's skill registry (shipped + user skills, usage metered). We keep it lean:
 * no zip packaging or agent swarm; a skill is six fields, pulled on demand, and a miss is logged so
 * you can see which skills the agent wished existed (artex's skill-gap report, simplified).
 */
export interface Skill {
  id: string;          // short handle, [a-z0-9-], used in operator_skill("graphql")
  title: string;
  match: string[];     // lowercase substrings tested against a target's tech/note fingerprint
  classes: string[];   // app-checklist classes this skill deepens
  summary: string;     // one line
  body: string;        // a SHORT checklist, ending in a "→ escalate & record" line
  enabled?: boolean;   // DB rows can be disabled; defaults carry it true
  builtin?: boolean;   // true for a seeded default (vs a user-added skill)
  updatedAt?: number;
}

const APP_CLASS_KEYS = ["route_discovery", "authn_authz", "access_control", "injection", "ssrf", "business_logic", "misconfig", "known_cve"];

export const DEFAULT_SKILLS: Skill[] = [
  {
    id: "graphql", title: "GraphQL", builtin: true,
    match: ["graphql", "/graphql", "apollo", "hasura", "graphene", "relay"],
    classes: ["route_discovery", "access_control", "authn_authz", "injection"],
    summary: "Introspection → mutations → field authz/IDOR → batching → injection → impact.",
    body: [
      "[ ] Introspection: POST {__schema{types{name fields{name}}}}. Off? field-suggestion hints, __type probe, GET, guess user/node/admin.",
      "[ ] List every query AND mutation — state-changing mutations first.",
      "[ ] Field authz unauth & low-priv: user(id:), node(id:), delete*/updateRole/export* — missing per-field authz (BOLA/BFLA) is the prize.",
      "[ ] IDOR: iterate object / base64 global-node ids; pull records that aren't yours.",
      "[ ] Injection in resolver args: ' \" null {\"$ne\":null} → 500s / leaks.",
      "[ ] Batching/alias: array of ops or aliased copies to brute a login/OTP mutation past rate limits.",
      "→ ESCALATE & RECORD: pull real data via an unauth/cross-user op; finding + chain intro→mutation→data. Not 'introspection enabled'.",
    ].join("\n"),
  },
  {
    id: "auth-sso", title: "Auth / SSO (Entra, OAuth, SAML)", builtin: true,
    match: ["entra", "azure ad", "azuread", "oauth", "oidc", "openid", "saml", "sso", "msal", "adfs", "keycloak", "auth0", "client_id", "tenant"],
    classes: ["authn_authz", "access_control"],
    summary: "Client/tenant config → redirect_uri & scope abuse → token/audience confusion → account access.",
    body: [
      "[ ] Pull public client config (appsettings/env.js/config): tenant, client_id(s), redirect_uris, scopes. Note apps sharing one client_id.",
      "[ ] GET /.well-known/openid-configuration → endpoints & allowed flows (implicit still on?).",
      "[ ] redirect_uri abuse: loose match, //attacker, extra path, open-redirect → steal code/token = ATO.",
      "[ ] Reused client across env: take an acc/test token, replay on prod (same client_id/tenant).",
      "[ ] Token checks: alg=none, expired, wrong audience/tenant (confused deputy); OBO scope over-grant.",
      "[ ] SAML: strip Signature, alg=none, XSW, swap subject.",
      "[ ] DigiD/eHerkenning citizen auth: no account = na (needs credentials).",
      "→ ESCALATE & RECORD: demonstrate the actual access (stolen code, accepted cross-env/cross-aud token); finding + chain config→abuse→access.",
    ].join("\n"),
  },
  {
    id: "source-secrets", title: "Source & secrets recon", builtin: true,
    match: ["spa", "react", "angular", "vue", "webpack", "javascript", "sourcemap", "single-page", "swagger", "openapi", "stack trace", "health", "actuator"],
    classes: ["route_discovery", "misconfig"],
    summary: "Bundles/sourcemaps & errors → extract keys + hidden endpoints → USE them to reach data.",
    body: [
      "[ ] Pull every JS bundle + .map sourcemap (reconstruct source); wayback/CDX for old JS.",
      "[ ] Grep for secrets/infra: api[_-]?key, token, Authorization, Bearer, aws_, firebase, client_secret, internal hostnames, /api/ URLs.",
      "[ ] Hit every API route referenced in the JS UNAUTHENTICATED — SPAs gate the UI, not the API.",
      "[ ] Trigger 500s for stack traces (paths, framework, versions, DB errors). Enumerate /health /actuator /debug /_next/data /.env /swagger /openapi.json.",
      "→ ESCALATE & RECORD: if you find a key/token, USE it and prove what it unlocks; record the ACCESS (with data), not 'a key was present'. Chain bundle→key→access.",
    ].join("\n"),
  },
  {
    id: "frameworks", title: "Framework playbooks", builtin: true,
    match: ["django", "laravel", "symfony", "next.js", "nextjs", "wordpress", "wp-", "ignition", "livewire", "flask", "rails", "express", "spring", "struts", "tomcat"],
    classes: ["route_discovery", "misconfig", "injection", "known_cve"],
    summary: "Per-stack: debug/admin exposure, framework CVEs, data-route & API bypasses, to real access.",
    body: [
      "[ ] DJANGO: error→DEBUG/SECRET_KEY leak (forge sessions); /admin + known creds; ORM/filter injection; SSTI; version CVEs.",
      "[ ] LARAVEL: APP_DEBUG ignition → RCE (CVE-2021-3129); /.env; /telescope /horizon; Livewire update endpoint (tamper props, call methods).",
      "[ ] NEXT.JS: /_next/data/<buildId>/*.json (data past auth); _buildManifest routes; chunk secrets; image SSRF /_next/image?url=; middleware bypass.",
      "[ ] WORDPRESS: /wp-json/wp/v2/users enum; xmlrpc brute/SSRF; vulnerable plugins by version; unauth REST endpoints.",
      "[ ] OTHER (Spring/Struts/Tomcat/Rails): actuator/env, known-RCE CVEs, /manager, mass-assignment, debug routes.",
      "→ ESCALATE & RECORD: exploit it (pull data, reach admin, safe-prove the CVE) — not 'debug is on' / 'version is old'. Finding + chain.",
    ].join("\n"),
  },
];

/** Skills (enabled only) whose fingerprints appear in the given text. Pure. */
export function matchSkills(list: Skill[], text: string | undefined): Skill[] {
  const l = (text || "").toLowerCase();
  if (!l.trim()) return [];
  return list.filter((s) => (s.enabled ?? true) && s.match.some((m) => m && l.includes(m.toLowerCase())));
}

/** Resolve a skill by exact id, else by a query matching its id, title or fingerprints. Pure. */
export function resolveSkill(list: Skill[], query: string): Skill | undefined {
  const q = (query || "").trim().toLowerCase();
  if (!q) return undefined;
  return list.find((s) => s.id.toLowerCase() === q)
    ?? list.find((s) => s.id.toLowerCase().includes(q) || s.title.toLowerCase().includes(q) || s.match.some((m) => q.includes(m.toLowerCase()) || m.toLowerCase().includes(q)));
}

/** Validate a user-supplied skill; returns an error message, or undefined if it's well-formed. */
export function validateSkill(s: Partial<Skill>): string | undefined {
  if (!s.id || !/^[a-z0-9-]{2,32}$/.test(s.id)) return "id must be 2–32 characters of a–z, 0–9 and -";
  if (!s.title?.trim()) return "title is required";
  if (!Array.isArray(s.match) || !s.match.filter((m) => m?.trim()).length) return "at least one match keyword is required";
  if (!s.body?.trim() || s.body.trim().length < 20) return "body is too short — write a short checklist ending in an escalate/record step";
  if (s.classes && !s.classes.every((c) => APP_CLASS_KEYS.includes(c))) return `classes must be from: ${APP_CLASS_KEYS.join(", ")}`;
  return undefined;
}
