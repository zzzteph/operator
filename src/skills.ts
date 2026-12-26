/**
 * skills — prescriptive, stack-specific attack playbooks the agent follows step by step.
 *
 * Why: operator drives a cheap, non-frontier model. An open-ended "think like a pentester"
 * briefing assumes reasoning the model doesn't have, so it finds step 1 (an introspection leak,
 * an exposed version) and stops, never generating the next eight moves. We already moved MEMORY
 * (the ledger) and COVERAGE (the gate) out of the model; skills move TECHNIQUE out too. The
 * checklist says WHAT to cover; a skill says exactly HOW to attack a given stack, through to
 * escalation and impact — so the model executes a procedure instead of inventing one.
 *
 * Lean: skills are pulled on demand (operator_skill), never baked into every prompt. operator
 * matches a target's fingerprint to skills and tells the model which to load (the model is too
 * weak to reliably think to ask). Each skill ENDS in escalation + what to record, so it also
 * fixes the "chains don't reach impact" problem: the last step turns a leak into real access.
 *
 * v1 is a code-resident library (bundles cleanly into the Docker image, no runtime FS). A later
 * version can make these DB-editable. Pure data + matching; no I/O here.
 */
export interface Skill {
  id: string;
  title: string;
  match: string[];     // lowercase substrings tested against a target's tech/note/fingerprint
  classes: string[];   // app checklist classes this skill deepens (for display / targeting)
  summary: string;     // one line, shown in listings and the plan board
  body: string;        // the step-by-step playbook, ending in ESCALATE & RECORD
}

export const SKILLS: Skill[] = [
  {
    id: "graphql",
    title: "GraphQL deep-dive",
    match: ["graphql", "/graphql", "apollo", "hasura", "graphene", "relay", "/api/graphql"],
    classes: ["route_discovery", "access_control", "authn_authz", "injection", "business_logic"],
    summary: "Introspection → map mutations → field-level authz/IDOR → batching → resolver injection → impact.",
    body: [
      "GRAPHQL DEEP-DIVE — an introspection leak is step 1 of ~10, not a finding on its own. Work all of it:",
      "1. CONFIRM the endpoint and introspection. POST {\"query\":\"{__schema{types{name fields{name args{name}}}}}\"}.",
      "   If introspection is OFF: try GET ?query=, try the full __type probe, enable field-suggestion (send a bad field",
      "   and read the 'Did you mean' hints), or guess common fields (user, users, me, node, admin...). Don't stop at 'off'.",
      "2. INVENTORY every Query and especially every MUTATION (state-changing = highest value). List them explicitly.",
      "3. FIELD-LEVEL AUTHZ (the real bug class). Call sensitive queries/mutations UNAUTHENTICATED and, if you have any",
      "   low-priv context, as that user: users{email,role}, user(id:), node(id:\"...\"), deleteX, updateRole, export*.",
      "   Missing object/function authz (BOLA/BFLA) is the prize — most GraphQL apps check login but not per-field authz.",
      "4. IDOR: iterate object ids / base64 global `node` IDs; pull records that aren't yours.",
      "5. INJECTION into resolver args: ' \" , null, nested objects, SQL/NoSQL operators ({\"$ne\":null}) — watch for 500s/leaks.",
      "6. BATCHING/ALIAS abuse: send an array of operations, or many aliased copies of one field, to bypass rate limits and",
      "   brute-force a login/OTP mutation (login1:login(..) login2:login(..) ...). ",
      "7. Note (do NOT run) deeply-nested query DoS; report the vector only.",
      "ESCALATE & RECORD: a working unauth/cross-user query or mutation is a real finding — pull actual data as proof and",
      "operator_finding_record it with the rows/fields returned (measured impact). If introspection→mutation→data forms a",
      "path, operator_chain_record it. Do not record 'introspection enabled' as the end state.",
    ].join("\n"),
  },
  {
    id: "auth-sso",
    title: "Auth / SSO (Entra, OAuth, OIDC, SAML)",
    match: ["entra", "azure ad", "azuread", "oauth", "oidc", "openid", "saml", "sso", "msal", "adfs", "keycloak", "auth0", "login.microsoftonline", "client_id", "tenant"],
    classes: ["authn_authz", "access_control", "business_logic"],
    summary: "Client/tenant config → redirect_uri & scope abuse → token/audience confusion → account access (not just 'phishing prep').",
    body: [
      "AUTH / SSO — finding a shared tenant or client id is NOT a finding. Try to turn the config into access:",
      "1. PULL the public client config: appsettings.json, env.js, /config, main.js chunks → tenant id, client_id(s),",
      "   redirect_uris, scopes, authority. Note every app that reuses the SAME client_id (prod/acc/test sharing one app reg).",
      "2. OIDC metadata: GET /.well-known/openid-configuration (and the tenant's) → authorize/token endpoints, flows,",
      "   response types. Check whether the implicit flow (token in URL fragment) is still allowed.",
      "3. redirect_uri ABUSE: on the authorize endpoint, test loose matching — append paths, use //attacker, change the host,",
      "   open-redirect via a whitelisted page. A redirect_uri you control + implicit/code flow = token/code theft → ATO.",
      "4. REUSED client across environments: get a token on acc/test, replay it against prod (same client_id/tenant) — does",
      "   prod accept it? Cross-environment token acceptance is a real finding.",
      "5. TOKEN handling on the API: test alg=none, an expired token, and a token minted for a DIFFERENT audience/tenant",
      "   (confused-deputy / audience confusion). Check OBO scope over-grants.",
      "6. SAML: strip the Signature, set alg=none, try XML Signature Wrapping (XSW), swap the Assertion subject.",
      "7. DigiD/eHerkenning citizen auth usually can't be bypassed without an account — record it as na (needs credentials).",
      "ESCALATE & RECORD: demonstrate the actual misuse (a stolen code, an accepted cross-env/cross-audience token, a",
      "signature-bypass login) and operator_finding_record it as the access it grants. operator_chain_record config→abuse→access.",
    ].join("\n"),
  },
  {
    id: "source-secrets",
    title: "Source & secrets recon",
    match: ["spa", "react", "angular", "vue", "webpack", "javascript", "js bundle", "sourcemap", "single-page", "swagger", "openapi", "stack trace", "health", "actuator"],
    classes: ["route_discovery", "misconfig", "known_cve"],
    summary: "Pull bundles/sourcemaps & trigger errors → extract keys & hidden endpoints → USE them to reach data.",
    body: [
      "SOURCE & SECRETS RECON — the point is to USE what leaks, not catalogue it:",
      "1. PULL every JS bundle and any .map sourcemap (reconstruct source if maps are present). Also wayback/CDX for old JS.",
      "2. GREP the bundles/source for live secrets and infra: api[_-]?key, token, Authorization, Bearer, aws_, firebase,",
      "   googleapis, client_secret, Basic <b64>, internal hostnames, and every '/api/...' / fetch() URL.",
      "3. HIDDEN ENDPOINTS: build the list of API routes referenced in the JS and hit each UNAUTHENTICATED — SPAs often gate",
      "   the UI but not the API.",
      "4. ERROR/DEBUG surfaces: trigger 500s (bad types, long input) to leak stack traces, source paths, framework & versions,",
      "   DB errors. Enumerate /health /actuator /debug /_next/data /.env /server-status /swagger /openapi.json /graphql.",
      "5. From versions & paths, pivot to the Framework playbook for that stack, and to known CVEs.",
      "ESCALATE & RECORD: if you find a key/token, USE it — call the service it belongs to and prove what it unlocks (read",
      "data, list resources). operator_finding_record the ACCESS (with the data), not 'a key was present'. operator_chain_record",
      "bundle→key→access. A hidden endpoint that returns real data unauth is itself a finding — record it with the data.",
    ].join("\n"),
  },
  {
    id: "frameworks",
    title: "Framework playbooks (Django, Laravel, Next.js, WordPress)",
    match: ["django", "laravel", "symfony", "next.js", "nextjs", "next ", "wordpress", "wp-", "ignition", "livewire", "flask", "rails", "express", "spring", "struts", "tomcat"],
    classes: ["route_discovery", "misconfig", "injection", "known_cve", "access_control"],
    summary: "Per-stack deep-dive: debug/admin exposure, framework CVEs, data-route & API bypasses, to real access.",
    body: [
      "FRAMEWORK PLAYBOOK — fingerprint the stack, then run its specific checks to impact:",
      "DJANGO: trigger an error to detect DEBUG=True (settings + SECRET_KEY leak → forge sessions); /admin + default/known creds;",
      "  ORM/filter injection via unsanitized query params; SSTI in templates; /static & media exposure; CVEs by version.",
      "LARAVEL: APP_DEBUG ignition page → Ignition RCE (CVE-2021-3129); exposed /.env; /telescope and /horizon dashboards;",
      "  the Livewire update endpoint (tamper component properties, call methods); debugbar; storage symlink exposure.",
      "NEXT.JS: /_next/data/<buildId>/*.json data routes (fetch data straight past the UI/auth); _buildManifest for hidden",
      "  routes; chunk secrets; image-optimizer SSRF (/_next/image?url=http://169.254.169.254/...); unauth /api/* routes;",
      "  middleware auth bypass (x-middleware-subrequest, path tricks).",
      "WORDPRESS: /wp-json/wp/v2/users (user enum) → brute; xmlrpc.php (amplified brute / pingback SSRF); vulnerable plugins by",
      "  version (CVE lookup); /wp-content exposure; unauth REST endpoints.",
      "OTHER (Spring/Struts/Tomcat/Rails/Express): actuator/env, OGNL/known-RCE CVEs, /manager, mass-assignment, debug routes.",
      "ESCALATE & RECORD: don't stop at 'debug is on' or 'version is old' — exploit it (pull the data, reach the admin, run the",
      "CVE in a safe proof) and operator_finding_record the access with measured impact. operator_chain_record the steps.",
    ].join("\n"),
  },
];

const byId = new Map(SKILLS.map((s) => [s.id, s]));

/** Skills whose fingerprints appear in the given text (a target's tech + note). */
export function skillsForText(text: string | undefined): Skill[] {
  const l = (text || "").toLowerCase();
  if (!l.trim()) return [];
  return SKILLS.filter((s) => s.match.some((m) => l.includes(m)));
}

/** Resolve a skill by exact id, else by a query that matches its id, title or fingerprints. */
export function getSkill(idOrQuery: string): Skill | undefined {
  const q = (idOrQuery || "").trim().toLowerCase();
  if (!q) return undefined;
  if (byId.has(q)) return byId.get(q);
  return SKILLS.find((s) => s.id.includes(q) || s.title.toLowerCase().includes(q) || s.match.some((m) => q.includes(m) || m.includes(q)));
}

/** Compact listing for the library view and the agent's "what skills exist" call. */
export function listSkills(): { id: string; title: string; summary: string; match: string[]; classes: string[] }[] {
  return SKILLS.map((s) => ({ id: s.id, title: s.title, summary: s.summary, match: s.match, classes: s.classes }));
}
