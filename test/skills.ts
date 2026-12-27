// Skills: the pure matcher/validator (skills.ts) and the editable DB layer (store.ts).
// Every default is a short checklist ending in an escalation step; fingerprint matching routes a
// target's tech to the right playbook; the DB seeds the defaults, hides disabled skills from the
// matcher, and logs misses as a backlog.
//   OPERATOR_DB=<scratch>/x.db bun run test/skills.ts
import { DEFAULT_SKILLS, matchSkills, resolveSkill, validateSkill } from "../src/skills";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

// ---- library shape (pure defaults) ----
const CORE = ["recon", "access-control", "injection", "xss-client", "ssrf", "smuggling-cache", "upload-traversal", "auth-sso", "graphql", "api", "logic-race", "source-secrets", "frameworks", "llm-app"];
ok("ships the consolidated WEB library", CORE.every((id) => DEFAULT_SKILLS.some((s) => s.id === id)));
ok("has at least 14 skills", DEFAULT_SKILLS.length >= 14);
ok("skill ids are unique", new Set(DEFAULT_SKILLS.map((s) => s.id)).size === DEFAULT_SKILLS.length);
ok("no skill advertises a brute-force technique", DEFAULT_SKILLS.every((s) => !/brute[- ]?for|credential stuffing|password spray|hashcat|hydra/i.test(s.body.replace(/brute force, out of scope/gi, ""))));
for (const s of DEFAULT_SKILLS) {
  ok(`${s.id}: has title/summary/match/classes/body`, !!s.title && !!s.summary && s.match.length > 0 && s.classes.length > 0 && s.body.length > 100);
  ok(`${s.id}: body is a short checklist`, s.body.split("\n").length <= 10 && s.body.includes("[ ]"));
  ok(`${s.id}: match terms are lowercase`, s.match.every((m) => m === m.toLowerCase()));
  ok(`${s.id}: classes are real app classes`, s.classes.every((c) => ["route_discovery", "authn_authz", "access_control", "injection", "ssrf", "business_logic", "misconfig", "known_cve"].includes(c)));
  ok(`${s.id}: body drives escalation/impact (not stop-at-leak)`, /escalat|record|real access|impact|chain/i.test(s.body));
  ok(`${s.id}: ends in an arrow escalate/record step`, /→\s*escalat/i.test(s.body));
  ok(`${s.id}: validates clean`, validateSkill(s) === undefined);
}

// ---- matching routes a fingerprint to the right playbook (pure) ----
const m = (t: string | undefined) => matchSkills(DEFAULT_SKILLS, t).map((s) => s.id);
ok("GraphQL tech → graphql skill", m("Apollo GraphQL API at /graphql").includes("graphql"));
ok("Entra tech → auth-sso skill", m("SPA with Entra ID / MSAL login").includes("auth-sso"));
ok("Django tech → frameworks skill", m("Django + nginx, PostgreSQL").includes("frameworks"));
ok("Laravel tech → frameworks skill", m("Laravel app, Livewire").includes("frameworks"));
ok("SPA/sourcemap → source-secrets skill", m("React single-page app, webpack bundles, sourcemaps").includes("source-secrets"));
ok("IDOR note → access-control skill", m("REST API /api/users/{id}, idor suspected").includes("access-control"));
ok("SQLi note → injection skill", m("login form with a search parameter, possible sqli").includes("injection"));
ok("webhook note → ssrf skill", m("app has a webhook and an image proxy").includes("ssrf"));
ok("cache/cdn note → smuggling-cache skill", m("behind a Cloudflare cache/cdn").includes("smuggling-cache"));
ok("upload note → upload-traversal skill", m("profile avatar file upload").includes("upload-traversal"));
ok("chatbot note → llm-app skill", m("AI chatbot assistant with RAG").includes("llm-app"));
ok("a target can match several skills", matchSkills(DEFAULT_SKILLS, "Next.js SPA behind Entra OIDC with a /graphql backend").length >= 3);
ok("plain static site matches nothing", m("plain static brochure page served by nginx").length === 0);
ok("empty tech matches nothing", m("").length === 0 && m(undefined).length === 0);
ok("a disabled skill is not matched", matchSkills(DEFAULT_SKILLS.map((s) => ({ ...s, enabled: false })), "/graphql").length === 0);

// ---- resolve by id / keyword (pure) ----
ok("resolveSkill by exact id", resolveSkill(DEFAULT_SKILLS, "graphql")?.id === "graphql");
ok("resolveSkill by keyword", resolveSkill(DEFAULT_SKILLS, "entra")?.id === "auth-sso");
ok("resolveSkill unknown → undefined", resolveSkill(DEFAULT_SKILLS, "cobol") === undefined);

// ---- validation ----
ok("validate rejects a bad id", !!validateSkill({ id: "Bad Id!", title: "x", match: ["a"], body: "x".repeat(40) }));
ok("validate rejects no match terms", !!validateSkill({ id: "ok-id", title: "x", match: [], body: "x".repeat(40) }));
ok("validate rejects a too-short body", !!validateSkill({ id: "ok-id", title: "x", match: ["a"], body: "short" }));
ok("validate rejects a bad class", !!validateSkill({ id: "ok-id", title: "x", match: ["a"], classes: ["nope"], body: "x".repeat(40) }));
ok("validate accepts a well-formed skill", validateSkill({ id: "ok-id", title: "Fine", match: ["a"], classes: ["injection"], body: "[ ] do a thing\n→ escalate & record" }) === undefined);

// ---- DB layer (editable store) ----
const seeded = store.listSkills();
ok("DB seeds the full built-in library on open", CORE.every((id) => seeded.some((s) => s.id === id)));
ok("seeded skills are flagged built-in + enabled", seeded.filter((s) => ["graphql", "auth-sso"].includes(s.id)).every((s) => s.builtin && s.enabled));
ok("store matcher routes tech → skill", store.matchedSkills("apollo graphql").map((s) => s.id).includes("graphql"));
ok("store resolves a skill by id", store.resolveSkillFor("graphql")?.id === "graphql");

// add a custom skill
store.upsertSkill({ id: "jwt", title: "JWT", match: ["jwt", "jsonwebtoken"], classes: ["authn_authz"], summary: "alg=none etc", body: "[ ] try alg=none\n→ escalate & record", enabled: true });
ok("upsert adds a custom skill", store.listSkills().some((s) => s.id === "jwt" && !s.builtin));
ok("custom skill is matchable", store.matchedSkills("a jsonwebtoken here").map((s) => s.id).includes("jwt"));

// edit it
store.upsertSkill({ id: "jwt", title: "JWT attacks", match: ["jwt"], classes: ["authn_authz"], summary: "s", body: "[ ] edited\n→ escalate & record", enabled: true });
ok("upsert edits in place (no dupe)", store.listSkills().filter((s) => s.id === "jwt").length === 1);
ok("edit took effect", store.getSkillRow("jwt")?.title === "JWT attacks");

// disable hides from the matcher
store.setSkillEnabled("graphql", false);
ok("disabled skill drops out of the matcher", !store.matchedSkills("apollo graphql").some((s) => s.id === "graphql"));
ok("disabled skill is not resolvable", store.resolveSkillFor("graphql") === undefined);
ok("disabled skill still listed (for the editor)", store.listSkills().some((s) => s.id === "graphql" && !s.enabled));
store.setSkillEnabled("graphql", true);

// misses → backlog
store.recordSkillMiss(null, "websocket");
store.recordSkillMiss(null, "websocket");
store.recordSkillMiss(null, "grpc");
const miss = store.skillMissReport();
ok("miss report counts and ranks requests", miss[0]?.query === "websocket" && miss[0]?.count === 2);
ok("miss report includes a single request", miss.some((x) => x.query === "grpc" && x.count === 1));

// delete
store.deleteSkill("jwt");
ok("delete removes a skill", !store.listSkills().some((s) => s.id === "jwt"));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
