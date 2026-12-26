// The skill library + matching. Pure: every skill is well-formed and ends in an escalation step,
// and fingerprint matching routes a target's tech to the right playbook(s).
//   OPERATOR_DB=<scratch>/x.db bun run test/skills.ts
import { SKILLS, skillsForText, getSkill, listSkills } from "../src/skills";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

// ---- library shape ----
ok("has the four seeded skills", ["graphql", "auth-sso", "source-secrets", "frameworks"].every((id) => SKILLS.some((s) => s.id === id)));
ok("skill ids are unique", new Set(SKILLS.map((s) => s.id)).size === SKILLS.length);
for (const s of SKILLS) {
  ok(`${s.id}: has title/summary/match/classes/body`, !!s.title && !!s.summary && s.match.length > 0 && s.classes.length > 0 && s.body.length > 200);
  ok(`${s.id}: match terms are lowercase`, s.match.every((m) => m === m.toLowerCase()));
  ok(`${s.id}: classes are real app classes`, s.classes.every((c) => ["route_discovery", "authn_authz", "access_control", "injection", "ssrf", "business_logic", "misconfig", "known_cve"].includes(c)));
  ok(`${s.id}: body drives escalation/impact (not stop-at-leak)`, /escalat|record the access|real access|impact|chain/i.test(s.body));
}

// ---- matching routes a fingerprint to the right playbook ----
ok("GraphQL tech → graphql skill", skillsForText("Apollo GraphQL API at /graphql").map((s) => s.id).includes("graphql"));
ok("Entra tech → auth-sso skill", skillsForText("SPA with Entra ID / MSAL login").map((s) => s.id).includes("auth-sso"));
ok("Django tech → frameworks skill", skillsForText("Django + nginx, PostgreSQL").map((s) => s.id).includes("frameworks"));
ok("Laravel tech → frameworks skill", skillsForText("Laravel app, Livewire").map((s) => s.id).includes("frameworks"));
ok("SPA/sourcemap → source-secrets skill", skillsForText("React single-page app, webpack bundles, sourcemaps").map((s) => s.id).includes("source-secrets"));
ok("a target can match several skills", skillsForText("Next.js SPA behind Entra OIDC with a /graphql backend").length >= 3);
ok("plain static site matches nothing", skillsForText("static HTML brochure site, nginx").length === 0);
ok("empty tech matches nothing", skillsForText("").length === 0 && skillsForText(undefined).length === 0);

// ---- resolve by id / keyword ----
ok("getSkill by exact id", getSkill("graphql")?.id === "graphql");
ok("getSkill by keyword", getSkill("entra")?.id === "auth-sso");
ok("getSkill unknown → undefined", getSkill("cobol") === undefined);
ok("listSkills carries id/title/summary/triggers", listSkills().every((s) => s.id && s.title && s.summary && s.match.length > 0));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
