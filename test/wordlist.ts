/**
 * test/wordlist — invariants of the content-discovery path list. Run:
 *   OPERATOR_DB=/tmp/x/wordlist.db bun run test/wordlist.ts
 */
import { KNOWN_PATHS } from "../src/wordlist.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.error("FAIL:", name); } };

ok("the list is non-trivial", KNOWN_PATHS.length >= 60);
ok("every path is root-relative", KNOWN_PATHS.every((p) => p.startsWith("/")));
ok("no duplicates", new Set(KNOWN_PATHS).size === KNOWN_PATHS.length);
ok("no path has a scheme or host", KNOWN_PATHS.every((p) => !/^https?:/i.test(p) && !p.includes("://")));
ok("covers API specs", KNOWN_PATHS.includes("/openapi.json") && KNOWN_PATHS.includes("/swagger.json"));
ok("covers VCS/backup artifacts", KNOWN_PATHS.includes("/.git/HEAD") && KNOWN_PATHS.includes("/.env"));
ok("covers admin surface", KNOWN_PATHS.includes("/admin") && KNOWN_PATHS.includes("/actuator"));

console.log(`wordlist: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
