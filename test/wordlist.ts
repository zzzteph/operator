/**
 * test/wordlist — invariants of the content-discovery path list. Run:
 *   OPERATOR_DB=/tmp/x/wordlist.db bun run test/wordlist.ts
 */
import { KNOWN_PATHS } from "../src/wordlist.ts";
import { readFileSync } from "node:fs";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.error("FAIL:", name); } };

ok("the list is non-trivial", KNOWN_PATHS.length >= 60);
ok("every path is root-relative", KNOWN_PATHS.every((p) => p.startsWith("/")));
ok("no duplicates", new Set(KNOWN_PATHS).size === KNOWN_PATHS.length);
ok("no path has a scheme or host", KNOWN_PATHS.every((p) => !/^https?:/i.test(p) && !p.includes("://")));
ok("covers API specs", KNOWN_PATHS.includes("/openapi.json") && KNOWN_PATHS.includes("/swagger.json"));
ok("covers VCS/backup artifacts", KNOWN_PATHS.includes("/.git/HEAD") && KNOWN_PATHS.includes("/.env"));
ok("covers admin surface", KNOWN_PATHS.includes("/admin") && KNOWN_PATHS.includes("/actuator"));

// data/paths.txt is the on-disk wordlist ffuf points at (briefing seeds it). It is derived from
// KNOWN_PATHS (leading slash stripped) and must stay in sync — a drift means ffuf misses paths the
// curated list has, or hits ones it dropped.
const seeded = readFileSync(new URL("../data/paths.txt", import.meta.url).pathname, "utf8")
  .split("\n").map((l) => l.trim()).filter(Boolean);
const seededSet = new Set(seeded);
const expected = [...new Set(KNOWN_PATHS.map((p) => p.replace(/^\//, "")).filter(Boolean))];
ok("data/paths.txt is FUZZ-ready (no leading slash, no scheme)",
  seeded.every((p) => !p.startsWith("/") && !p.includes("://")));
ok("data/paths.txt covers every KNOWN_PATHS entry", expected.every((p) => seededSet.has(p)));
ok("data/paths.txt has no extra paths beyond KNOWN_PATHS", seeded.every((p) => expected.includes(p)));

console.log(`wordlist: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
