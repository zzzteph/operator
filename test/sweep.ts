/**
 * test/sweep — pure sweep helpers (title / tech / hit). Run:
 *   OPERATOR_DB=/tmp/x/sweep.db bun run test/sweep.ts
 */
import { extractTitle, fingerprintTech, sweepHit } from "../src/sweep.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.error("FAIL:", name); } };

// extractTitle
ok("title: pulls and trims the <title>", extractTitle("<html><head><title>  Acme  Portal \n</title></head>") === "Acme Portal");
ok("title: case-insensitive, attrs ok", extractTitle("<TITLE data-x='1'>Hi</TITLE>") === "Hi");
ok("title: none -> empty", extractTitle("<html><body>no title</body></html>") === "");
ok("title: capped at 120", extractTitle(`<title>${"x".repeat(300)}</title>`).length === 120);

// fingerprintTech — headers + body markers
ok("tech: Server header", fingerprintTech("HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n<html>").includes("nginx/1.25"));
ok("tech: X-Powered-By", fingerprintTech("HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.2\r\n\r\n").includes("PHP/8.2"));
ok("tech: generator meta", fingerprintTech(`<meta name="generator" content="Drupal 10 (https://www.drupal.org)">`).includes("Drupal 10"));
ok("tech: WordPress body marker", fingerprintTech(`<link href="/wp-content/themes/x/style.css">`).includes("WordPress"));
ok("tech: TYPO3 body marker", fingerprintTech(`<div class="t3-content">`).includes("TYPO3"));
ok("tech: Next.js body marker", fingerprintTech(`<script id="__NEXT_DATA__">{}</script>`).includes("Next.js"));
ok("tech: nothing identifiable -> empty", fingerprintTech("HTTP/1.1 200 OK\r\n\r\n<html><body>plain</body></html>") === "");
ok("tech: dedupes + caps at 4", fingerprintTech(`Server: nginx\r\nX-Powered-By: PHP\r\n\r\n<link href="/wp-content/x">wp-json /sites/default/files t3- __NEXT_DATA__ mxui`).split(", ").length <= 4);

// sweepHit
ok("hit(probe): never a hit (triage only)", !sweepHit("probe", 200, "anything"));
ok("hit(path): 200 is a hit", sweepHit("path", 200, ""));
ok("hit(path): 401 exists-but-protected is a hit", sweepHit("path", 401, ""));
ok("hit(path): 403 is a hit", sweepHit("path", 403, ""));
ok("hit(path): 404 is not a hit", !sweepHit("path", 404, ""));
ok("hit(path): 500 is not a hit", !sweepHit("path", 500, ""));
ok("hit(path): no status is not a hit", !sweepHit("path", null, ""));
ok("hit(contains): marker present", sweepHit("contains", 200, '{"slug":"admin"}', '"slug":'));
ok("hit(contains): marker absent", !sweepHit("contains", 200, "nothing here", '"slug":'));
ok("hit(contains): no marker arg -> not a hit", !sweepHit("contains", 200, "whatever"));

console.log(`sweep: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
