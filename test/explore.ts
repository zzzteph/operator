// explore.ts — pure helpers for the deterministic browser-breadth pass (no DB needed).
//   OPERATOR_DB=<scratch>/explore.db bun run test/explore.ts
import { baselineOf, appFingerprint, planExplore, depthFor, exploreOutcome } from "../src/explore.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.log("FAIL:", name); } };

// ---------- baselineOf ----------
const wp = baselineOf(200, `<html><head><title> Acme City Portal </title><meta name="generator" content="WordPress 6.4"></head><body>wp-content/themes</body></html>`);
ok("baseline: reads title", wp.title === "Acme City Portal");
ok("baseline: fingerprints tech", /WordPress/i.test(wp.tech));
ok("baseline: keeps status", wp.status === 200);
const dead = baselineOf(null, "");
ok("baseline: no response → null status, empty", dead.status === null && dead.title === "" && dead.tech === "");

// ---------- appFingerprint: same template dedupes, different app doesn't ----------
const a = baselineOf(200, `<title>Home</title> wp-content`);
const b = baselineOf(200, `<title>Home</title> wp-content`);          // identical template
const c = baselineOf(200, `<title>Portal login</title> Drupal.settings`); // different app
ok("fingerprint: identical template → same key", appFingerprint(a) === appFingerprint(b));
ok("fingerprint: different app → different key", appFingerprint(a) !== appFingerprint(c));
ok("fingerprint: status bucket splits live from error", appFingerprint(baselineOf(200, "<title>x</title>")) !== appFingerprint(baselineOf(500, "<title>x</title>")));
ok("fingerprint: a dead host has its own bucket", appFingerprint(baselineOf(null, "")) !== appFingerprint(baselineOf(200, "")));

// ---------- planExplore: resume + cap ----------
const hosts = ["h1", "h2", "h3", "h4", "h5"];
const p1 = planExplore(hosts, new Set(), 2);
ok("planExplore: caps the batch", p1.toVisit.length === 2 && p1.toVisit[0] === "h1" && p1.remaining === 3);
const p2 = planExplore(hosts, new Set(["h1", "h2"]), 2);
ok("planExplore: skips already-explored (resume)", p2.toVisit.join(",") === "h3,h4" && p2.remaining === 1);
const p3 = planExplore(hosts, new Set(hosts), 10);
ok("planExplore: nothing left when all explored", p3.toVisit.length === 0 && p3.remaining === 0);
ok("planExplore: cap >= pending leaves no remainder", planExplore(hosts, new Set(), 10).remaining === 0);
ok("planExplore: drops empty host names", planExplore(["", "h1", ""], new Set(), 10).toVisit.join(",") === "h1");

// ---------- depthFor: deep once per fingerprint, baseline for repeats/dead ----------
const seen = new Set<string>();
const live = baselineOf(200, "<title>App</title>");
ok("depthFor: first of a fingerprint is deep", depthFor("fpA", live, seen) === "deep");
ok("depthFor: a repeat of the same fingerprint is baseline", depthFor("fpA", live, seen) === "baseline");
ok("depthFor: a new fingerprint is deep again", depthFor("fpB", live, seen) === "deep");
ok("depthFor: a dead host is always baseline (nothing to crawl)", depthFor("fpC", baselineOf(null, ""), seen) === "baseline");
ok("depthFor: a 4xx/5xx host is baseline", depthFor("fpD", baselineOf(403, ""), seen) === "baseline" && depthFor("fpE", baselineOf(502, ""), seen) === "baseline");

// ---------- exploreOutcome ----------
ok("exploreOutcome: reachable → clean", exploreOutcome(baselineOf(200, "")) === "clean");
ok("exploreOutcome: unreachable → na (still counts as explored)", exploreOutcome(baselineOf(null, "")) === "na");

console.log(`${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
