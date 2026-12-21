// bug-bounty normalizers: asset→scope mapping, fit scoring, and each platform's shape.
// Pure — fed synthetic records shaped like the real directories, no network.
//   OPERATOR_DB=<scratch>/x.db bun run test/bugbounty.ts
import { mapToScope, fitOf, build, normHackerone, normBugcrowd, normIntigriti, normYeswehack, PLATFORM_LIST, isPlatform } from "../src/bugbounty";
import * as store from "../src/store";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) { pass++; } else { fail++; console.log("FAIL:", name); } };

// --- mapToScope: web/net types map, app/binary types don't ---
ok("URL → url", mapToScope("URL", "https://app.example.com/login")?.kind === "url");
ok("plain host → host", mapToScope("URL", "api.example.com")?.kind === "host");
ok("WILDCARD apex coerced to *.", mapToScope("WILDCARD", "example.com")?.value === "*.example.com");
ok("WILDCARD already starred", mapToScope("wildcard", "*.example.com")?.kind === "wildcard");
ok("CIDR → cidr", mapToScope("CIDR", "10.0.0.0/24")?.kind === "cidr");
ok("IP → host", mapToScope("ip_address", "10.0.0.5")?.kind === "host");
ok("Android app id → untestable", mapToScope("GOOGLE_PLAY_APP_ID", "com.example.app") === null);
ok("iOS → untestable", mapToScope("ios", "com.example.app") === null);
ok("source code → untestable", mapToScope("SOURCE_CODE", "github.com/x/y") === null);
ok("free-text OTHER that isn't a host → untestable", mapToScope("OTHER", "All employee laptops") === null);
ok("OTHER that is a url → url", mapToScope("other", "https://vpn.example.com")?.kind === "url");

// --- fit scoring ---
ok("all web → high", fitOf(4, 4).label === "high");
ok("half web → medium", fitOf(2, 4).label === "medium");
ok("mostly non-web → low", fitOf(1, 5).label === "low");
ok("no web → low even if total 0", fitOf(0, 0).label === "low");

// --- build: counts, dedup, truncation flag, scope blob ---
const b = build("Acme", "Acme Corp", "https://h1/acme", true, 5000,
  [{ type: "URL", id: "https://a.example.com" }, { type: "URL", id: "https://a.example.com" }, // dup
   { type: "WILDCARD", id: "example.com" }, { type: "GOOGLE_PLAY_APP_ID", id: "com.acme" }],
  ["https://oos.example.com"], "test only with your own account");
ok("build dedups identical assets", b.total_assets === 3);
ok("build counts web assets", b.web_assets === 2);
ok("build fit medium (2 of 3)", b.fit_label === "medium");
ok("build keeps bounty + payout", b.bounties === 1 && b.max_payout === 5000);
const bScope = JSON.parse(b.scope_json);
ok("build maps wildcard apex", bScope.inScope.some((a: any) => a.value === "*.example.com"));
ok("build keeps out-of-scope", bScope.outOfScope[0] === "https://oos.example.com");
ok("build keeps rules", bScope.rules.includes("your own account"));
ok("build marks untestable asset", bScope.inScope.some((a: any) => a.type === "GOOGLE_PLAY_APP_ID" && !a.kind));

// --- each platform normalizer against its real shape ---
const h1 = normHackerone({
  handle: "acme", name: "Acme", url: "https://hackerone.com/acme", offers_bounties: true,
  targets: { in_scope: [{ asset_type: "URL", asset_identifier: "https://acme.com", eligible_for_submission: true, instruction: "scope note" },
                        { asset_type: "APPLE_STORE_APP_ID", asset_identifier: "123", eligible_for_submission: true }],
             out_of_scope: [{ asset_identifier: "https://blog.acme.com" }] },
})!;
ok("h1 pid=handle", h1.pid === "acme");
ok("h1 web assets = 1 (url, not app)", h1.web_assets === 1);
ok("h1 rules carried", JSON.parse(h1.scope_json).rules.includes("scope note"));
ok("h1 skips ineligible", normHackerone({ handle: "x", name: "X", url: "", targets: { in_scope: [
  { asset_type: "URL", asset_identifier: "https://in.x", eligible_for_submission: true },
  { asset_type: "URL", asset_identifier: "https://out.x", eligible_for_submission: false }] } })!.total_assets === 1);

const bc = normBugcrowd({ name: "Beta", url: "https://bugcrowd.com/engagements/beta-xyz", max_payout: 7500,
  targets: { in_scope: [{ type: "api", target: "https://api.beta.com/" }], out_of_scope: [{ target: "https://www.beta.com/" }] } })!;
ok("bugcrowd pid from url slug", bc.pid === "beta-xyz");
ok("bugcrowd bounty from max_payout", bc.bounties === 1 && bc.max_payout === 7500);
ok("bugcrowd api → web asset", bc.web_assets === 1);

const it = normIntigriti({ handle: "gamma", id: "id1", name: "Gamma", url: "https://intigriti/gamma", status: "open",
  max_bounty: { value: 30000, currency: "USD" },
  targets: { in_scope: [{ type: "wildcard", endpoint: "*.gamma.com", description: "tier 1" }], out_of_scope: [{ endpoint: "legacy.gamma.com" }] } })!;
ok("intigriti wildcard mapped", JSON.parse(it.scope_json).inScope[0].kind === "wildcard");
ok("intigriti max bounty", it.max_payout === 30000);
ok("intigriti skips non-open", normIntigriti({ handle: "z", name: "Z", status: "suspended", targets: {} }) === null);

const yw = normYeswehack({ id: "delta", name: "Delta", public: true, disabled: false, max_bounty: 5000,
  targets: { in_scope: [{ target: "https://app.delta.com", type: "web-application" }], out_of_scope: [{ target: "other subdomains" }] } })!;
ok("yeswehack web-application → web asset", yw.web_assets === 1);
ok("yeswehack synthesizes url", yw.url === "https://yeswehack.com/programs/delta");
ok("yeswehack skips disabled", normYeswehack({ id: "x", name: "X", disabled: true, targets: {} }) === null);

// --- bad/empty input doesn't throw ---
ok("empty targets → empty scope", normHackerone({ handle: "e", name: "E", targets: {} })!.total_assets === 0);
ok("isPlatform", isPlatform("hackerone") && !isPlatform("nope"));
ok("four platforms", PLATFORM_LIST.length === 4);

// --- store round-trip ---
store.open();
store.replaceBBPrograms("hackerone", [h1, build("b2", "Second", "", false, null, [{ type: "URL", id: "https://s.io" }], [], "")]);
const meta = store.bbMeta().find((m) => m.platform === "hackerone")!;
ok("store meta count", meta.count === 2 && meta.fetched_at > 0);
const list = store.queryBBPrograms("hackerone", { q: "Acme" });
ok("store query filters by name", list.total === 1 && (list.rows[0] as any).pid === "acme");
const got = store.getBBProgram("hackerone", "acme") as any;
ok("store detail returns scope", got && got.inScope.length === 2 && got.web_assets === 1 && got.outOfScope.length === 1);
store.replaceBBPrograms("hackerone", [h1]); // replace shrinks the set
ok("store replace is wholesale", store.queryBBPrograms("hackerone", {}).total === 1);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
