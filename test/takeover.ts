/**
 * test/takeover — pure subdomain-takeover fingerprint judging. Run:
 *   OPERATOR_DB=/tmp/x/takeover.db bun run test/takeover.ts
 */
import { looksLikeTakeover, TAKEOVER_FINGERPRINTS } from "../src/takeover.ts";

let pass = 0, fail = 0;
const ok = (name: string, cond: boolean) => { if (cond) pass++; else { fail++; console.error("FAIL:", name); } };

// positives — the provider's unclaimed-resource wording
ok("S3 NoSuchBucket is a takeover", looksLikeTakeover(404, "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>").takeover);
ok("S3 verdict names the service", looksLikeTakeover(404, "The specified bucket does not exist").service === "AWS S3");
ok("GitHub Pages is a takeover", looksLikeTakeover(404, "<p>There isn't a GitHub Pages site here.</p>").takeover);
ok("Heroku no-such-app is a takeover", looksLikeTakeover(404, "<title>No such app</title> herokucdn.com/error-pages/no-such-app.html").takeover);
ok("Fastly unknown domain is a takeover", looksLikeTakeover(500, "Fastly error: unknown domain example.com").takeover);
ok("Azure web app not found is a takeover", looksLikeTakeover(404, "404 Web Site not found.").takeover);
ok("Shopify unavailable is a takeover", looksLikeTakeover(404, "Sorry, this shop is currently unavailable.").takeover);
ok("Netlify not-found is a takeover", looksLikeTakeover(404, "Not Found - Request ID: 01ABC").takeover);
ok("Vercel deployment-not-found is a takeover", looksLikeTakeover(404, "The deployment could not be found. DEPLOYMENT_NOT_FOUND").takeover);

// negatives — ordinary pages must NOT trip it
ok("a normal 200 homepage is not a takeover", !looksLikeTakeover(200, "<html><body><h1>Welcome to Acme</h1></body></html>").takeover);
ok("a plain 404 is not a takeover", !looksLikeTakeover(404, "<html><title>404 Not Found</title><body>Page not found</body></html>").takeover);
ok("merely mentioning S3 in content is not a takeover", !looksLikeTakeover(200, "We store uploads in an AWS S3 bucket for your account.").takeover);
ok("empty body is not a takeover", !looksLikeTakeover(null, "").takeover);
ok("negative verdict explains itself", looksLikeTakeover(200, "hello").reason.includes("no known"));

// sanity on the table
ok("fingerprint table is non-trivial", TAKEOVER_FINGERPRINTS.length >= 15);
ok("every entry has a service + regex", TAKEOVER_FINGERPRINTS.every((s) => !!s.service && s.fingerprint instanceof RegExp));

console.log(`takeover: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
