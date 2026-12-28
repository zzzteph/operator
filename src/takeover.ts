/**
 * takeover — pure detection of subdomain takeover / dangling DNS from an HTTP response.
 *
 * A dangling host (a CNAME to a cloud service whose resource was deleted, or a bucket/app/page
 * that no longer exists) serves a recognisable claim/error page from the provider. Matching that
 * fingerprint is a high-signal, no-DNS-needed first pass: it works from the HTTP body operator
 * already fetches. A positive is a lead to confirm (the host is claimable), not an automatic win —
 * a 404 that merely mentions one of these services is not a takeover, so fingerprints are the
 * provider's specific "unclaimed resource" wording, kept tight.
 */
export interface TakeoverSig {
  service: string;
  // The provider's unclaimed-resource wording. Specific enough that an ordinary 404 won't match.
  fingerprint: RegExp;
}

export const TAKEOVER_FINGERPRINTS: TakeoverSig[] = [
  { service: "AWS S3", fingerprint: /The specified bucket does not exist|NoSuchBucket/i },
  { service: "GitHub Pages", fingerprint: /There isn't a GitHub Pages site here|For root URLs \(like http:\/\/example\.com\/\) you must provide an index/i },
  { service: "Heroku", fingerprint: /no-such-app\.herokucdn\.com|herokucdn\.com\/error-pages\/no-such-app|No such app/i },
  { service: "Fastly", fingerprint: /Fastly error: unknown domain/i },
  { service: "Shopify", fingerprint: /Sorry, this shop is currently unavailable/i },
  { service: "Zendesk", fingerprint: /Help Center Closed|this help center no longer exists/i },
  { service: "Surge.sh", fingerprint: /project not found\s*·?\s*surge|\bproject not found\b/i },
  { service: "Bitbucket", fingerprint: /Repository not found\s*·?\s*Bitbucket|The page you have requested does not exist/i },
  { service: "Pantheon", fingerprint: /The gods are wise, but do not know of the site which you seek/i },
  { service: "Tumblr", fingerprint: /Whatever you were looking for doesn't currently exist at this address/i },
  { service: "WordPress.com", fingerprint: /Do you want to register .*\.wordpress\.com/i },
  { service: "Acquia", fingerprint: /The site you are looking for could not be found|Web Site Not Found.*acquia/i },
  { service: "Netlify", fingerprint: /Not found - Request ID|Not Found - Netlify/i },
  { service: "Azure", fingerprint: /404 Web Site not found|This web app has been successfully created|Error 404 - Web app not found/i },
  { service: "Cargo Collective", fingerprint: /If you're moving your domain away from Cargo/i },
  { service: "Unbounce", fingerprint: /The requested URL was not found on this server\.?\s*unbounce|The requested URL \/ was not found/i },
  { service: "Help Scout", fingerprint: /No settings were found for this company/i },
  { service: "Ghost", fingerprint: /The thing you were looking for is no longer here, or never was/i },
  { service: "Readme.io", fingerprint: /Project doesnt exist\.\.\. yet!/i },
  { service: "Webflow", fingerprint: /The page you are looking for doesn't exist or has been moved.*webflow/i },
  { service: "Vercel", fingerprint: /The deployment could not be found|DEPLOYMENT_NOT_FOUND/i },
  { service: "Fly.io", fingerprint: /404 page not found.*fly|Could not find App/i },
];

export type TakeoverVerdict = { takeover: boolean; service?: string; reason: string };

/**
 * Judge a host's HTTP response for a takeover fingerprint. Body-only (no DNS), so it runs from a
 * single GET. A match is a strong lead: the service is serving its "resource does not exist" page
 * on a host still pointed at it. status is advisory — many dangling hosts answer 404/200/301.
 */
export function looksLikeTakeover(status: number | null, body: string): TakeoverVerdict {
  const b = (body || "").slice(0, 40000);
  for (const s of TAKEOVER_FINGERPRINTS) {
    if (s.fingerprint.test(b)) {
      return { takeover: true, service: s.service, reason: `response matches the ${s.service} unclaimed-resource page` };
    }
  }
  return { takeover: false, reason: "no known unclaimed-service fingerprint in the response" };
}
