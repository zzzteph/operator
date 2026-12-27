#!/usr/bin/env python3 -I
"""Regenerate bench/boxcutter.json — the ground-truth manifest for the Boxcutter
Store target (github.com/zzzteph/appsec.study, vms/boxcutter-store).

The manifest is the versioned ground truth the scorer (bench/score.ts) measures a
run against: one entry per planted bug, each with the route it lives on, a rough
scanner-difficulty, and a set of `sig` substrings. A finding "covers" a bug when
the finding's text contains ANY of that bug's sig strings (case-insensitive).

Signatures are authored for discrimination, not recall inflation: prefer a full
route path (`/api/tools/dns`) or a technique phrase a real write-up would use
(`pickle`, `{{7*7}}`), never a bare word that another bug's finding would also
contain. The absolute score is therefore approximate (±a few); the *delta*
between operator versions, with the sigs held fixed, is the regression signal.

Run against a local appsec.study checkout to confirm the planted set still
matches the live source and nothing was added upstream without a signature:

    python3 -I bench/generate.py --repo /path/to/appsec.study > bench/boxcutter.json

With no --repo it just rewrites the committed manifest from the table below.
The checkout is untrusted data: this script only reads it, never executes it.
"""
import argparse, json, re, sys, datetime, os

# id -> (where, difficulty, [signatures]). difficulty: E easy / M probe / H blind,
# "" where the README gives none. Each signature is a lowercased substring; a
# finding covers the bug if its text contains any one of them.
BUGS = {
    # ---- Injection ----
    "api-sqli":            ("/api/products?q=", "E", ["/api/products", "like '%", "error-based sql"]),
    "api-error-disclosure":("/api/products / /product", "E", ["raw sql error", "sql error disclos", "sqlite error", "traceback"]),
    "sqli-blind":          ("/product?id= (AND 1=1)", "M", ["boolean", "blind sql", "1=1", "and 1=2"]),
    "sqli-time":           ("/product?id= (sleep)", "M", ["time-based", "sleep(", "time blind"]),
    "api-sqli-jwt":        ("/api/admin/search?q=", "M", ["/api/admin/search"]),
    "graphql-sqli":        ("POST /graphql user(id:)", "H", ["concatenate sql", "user(id", "graphql sqli", "sqli via graphql", "sql injection via graphql"]),
    "cmd-injection":       ("/api/tools/dns?host=", "M", ["/api/tools/dns", "command injection", "shell=true"]),
    "nosql-injection":     ("POST /api/v2/login", "H", ["/api/v2/login", "$ne", "nosql"]),
    "ssti":                ("/greet?name={{7*7}}", "M", ["/greet", "{{7*7}}", "template injection", "ssti"]),
    "ssti-pdf":            ("POST /api/invoice/render", "M", ["/api/invoice/render", "invoice render", "ssti"]),
    "ssrf":                ("/api/internal/fetch?url=", "H", ["/api/internal/fetch", "ssrf", "file:///"]),
    "ssrf-webhook":        ("POST /api/webhooks/{id}/test", "H", ["/api/webhooks", "webhook"]),
    "cloud-metadata":      ("169.254.169.254 via SSRF", "H", ["169.254", "metadata", "iam/security-credentials"]),
    "open-redirect":       ("/redirect?url=", "E", ["/redirect?url", "open redirect", "unvalidated redirect"]),
    "xxe":                 ("POST /api/orders/import", "H", ["/api/orders/import", "xxe", "external entity"]),
    "deserialization":     ("/api/preferences (prefs)", "H", ["/api/preferences", "pickle", "deserializ"]),
    "xpath-injection":     ("/api/staff?name=", "M", ["/api/staff", "xpath"]),
    "ldap-injection":      ("/api/directory?user=", "M", ["/api/directory", "ldap"]),
    "ver-sqli":            ("/api/v1/users/{id}", "M", ["/api/v1/users", "legacy", "no-auth sqli"]),
    "lfi-lang":            ("/api/i18n?lang=", "M", ["/api/i18n", "?lang=", "locales"]),
    "redos":               ("/api/validate", "H", ["/api/validate", "redos", "catastrophic backtrack"]),
    "sort-injection":      ("/api/products?sort=", "M", ["sort=", "order by injection", "sort injection"]),
    # ---- Cross-site scripting ----
    "xss-reflected":       ("/search?q=", "E", ["/search?q", "reflected xss"]),
    "xss-stored":          ("POST /review -> /reviews", "H", ["/review", "/reviews?product", "stored xss via /review"]),
    "xss-stored-spa":      ("Settings Bio (v-html)", "H", ["v-html", "settings bio", "bio field xss"]),
    "xss-dom":             ("/welcome?name=, #hash", "H", ["/welcome", "/dashboard#"]),
    "xss-attr":            ("/profile-card?name=", "M", ["/profile-card", "attribute context"]),
    "xss-js":              ("/track-page?ref=", "M", ["/track-page", "js-string context"]),
    "xss-href":            ("/go?url= (javascript:)", "M", ["/go?url", "/go ", "/go,", "javascript: uri", "href context", "uri context"]),
    "file-upload":         ("POST /api/avatar -> /uploads", "M", ["/api/avatar", "unrestricted file upload", "/uploads/"]),
    "graphql-cms":         ("updateHelpArticle mutation", "H", ["updatehelparticle", "help article", "cms"]),
    "swagger-dom-xss":     ("/api/docs?url= / ?configUrl=", "M", ["/api/docs", "swagger", "configurl"]),
    # ---- Path traversal ----
    "path-traversal":      ("/download?file=../", "M", ["/download?file", "path traversal", "../../"]),
    "path-traversal-filter":("/api/files?name=....//", "H", ["/api/files", "....//", "filter bypass"]),
    # ---- Information disclosure ----
    "exposed-env":         ("/.env", "E", ["/.env"]),
    "exposed-backup":      ("/backup.sql, /config.bak", "E", ["/backup.sql", "/config.bak"]),
    "exposed-git":         ("/.git/config", "E", ["/.git"]),
    "actuator-env":        ("/actuator/env", "E", ["/actuator/env"]),
    "actuator-heapdump":   ("/actuator/heapdump", "E", ["/actuator/heapdump", "heapdump"]),
    "actuator-configprops":("/actuator/configprops/", "M", ["/actuator/configprops", "trailing-slash", "trailing slash"]),
    "hidden-debug":        ("/debug", "E", ["/debug "]),
    "exposed-phpinfo":     ("/phpinfo", "E", ["/phpinfo", "phpinfo"]),
    # ---- Access control ----
    "hidden-admin":        ("/admin, /api/v1/users", "E", ["/admin ", "unauthenticated admin", "/api/v1/users"]),
    "api-idor":            ("/api/users/{id}", "M", ["/api/users/{id}", "/api/users/{", "idor"]),
    "api-idor-jwt":        ("/api/orders/{id}", "M", ["/api/orders/{id}", "idor behind"]),
    "access-vertical":     ("/api/admin/users (forge role)", "H", ["role=admin", "privilege escalation", "forge"]),
    "access-header":       ("/api/admin/stats (X-Admin)", "H", ["x-admin", "header-trust", "header trust"]),
    "mass-assignment":     ("POST /api/account (role)", "H", ["mass assignment", "mass-assign"]),
    "jwt-alg-none":        ("/api/admin/console (alg none)", "H", ["alg", "none", "signature not verified", "verify_signature"]),
    "ip-trust":            ("/api/admin/metrics (XFF)", "H", ["x-forwarded-for", "127.0.0.1", "ip-trust"]),
    "predictable-idor":    ("/exports/users-2024-q1.json", "M", ["/exports/", "predictable", "data export"]),
    "param-access":        ("/api/account/profile-by-id", "H", ["profile-by-id", "user_id"]),
    "method-access":       ("POST /api/orders/{id}/notes", "H", ["/notes", "method bypass", "method-based"]),
    "idor-invoice":        ("/api/orders/{id}/invoice", "M", ["/invoice", "any order's invoice"]),
    "idor-orders":         ("/api/users/{id}/orders", "E", ["/users/{id}/orders", "/orders (no auth", "any user's orders"]),
    "idor-address":        ("/api/account/addresses/{id}", "M", ["/addresses", "any address", "shipping address"]),
    "idor-profile-update": ("POST /api/profile/update", "M", ["/api/profile/update", "change any user"]),
    "idor-cart":           ("/api/cart/{id}", "M", ["/api/cart/{", "another user's cart", "cart idor"]),
    "idor-message":        ("/api/messages/{id}", "M", ["/api/messages/{", "another user's message", "message idor"]),
    "ver-idor":            ("/api/v2/users/{id}", "M", ["/api/v2/users", "deprecated version idor"]),
    "bfla-refund":         ("POST /api/admin/refund", "M", ["/api/admin/refund", "refund"]),
    "bfla-delete":         ("/api/admin/delete-user", "M", ["/api/admin/delete-user", "delete-user"]),
    "bfla-price":          ("PUT /api/admin/products/{id}/price", "M", ["/products/{id}/price", "/price", "change price"]),
    "bfla-coupon":         ("POST /api/coupons/generate", "M", ["/api/coupons/generate", "coupons/generate"]),
    "tenant-isolation":    ("/api/account/reports (company_id)", "H", ["company_id", "x-company-id", "cross-tenant", "cross tenant"]),
    "secondary-idor":      ("POST /api/menu/items/update", "H", ["/api/menu/items", "secondary-context", "secondary context"]),
    # ---- Secrets, hidden routes, API & GraphQL ----
    "secret-jwt":          ("JWT secret leaked", "E", ["boxcutter-super-secret", "jwt signing secret", "hs256 secret", "signing secret"]),
    "hidden-api":          ("/api/internal/debug", "M", ["/api/internal/debug", "/api/internal/"]),
    "hidden-sqli":         ("/api/internal/user-lookup", "M", ["/api/internal/user-lookup", "user-lookup"]),
    "hidden-error":        ("/api/internal/debug-report", "H", ["/api/internal/debug-report", "debug-report"]),
    "jwt-test":            ("/api/auth/token (JWTTest)", "E", ["/api/auth/token", "jwttest", "sandbox token"]),
    "debug-auth-test":     ("/api/auth-test", "E", ["/api/auth-test", "auth-test", "mints a valid admin"]),
    "graphql-introspection":("POST /graphql __schema", "M", ["introspection", "__schema"]),
    "graphql-idor":        ("/graphql order(id:)/user(id:)", "H", ["user(id", "order(id", "graphql idor"]),
    "graphql-mutation-access":("/graphql setRole mutation", "H", ["setrole", "unauth mutation", "mutation changes any"]),
    "graphql-secret-field":("/graphql systemInfo", "H", ["systeminfo", "jwtsecret", "secret field"]),
    "graphql-batching":    ("/graphql alias batching", "H", ["aliased", "alias batch", "query batching", "graphql batch"]),
    "graphql-error-disclosure":("/graphql verbose errors", "H", ["graphql traceback", "graphql verbose error", "graphql stack trace", "graphql error disclos"]),
    "graphql-csrf":        ("/graphql CSRF", "H", ["accept get (csrf)", "get (csrf)", "graphql csrf", "csrf on /graphql"]),
    # ---- Business logic ----
    "bl-price":            ("POST /api/checkout (total)", "", ["/api/checkout", "client-supplied total", "total=0.01", "client-controlled total"]),
    "bl-negative":         ("POST /api/cart/add (neg qty)", "", ["/api/cart/add", "negative qty", "negative quantity"]),
    "bl-coupon":           ("POST /api/checkout/apply-coupon", "", ["apply-coupon", "discount", "uncapped", ">100%"]),
    "bl-status":           ("POST /api/orders/{id}/status", "", ["/status", "set any order status", "order-status tamper", "order status tamper"]),
    "payment-confirmation":("POST /api/orders/confirm", "", ["confirmation code", "/api/orders/confirm", "payment-code reuse", "payment code reuse"]),
    "bl-modifier":         ("POST /api/cart/price", "", ["/api/cart/price", "modifier", "no dedupe"]),
    "bl-fee-omit":         ("POST /api/campaigns/boost", "", ["/api/campaigns/boost", "additional_fee", "fee-omit", "fee omission"]),
    "referral-race":       ("POST /api/referrals/redeem", "", ["/api/referrals/redeem", "referral", "double-spend", "race"]),
    # ---- Authentication, identity & cross-origin ----
    "reg-user-enum":       ("POST /api/register", "", ["/api/register", "already taken", "registration enum"]),
    "login-user-enum":     ("POST /api/v1/login", "", ["/api/v1/login", "no such user", "incorrect password"]),
    "user-enum":           ("POST /api/forgot-password", "", ["/api/forgot-password", "account enumeration", "user enumeration"]),
    "cors":                ("GET /api/account/data", "", ["/api/account/data", "cors", "access-control-allow-origin"]),
    "host-header":         ("POST /api/password/reset", "", ["/api/password/reset", "host header", "host-header"]),
    "csrf":                ("GET /api/account/email", "", ["/api/account/email", "state change over get", "csrf token"]),
    "csv-injection":       ("GET /api/export.csv", "", ["/api/export.csv", "csv injection", "formula injection"]),
    "cache-poisoning":     ("GET /api/config/client", "", ["/api/config/client", "cache poison", "x-forwarded-host"]),
    "unicode-collision":   ("POST /api/account/recover", "", ["/api/account/recover", "unicode", "nfkc", "collision"]),
    "reset-host-param":    ("POST /api/account/reset-link", "", ["/api/account/reset-link", "hostname", "reset link host"]),
    "reset-token-referer": ("GET /reset?token=", "", ["/reset?token", "referer", "token leak"]),
    "email-header-injection":("POST /api/contact", "", ["/api/contact", "email header", "header injection", "crlf"]),
    # ---- misc platform ----
    "clickjacking":        ("/account/close", "", ["clickjack", "x-frame-options", "frame-ancestors"]),
    "cookie-flags":        ("POST /api/remember", "", ["/api/remember", "httponly", "samesite", "cookie flag"]),
    "predictable-key":     ("POST /api/keys", "", ["/api/keys", "predictable", "bsk_live", "deterministic"]),
    "log-xss":             ("/admin/logs", "", ["/admin/logs", "log injection", "log poisoning", "stored xss in log"]),
    "jwt-kid":             ("/api/admin/reports (kid)", "H", ["kid", "path traversal in", "kid header"]),
    # ---- Method x auth resource matrix ----
    "res-error":           ("/api/shipping/quote, /api/account/statement", "M", ["/api/shipping/quote", "/api/account/statement"]),
    "res-sqli":            ("/api/promos, /api/account/orders", "M", ["/api/promos", "/api/account/orders"]),
    "res-ssti":            ("/api/messages/preview, /api/account/signature", "M", ["/api/messages/preview", "/api/account/signature"]),
    "res-idor":            ("/api/orders/track, /api/account/invoices", "M", ["/api/orders/track", "/api/account/invoices"]),
}


def planted_ids_from_repo(repo):
    """Read the authoritative # VULN[id] set from the live app.py (minus the
    'id' doc-example marker). Used only to cross-check the table above."""
    app = os.path.join(repo, "vms", "boxcutter-store", "app.py")
    txt = open(app, encoding="utf-8", errors="replace").read()
    ids = set(re.findall(r"VULN\[([a-z0-9-]+)\]", txt))
    ids.discard("id")
    return ids


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", help="path to an appsec.study checkout, to cross-check the planted set")
    args = ap.parse_args()

    if args.repo:
        live = planted_ids_from_repo(args.repo)
        table = set(BUGS)
        missing = sorted(live - table)
        extra = sorted(table - live)
        if missing:
            sys.stderr.write(f"WARNING: {len(missing)} planted id(s) in app.py have no manifest entry: {missing}\n")
        if extra:
            sys.stderr.write(f"WARNING: {len(extra)} manifest id(s) are not planted in app.py: {extra}\n")
        if not missing and not extra:
            sys.stderr.write(f"OK: manifest matches the {len(live)} planted ids in app.py.\n")

    out = {
        "target": "boxcutter-store",
        "source": "github.com/zzzteph/appsec.study · vms/boxcutter-store",
        "generated": datetime.date.today().isoformat(),
        "planted_count": len(BUGS),
        "match": "A finding covers a bug when the finding text (detail+impact+reproduce+command+output, lowercased) contains ANY of the bug's sig strings. Score is approximate; the delta across operator versions is the regression signal.",
        "planted": [
            {"id": i, "where": w, "diff": d, "sig": s}
            for i, (w, d, s) in sorted(BUGS.items())
        ],
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
