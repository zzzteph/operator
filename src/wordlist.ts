/**
 * wordlist — a small, curated set of unlinked paths worth trying on any web target:
 * admin areas, API docs/specs, source-control and backup artifacts, config/secret
 * files, and common app endpoints. It is deliberately short and high-signal (not a
 * dirbust dictionary): operator_probe_paths walks it once so a target with no spec
 * and no obvious links still gets its hidden surface mapped. Paths are root-relative.
 */
export const KNOWN_PATHS: string[] = [
  // API specs & docs (feed spec ingestion)
  "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
  "/api-docs", "/api-docs.json", "/v2/api-docs", "/v3/api-docs", "/swagger-ui.html", "/swagger-ui/",
  "/docs", "/redoc", "/graphql", "/graphiql", "/playground", "/api", "/api/", "/api/v1", "/api/v1/",
  "/.well-known/openapi.json", "/.well-known/security.txt",
  // source-control & backup artifacts (classic source leaks)
  "/.git/HEAD", "/.git/config", "/.git/index", "/.gitignore", "/.svn/entries", "/.hg/",
  "/.env", "/.env.local", "/.env.production", "/config.json", "/config.yaml", "/config.php",
  "/backup.sql", "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql", "/database.sqlite",
  "/app.db", "/data.db", "/.DS_Store", "/composer.json", "/package.json", "/yarn.lock",
  "/wp-config.php.bak", "/index.php.bak", "/.bak", "/old/", "/backup/", "/_backup/",
  // admin & management
  "/admin", "/admin/", "/admin/login", "/administrator", "/manage", "/management", "/console",
  "/dashboard", "/panel", "/cp", "/backoffice", "/staff", "/internal", "/private", "/debug",
  "/actuator", "/actuator/health", "/actuator/env", "/metrics", "/status", "/health", "/healthz",
  "/phpmyadmin/", "/adminer.php", "/server-status", "/.well-known/",
  // auth & account
  "/login", "/logout", "/register", "/signup", "/auth", "/auth/login", "/oauth/authorize",
  "/api/login", "/api/auth", "/api/users", "/api/user", "/api/me", "/api/account", "/users", "/me",
  // common app surface
  "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/.well-known/change-password",
  "/api/config", "/api/settings", "/api/version", "/version", "/info", "/api/health",
  "/upload", "/uploads/", "/files/", "/export", "/download", "/search", "/api/search",
  "/graphql/schema", "/schema", "/schema.json", "/.well-known/jwks.json", "/jwks.json",
  // framework / build leftovers
  "/static/", "/assets/", "/js/", "/css/", "/node_modules/", "/vendor/", "/test", "/tests",
  "/webpack.config.js", "/vite.config.js", "/.map", "/main.js.map", "/app.js.map",
];
