import { readFileSync } from "node:fs";
import { defineConfig } from "vite";

export default defineConfig({
  // The preview routes are served by middleware, and the lifecycle harness has
  // its own React entry. Scan them all before serving concurrent browser tests
  // so a later route cannot invalidate dependency URLs or reload active pages.
  optimizeDeps: {
    entries: [
      "frontend/src/main.tsx",
      "tests/browser/harness.tsx",
      "tests/browser/map-lifecycle-harness.tsx",
      "tests/browser/dns-evidence-harness.tsx",
      "tests/browser/o11y-health-harness.tsx",
      "tests/browser/o11y-detector-events-harness.tsx",
      "tests/browser/map-service-health-harness.tsx",
      "tests/browser/map-dns-inspection-harness.tsx",
      "tests/browser/inspector-interfaces-harness.tsx",
      "tests/browser/trace-gaps-harness.tsx",
      "tests/browser/investigation-harness.tsx",
      "tests/browser/cases-harness.tsx",
      "tests/browser/journeys-harness.tsx",
      "tests/browser/history-loader-harness.tsx",
      "tests/browser/planning-harness.tsx",
      "tests/browser/ownership-integration-harness.tsx",
      "tests/browser/thousandeyes-harness.tsx",
      "tests/browser/source-replay-harness.tsx",
      "tests/browser/protocols-harness.tsx",
    ],
  },
  plugins: [
    {
      name: "atlas-preview-host",
      configureServer(server) {
        const html = readFileSync(
          new URL("../../frontend/index.html", import.meta.url),
          "utf8",
        ).replace("/src/main.tsx", "/frontend/src/main.tsx");
        server.middlewares.use((request, response, next) => {
          const path = new URL(request.url ?? "/", "http://local").pathname;
          if (
            ![
              "/applications",
              "/endpoints",
              "/multicast",
              "/protocols",
              "/agents",
              "/map",
              "/data_health",
              "/setup",
              "/help",
              "/device",
              "/impact",
              "/explore",
              "/admin",
              "/cases",
              "/migration",
            ].includes(path)
          )
            return next();
          response.setHeader("Content-Type", "text/html");
          void server
            .transformIndexHtml(request.url ?? path, html)
            .then((transformed) => response.end(transformed))
            .catch(next);
        });
      },
    },
  ],
  root: ".",
  cacheDir: "node_modules/.vite-browser",
  define: {
    __ADM_SPLUNK_BUILD__: "false",
    __ADM_JOURNEYS_ASSET_VERSION__: JSON.stringify("development"),
    __ADM_PROTOCOLS_CORE_ASSET_VERSION__: JSON.stringify("development"),
    __ADM_HISTORY_ASSET_VERSION__: JSON.stringify(
      JSON.parse(
        readFileSync(
          "splunk_app/splunk_adm/appserver/static/history-manifest.json",
          "utf8",
        ),
      ).assetVersion ?? "development",
    ),
  },
  resolve: { preserveSymlinks: true },
});
