import { defineConfig } from "vite";
import { resolve } from "node:path";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { agentsAssetVersion, agentsHostModule } from "./vite.agents.shared";

const MAX_GZIP_BYTES = 96 * 1024;

export default defineConfig({
  define: {
    "process.env.NODE_ENV": JSON.stringify("production"),
    __ADM_SPLUNK_BUILD__: "true",
    __ADM_AGENTS_ASSET_VERSION__: JSON.stringify(agentsAssetVersion()),
  },
  plugins: [
    {
      name: "agents-optional-asset-budget",
      enforce: "post",
      generateBundle(_options, bundle) {
        const js = bundle["pages/agents.js"];
        const css = bundle["agents.css"];
        if (!js || js.type !== "chunk" || !css || css.type !== "asset")
          throw new Error("Agents assets were not generated.");
        if (gzipSync(js.code, { level: 9 }).length > MAX_GZIP_BYTES)
          throw new Error(
            "Agents optional asset exceeds its 96 KiB gzip budget.",
          );
        this.emitFile({
          type: "asset",
          fileName: "agents-manifest.json",
          source:
            JSON.stringify({
              schemaVersion: 1,
              assetVersion: agentsAssetVersion(),
              javascriptSha256: createHash("sha256")
                .update(js.code)
                .digest("hex"),
              cssSha256: createHash("sha256").update(css.source).digest("hex"),
            }) + "\n",
        });
      },
    },
  ],
  build: {
    outDir: "splunk_app/splunk_adm/appserver/static",
    emptyOutDir: false,
    target: "es2022",
    sourcemap: false,
    lib: {
      entry: resolve("frontend/src/agents/agents-entry.ts"),
      name: "ApplicationAtlasAgents",
      formats: ["iife"],
      fileName: () => "pages/agents.js",
      cssFileName: "agents",
    },
    rolldownOptions: {
      external: (id) => agentsHostModule(id) !== undefined,
      output: {
        intro: "var define;",
        globals: (id) => `__AtlasAgentsHost.${agentsHostModule(id)}`,
      },
    },
  },
});
