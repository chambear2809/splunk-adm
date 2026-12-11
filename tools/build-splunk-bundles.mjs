#!/usr/bin/env node
/**
 * Build atlas.js first (vite.splunk.config.ts sets emptyOutDir: true), then
 * build optional Splunk IIFE bundles in bounded parallel batches.
 */
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BATCH_SIZE = 4;

const OPTIONAL_CONFIGS = [
  "vite.thousandeyes.config.ts",
  "vite.journeys.config.ts",
  "vite.impact.config.ts",
  "vite.multicast.config.ts",
  "vite.agents.config.ts",
  "vite.protocols-core.config.ts",
  "vite.history.config.ts",
  "vite.migration.config.ts",
  "vite.segmentation.config.ts",
  "vite.incident.config.ts",
  "vite.ecosystem.config.ts",
  "vite.admin.config.ts",
  "vite.o11y.config.ts",
  "vite.endpoints.config.ts",
];

function run(command, args) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, {
      cwd: root,
      stdio: "inherit",
      shell: false,
    });
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) resolvePromise();
      else
        reject(
          new Error(`${command} ${args.join(" ")} exited with code ${code}`),
        );
    });
  });
}

function viteConfig(config) {
  return run("npx", ["vite", "build", "--config", config]);
}

async function runBatches(configs) {
  for (let offset = 0; offset < configs.length; offset += BATCH_SIZE) {
    const batch = configs.slice(offset, offset + BATCH_SIZE);
    await Promise.all(batch.map((config) => viteConfig(config)));
  }
}

await viteConfig("vite.splunk.config.ts");
await runBatches(OPTIONAL_CONFIGS);
await run("node", ["tools/build-protocol-lenses.mjs"]);
