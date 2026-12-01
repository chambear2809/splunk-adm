import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";

const host = {
  "frontend/src/data/deploymentHealth": "deploymentHealth",
  "frontend/src/data/evidence": "evidence",
  "frontend/src/data/searchClient": "searchClient",
  "frontend/src/app/urlState": "urlState",
} as const;

function collect(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = `${dir}/${entry.name}`;
    if (entry.isDirectory()) return collect(path);
    if (/\.(tsx?|css)$/.test(entry.name) && !entry.name.includes(".test."))
      return [path];
    return [];
  });
}

export function agentsAssetVersion() {
  const hash = createHash("sha256");
  const files = [
    "package-lock.json",
    "vite.agents.config.ts",
    "vite.agents.shared.ts",
    ...collect("frontend/src/agents"),
    ...Object.keys(host).map((path) => `${path}.ts`),
  ];
  for (const file of files.sort())
    hash.update(file).update(readFileSync(resolve(file)));
  return hash.digest("hex").slice(0, 24);
}

const modules = new Map([
  ["react", "react"],
  ["react/jsx-runtime", "jsxRuntime"],
  ...Object.entries(host).map(([path, name]): [string, string] => [
    resolve(path),
    name,
  ]),
]);

export const agentsHostModule = (id: string) =>
  modules.get(id.replace(/\.tsx?$/, ""));
