import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repoRoot = path.resolve(pkgRoot, "../..");

function resolveEsbuild() {
  const pnpmDir = path.join(repoRoot, "node_modules/.pnpm");
  const entry = fs
    .readdirSync(pnpmDir)
    .find((name) => name.startsWith("esbuild@"));
  if (!entry) {
    throw new Error("Could not locate esbuild inside node_modules/.pnpm");
  }
  return require(path.join(pnpmDir, entry, "node_modules/esbuild"));
}

const esbuild = resolveEsbuild();
const distDir = path.join(pkgRoot, "dist");
fs.rmSync(distDir, { recursive: true, force: true });

const outfile = path.join(distDir, "index.js");
await esbuild.build({
  entryPoints: [path.join(pkgRoot, "src/index.ts")],
  outfile,
  bundle: true,
  platform: "node",
  target: "node20",
  format: "esm",
  sourcemap: false,
  treeShaking: true,
  external: ["@agentregistrar/wag", "@modelcontextprotocol/sdk", "yaml", "zod"],
  alias: {
    "@agentregistrar/broker-core": path.join(repoRoot, "packages/broker-core/src"),
    "@agentregistrar/shared": path.join(repoRoot, "packages/shared/src"),
  },
});

fs.chmodSync(outfile, 0o755);
console.log("Built @agentregistrar/cli -> dist/index.js");
