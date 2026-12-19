import { rmSync, mkdirSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const bundleDir = path.join(rootDir, "io.paymos.monitor.sdPlugin");
const binDir = path.join(bundleDir, "bin");
const outFile = path.join(binDir, "plugin.js");

mkdirSync(binDir, { recursive: true });

// Remove any stale source maps so .sdPlugin ships zero .map artifacts.
for (const stale of [`${outFile}.map`, path.join(binDir, "plugin.mjs.map")]) {
  if (existsSync(stale)) {
    rmSync(stale, { force: true });
  }
}

await build({
  entryPoints: [path.join(rootDir, "src", "plugin.ts")],
  outfile: outFile,
  bundle: true,
  platform: "node",
  target: "node20",
  format: "esm",
  sourcemap: false,
  minify: false,
  keepNames: true,
  legalComments: "none",
  banner: {
    js: 'import { createRequire as __paymosCreateRequire } from "node:module"; const require = __paymosCreateRequire(import.meta.url);',
  },
  logLevel: "info",
});

console.log(`Built self-contained Stream Deck bundle: ${path.relative(rootDir, outFile)}`);
