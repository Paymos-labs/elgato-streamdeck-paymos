import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { builtinModules } from "node:module";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const bundleDir = path.join(rootDir, "io.paymos.monitor.sdPlugin");

const errors = [];

function fail(msg) {
  errors.push(msg);
}

function readPngDimensions(filePath) {
  const buf = readFileSync(filePath);
  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (buf.length < 24 || !buf.subarray(0, 8).equals(pngSig)) {
    fail(`Invalid PNG header: ${path.relative(rootDir, filePath)}`);
    return null;
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  return { width, height };
}

function checkImageSet(relBase, expected1x, expected2x, requireSvg = true) {
  const png1x = path.join(bundleDir, `${relBase}.png`);
  const png2x = path.join(bundleDir, `${relBase}@2x.png`);
  const svg = path.join(bundleDir, `${relBase}.svg`);

  if (!existsSync(png1x)) {
    fail(`Missing 1x PNG: ${relBase}.png`);
  } else {
    const dim = readPngDimensions(png1x);
    if (dim && (dim.width !== expected1x[0] || dim.height !== expected1x[1])) {
      fail(
        `Unexpected 1x PNG dimensions for ${relBase}.png: got ${dim.width}x${dim.height}, expected ${expected1x[0]}x${expected1x[1]}`,
      );
    }
  }

  if (!existsSync(png2x)) {
    fail(`Missing @2x PNG: ${relBase}@2x.png`);
  } else {
    const dim = readPngDimensions(png2x);
    if (dim && (dim.width !== expected2x[0] || dim.height !== expected2x[1])) {
      fail(
        `Unexpected @2x PNG dimensions for ${relBase}@2x.png: got ${dim.width}x${dim.height}, expected ${expected2x[0]}x${expected2x[1]}`,
      );
    }
  }

  if (requireSvg && !existsSync(svg)) {
    fail(`Missing SVG vector icon: ${relBase}.svg`);
  }
}

function walkFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (st.isFile()) {
      out.push(full);
    }
  }
  return out;
}

const manifestPath = path.join(bundleDir, "manifest.json");
if (!existsSync(manifestPath)) {
  fail("Missing io.paymos.monitor.sdPlugin/manifest.json");
} else {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  if (manifest.SDKVersion !== 3) fail(`Expected SDKVersion 3, got ${manifest.SDKVersion}`);
  if (manifest.Nodejs?.Version !== "24") fail(`Expected Nodejs.Version "24", got ${manifest.Nodejs?.Version}`);
  if (manifest.Software?.MinimumVersion !== "7.1") {
    fail(`Expected Software.MinimumVersion "7.1", got ${manifest.Software?.MinimumVersion}`);
  }
  if (manifest.UUID !== "io.paymos.monitor") fail(`Unexpected UUID: ${manifest.UUID}`);
  if (manifest.Author !== "Paymos Labs") fail(`Unexpected Author: ${manifest.Author}`);
  if (manifest.Category !== "Paymos") fail(`Unexpected Category: ${manifest.Category}`);
  if (manifest.URL !== "https://paymos.io/docs/overview") fail(`Unexpected URL: ${manifest.URL}`);
  if (manifest.CodePath !== "bin/plugin.js") fail(`Unexpected CodePath: ${manifest.CodePath}`);
  if (!/^(0|[1-9]\d*)(\.(0|[1-9]\d*)){3}$/.test(String(manifest.Version))) {
    fail(`Invalid Elgato 4-part Version: ${manifest.Version}`);
  }

  const macOs = manifest.OS?.find((o) => o.Platform === "mac");
  const winOs = manifest.OS?.find((o) => o.Platform === "windows");
  if (!macOs || Number(macOs.MinimumVersion) < 12) fail("macOS MinimumVersion must be >= 12");
  if (!winOs || Number(winOs.MinimumVersion) < 10) fail("Windows MinimumVersion must be >= 10");

  checkImageSet(manifest.Icon, [256, 256], [512, 512], true);
  checkImageSet(manifest.CategoryIcon, [28, 28], [56, 56], true);

  const expectedUuids = [
    "io.paymos.monitor.server-time",
    "io.paymos.monitor.balance",
    "io.paymos.monitor.sandbox-invoice",
  ];
  const actualUuids = (manifest.Actions ?? []).map((a) => a.UUID);
  for (const uuid of expectedUuids) {
    if (!actualUuids.includes(uuid)) fail(`Missing action UUID in manifest: ${uuid}`);
  }

  for (const act of manifest.Actions ?? []) {
    checkImageSet(act.Icon, [20, 20], [40, 40], true);
    for (const st of act.States ?? []) {
      checkImageSet(st.Image, [72, 72], [144, 144], true);
    }
    const piPath = path.join(bundleDir, act.PropertyInspectorPath);
    if (!existsSync(piPath)) {
      fail(`Missing PropertyInspectorPath: ${act.PropertyInspectorPath}`);
    } else {
      const html = readFileSync(piPath, "utf8");
      if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
        fail(`Inline <script> detected in ${act.PropertyInspectorPath}`);
      }
      if (/\son[a-z]+\s*=/i.test(html)) {
        fail(`Inline event handler detected in ${act.PropertyInspectorPath}`);
      }
      if (/innerHTML|outerHTML|insertAdjacentHTML|document\.write/i.test(html)) {
        fail(`Unsafe DOM HTML sink detected in ${act.PropertyInspectorPath}`);
      }
    }
  }
}

// Check marketplace listing thumbnails (288x288 / 512x512).
for (const [rel, dims] of [
  ["assets/marketplace-icon-288.png", [288, 288]],
  ["assets/marketplace-icon-512.png", [512, 512]],
]) {
  const p = path.join(rootDir, rel);
  if (!existsSync(p)) {
    fail(`Missing marketplace listing icon: ${rel}`);
  } else {
    const dim = readPngDimensions(p);
    if (dim && (dim.width !== dims[0] || dim.height !== dims[1])) {
      fail(`Unexpected dimensions for ${rel}: got ${dim.width}x${dim.height}, expected ${dims[0]}x${dims[1]}`);
    }
  }
}

// Verify compiled plugin bundle and Property Inspector script syntax.
const compiledJs = path.join(bundleDir, "bin", "plugin.js");
const inspectorJs = path.join(bundleDir, "ui", "inspector.js");
if (!existsSync(inspectorJs)) {
  fail("Missing Property Inspector script: io.paymos.monitor.sdPlugin/ui/inspector.js");
} else {
  try {
    execFileSync(process.execPath, ["--check", inspectorJs], { stdio: "pipe" });
  } catch (err) {
    fail(`Property Inspector script failed node --check syntax check: ${String(err)}`);
  }
}

if (!existsSync(compiledJs)) {
  fail("Missing compiled bundle: io.paymos.monitor.sdPlugin/bin/plugin.js");
} else {
  try {
    execFileSync(process.execPath, ["--check", compiledJs], { stdio: "pipe" });
  } catch (err) {
    fail(`Compiled bundle failed node --check syntax check: ${String(err)}`);
  }

  const code = readFileSync(compiledJs, "utf8");
  const builtinSet = new Set([
    ...builtinModules,
    ...builtinModules.map((m) => (m.startsWith("node:") ? m : `node:${m}`)),
  ]);
  const optionalWsDeps = new Set(["bufferutil", "utf-8-validate"]);

  const importRe = /\bfrom\s*["']([^"']+)["']|\bimport\s*["']([^"']+)["']/g;
  for (const match of code.matchAll(importRe)) {
    const spec = match[1] ?? match[2] ?? "";
    if (!builtinSet.has(spec)) {
      fail(`Unbundled external import in bin/plugin.js: ${spec}`);
    }
  }

  const requireRe = /\b(?:__)?require\(\s*["']([^"']+)["']\s*\)/g;
  for (const match of code.matchAll(requireRe)) {
    const spec = match[1] ?? "";
    if (!builtinSet.has(spec) && !optionalWsDeps.has(spec)) {
      fail(`Unbundled external require in bin/plugin.js: ${spec}`);
    }
  }
}

// Scan entire .sdPlugin bundle for forbidden .map files, unsafe sinks, or leaked realistic secrets.
const allBundleFiles = walkFiles(bundleDir);
const leakedSecretRe = /\b(?:sk_live_|pk_live_|rk_live_|whsec_)[A-Za-z0-9_-]{12,}\b/;
for (const file of allBundleFiles) {
  if (file.endsWith(".map")) {
    fail(`Forbidden source map in .sdPlugin bundle: ${path.relative(rootDir, file)}`);
  }
  if (/\.(js|html|css|json)$/i.test(file)) {
    const text = readFileSync(file, "utf8");
    if (leakedSecretRe.test(text)) {
      fail(`Potential leaked credential literal in ${path.relative(rootDir, file)}`);
    }
    if (file.includes(`${path.sep}ui${path.sep}`) && /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/.test(text)) {
      fail(`Unsafe DOM HTML sink in UI file: ${path.relative(rootDir, file)}`);
    }
  }
}

if (errors.length > 0) {
  console.error(`Bundle verification FAILED (${errors.length} issue(s)):`);
  for (const e of errors) {
    console.error(`  - ${e}`);
  }
  process.exit(1);
}

console.log(`Bundle verification PASSED (${allBundleFiles.length} files checked in io.paymos.monitor.sdPlugin).`);
