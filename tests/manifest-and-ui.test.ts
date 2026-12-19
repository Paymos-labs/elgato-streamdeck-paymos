import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { builtinModules } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_FIAT_CURRENCIES,
} from "../src/paymos/catalog.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const bundleDir = path.join(rootDir, "io.paymos.monitor.sdPlugin");

function readPngSize(filePath: string): { width: number; height: number } {
  const buf = readFileSync(filePath);
  expect(buf.subarray(0, 8)).toEqual(
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  );
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

function walkFiles(dir: string): string[] {
  const files: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      files.push(...walkFiles(full));
    } else if (st.isFile()) {
      files.push(full);
    }
  }
  return files;
}

describe("Elgato Stream Deck manifest, icons, Property Inspector UI, and bundle integrity", () => {
  const manifest = JSON.parse(
    readFileSync(path.join(bundleDir, "manifest.json"), "utf8"),
  ) as {
    Name: string;
    UUID: string;
    Version: string;
    Author: string;
    Category: string;
    CategoryIcon: string;
    Icon: string;
    URL: string;
    CodePath: string;
    SDKVersion: number;
    Nodejs: { Version: string };
    Software: { MinimumVersion: string };
    OS: Array<{ Platform: string; MinimumVersion: string }>;
    Actions: Array<{
      UUID: string;
      Name: string;
      Tooltip?: string;
      Icon: string;
      PropertyInspectorPath: string;
      States: Array<{ Image: string; Title?: string }>;
    }>;
  };

  it("validates Elgato Stream Deck SDK v2 manifest fields and anonymous /v1/time copy (H-1)", () => {
    expect(manifest.Name).toBe("Paymos Merchant Monitor");
    expect(manifest.UUID).toBe("io.paymos.monitor");
    expect(manifest.Version).toBe("1.0.0.0");
    expect(manifest.Author).toBe("Paymos Labs");
    expect(manifest.Category).toBe("Paymos");
    expect(manifest.URL).toBe("https://paymos.io/docs/overview");
    expect(manifest.CodePath).toBe("bin/plugin.js");
    expect(manifest.SDKVersion).toBe(2);
    expect(manifest.Nodejs.Version).toBe("20");
    expect(manifest.Software.MinimumVersion).toBe("6.5");

    const mac = manifest.OS.find((o) => o.Platform === "mac");
    const win = manifest.OS.find((o) => o.Platform === "windows");
    expect(Number(mac?.MinimumVersion)).toBeGreaterThanOrEqual(12);
    expect(Number(win?.MinimumVersion)).toBeGreaterThanOrEqual(10);

    expect(manifest.Actions.map((a) => a.UUID)).toEqual([
      "io.paymos.monitor.server-time",
      "io.paymos.monitor.balance",
      "io.paymos.monitor.sandbox-invoice",
    ]);

    const serverTimeAction = manifest.Actions[0];
    expect(serverTimeAction?.Tooltip?.toLowerCase()).not.toContain("signed");
    expect(serverTimeAction?.States[0]?.Title).not.toContain("Setup");
  });

  it("verifies all manifest PNG/SVG icon sets and Marketplace thumbnails have exact dimensions", () => {
    expect(readPngSize(path.join(bundleDir, `${manifest.Icon}.png`))).toEqual({
      width: 256,
      height: 256,
    });
    expect(readPngSize(path.join(bundleDir, `${manifest.Icon}@2x.png`))).toEqual({
      width: 512,
      height: 512,
    });
    expect(existsSync(path.join(bundleDir, `${manifest.Icon}.svg`))).toBe(true);

    expect(readPngSize(path.join(bundleDir, `${manifest.CategoryIcon}.png`))).toEqual({
      width: 28,
      height: 28,
    });
    expect(readPngSize(path.join(bundleDir, `${manifest.CategoryIcon}@2x.png`))).toEqual({
      width: 56,
      height: 56,
    });
    expect(existsSync(path.join(bundleDir, `${manifest.CategoryIcon}.svg`))).toBe(true);

    for (const action of manifest.Actions) {
      expect(readPngSize(path.join(bundleDir, `${action.Icon}.png`))).toEqual({
        width: 20,
        height: 20,
      });
      expect(readPngSize(path.join(bundleDir, `${action.Icon}@2x.png`))).toEqual({
        width: 40,
        height: 40,
      });
      expect(existsSync(path.join(bundleDir, `${action.Icon}.svg`))).toBe(true);

      for (const state of action.States) {
        expect(readPngSize(path.join(bundleDir, `${state.Image}.png`))).toEqual({
          width: 72,
          height: 72,
        });
        expect(readPngSize(path.join(bundleDir, `${state.Image}@2x.png`))).toEqual({
          width: 144,
          height: 144,
        });
        expect(existsSync(path.join(bundleDir, `${state.Image}.svg`))).toBe(true);
      }
    }

    expect(readPngSize(path.join(rootDir, "assets", "marketplace-icon-288.png"))).toEqual({
      width: 288,
      height: 288,
    });
    expect(readPngSize(path.join(rootDir, "assets", "marketplace-icon-512.png"))).toEqual({
      width: 512,
      height: 512,
    });
  });

  it("enforces zero inline scripts, zero innerHTML, strict CSP, password inputs, and full 50-currency list (L-2)", () => {
    for (const action of manifest.Actions) {
      const piPath = path.join(bundleDir, action.PropertyInspectorPath);
      expect(existsSync(piPath)).toBe(true);
      const html = readFileSync(piPath, "utf8");
      expect(html).toContain('http-equiv="Content-Security-Policy"');
      expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
      expect(html).not.toMatch(/\son[a-z]+\s*=/i);
      expect(html).not.toMatch(/\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/i);

      if (action.UUID === "io.paymos.monitor.server-time") {
        expect(html).not.toContain("payment-api-key");
        expect(html).not.toContain("key-scope");
      } else {
        expect(html).toContain('type="password"');
      }
    }

    // L-2: sandbox-invoice.html lists all 45 ISO 4217 fiats + 4 stablecoins + XAUT
    const sandboxHtml = readFileSync(path.join(bundleDir, "ui", "sandbox-invoice.html"), "utf8");
    for (const code of [...PAYMOS_FIAT_CURRENCIES, ...PAYMOS_CRYPTO_ASSETS]) {
      expect(sandboxHtml).toContain(`value="${code}"`);
    }

    const inspectorJs = readFileSync(path.join(bundleDir, "ui", "inspector.js"), "utf8");
    expect(inspectorJs).toContain("connectElgatoStreamDeckSocket");
    expect(inspectorJs).toContain("getGlobalSettings");
    expect(inspectorJs).toContain("setGlobalSettings");
    expect(inspectorJs).toContain("textContent");
    expect(inspectorJs).not.toMatch(/\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/);
  });

  it("ships compiled bin/plugin.js with zero .map artifacts, zero disallowed requires (L-3), and zero stray logs/ (M-4)", () => {
    const compiledPath = path.join(bundleDir, "bin", "plugin.js");
    expect(existsSync(compiledPath)).toBe(true);
    const allFiles = walkFiles(bundleDir);
    expect(allFiles.filter((f) => f.endsWith(".map"))).toEqual([]);

    // L-3: every require/__require string literal is a Node builtin or explicit ws optional peer
    const code = readFileSync(compiledPath, "utf8");
    const builtinSet = new Set([
      ...builtinModules,
      ...builtinModules.map((m) => (m.startsWith("node:") ? m : `node:${m}`)),
    ]);
    const allowedOptional = new Set(["bufferutil", "utf-8-validate"]);
    for (const match of code.matchAll(/\b(?:__)?require\(\s*["']([^"']+)["']\s*\)/g)) {
      const spec = match[1] ?? "";
      expect(builtinSet.has(spec) || allowedOptional.has(spec)).toBe(true);
    }

    // M-4: .gitignore ignores logs/ and tests do not create a stray logs/ directory
    const gitignore = readFileSync(path.join(rootDir, ".gitignore"), "utf8");
    expect(gitignore.split(/\r?\n/)).toContain("logs/");
    expect(existsSync(path.join(rootDir, "logs"))).toBe(false);
  });
});
