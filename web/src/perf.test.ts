import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";

const here = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(here, "../../server/internal/web/dist");
const assetsDir = path.join(distDir, "assets");
const stylesPath = path.resolve(here, "./styles.css");
const themePath = path.resolve(here, "./theme.css");

describe("production bundle performance budgets", () => {
  it("keeps main JS bundle < 48 KB raw and < 15 KB gzipped", () => {
    const assetFiles = readdirSync(assetsDir);
    const jsFiles = assetFiles.filter((f) => f.endsWith(".js"));
    expect(jsFiles).toHaveLength(1);

    const jsBuf = readFileSync(path.join(assetsDir, jsFiles[0]));
    const jsGz = gzipSync(jsBuf, { level: 9 });

    expect(jsBuf.byteLength).toBeLessThan(48 * 1024);
    expect(jsGz.byteLength).toBeLessThan(15 * 1024);
  });

  it("keeps main CSS bundle < 16 KB raw and < 4.5 KB gzipped", () => {
    const assetFiles = readdirSync(assetsDir);
    const cssFiles = assetFiles.filter((f) => f.endsWith(".css"));
    expect(cssFiles).toHaveLength(1);

    const cssBuf = readFileSync(path.join(assetsDir, cssFiles[0]));
    const cssGz = gzipSync(cssBuf, { level: 9 });

    expect(cssBuf.byteLength).toBeLessThan(16 * 1024);
    expect(cssGz.byteLength).toBeLessThan(Math.floor(4.5 * 1024));
  });

  it("keeps index.html < 2 KB", () => {
    const htmlStat = statSync(path.join(distDir, "index.html"));
    expect(htmlStat.size).toBeLessThan(2 * 1024);
  });

  it("contains zero React runtime artifacts in built JS", () => {
    const assetFiles = readdirSync(assetsDir);
    const jsFile = assetFiles.find((f) => f.endsWith(".js"));
    expect(jsFile).toBeDefined();

    const jsText = readFileSync(path.join(assetsDir, jsFile!), "utf8");
    expect(jsText).not.toContain("react-dom");
    expect(jsText).not.toContain("__REACT_DEVTOOLS_GLOBAL_HOOK__");
  });

  it("includes content-visibility: auto and prefers-reduced-motion in styles.css", () => {
    const cssSource = readFileSync(stylesPath, "utf8");
    expect(cssSource).toContain("content-visibility: auto");
    expect(cssSource).toContain("@media (prefers-reduced-motion: reduce)");
  });

  it("defines Pure Black #000000 and Pure White #ffffff theme tokens in theme.css", () => {
    const themeSource = readFileSync(themePath, "utf8");
    expect(themeSource).toContain("--bg: #000000;");
    expect(themeSource).toContain("--text: #ffffff;");
    expect(themeSource).toContain(':root[data-theme="light"]');
    expect(themeSource).toContain(':root[data-theme="dark"]');
    expect(themeSource).toContain("--bg: #ffffff;");
    expect(themeSource).toContain("--text: #000000;");
  });
});
