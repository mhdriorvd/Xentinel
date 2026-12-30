import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";

const WEB_ROOT = path.resolve(__dirname, "../..");
const SRC_ROOT = path.join(WEB_ROOT, "src");

function collectFiles(dir: string, exts: string[]): string[] {
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectFiles(full, exts));
    } else if (exts.some((ext) => entry.name.endsWith(ext))) {
      files.push(full);
    }
  }
  return files;
}

describe("Cobalt Command design tokens and static anti-slop rules", () => {
  it("defines exact :root tokens and strictly 7 font-size tokens in tokens.css", () => {
    const tokensPath = path.join(SRC_ROOT, "styles", "tokens.css");
    expect(fs.existsSync(tokensPath)).toBe(true);
    const css = fs.readFileSync(tokensPath, "utf8");

    expect(css).toContain("--color-navy: #0B1F3A");
    expect(css).toContain("--color-primary: #2563EB");
    expect(css).toContain("--color-accent: #38BDF8");
    expect(css).toContain("--color-background: #F5F7FB");
    expect(css).toContain("--color-surface: #FFFFFF");
    expect(css).toContain("--color-border: #E2E8F0");

    const fsMatches = [...css.matchAll(/(--fs-[a-z0-9-]+)\s*:\s*([^;]+);/gi)];
    expect(fsMatches).toHaveLength(7);

    const expected: Record<string, string> = {
      "--fs-1": "0.75rem",
      "--fs-2": "0.8125rem",
      "--fs-3": "0.875rem",
      "--fs-4": "1rem",
      "--fs-5": "1.25rem",
      "--fs-6": "1.75rem",
      "--fs-7": "2rem",
    };

    for (const [, name, value] of fsMatches) {
      expect(expected[name]).toBe(value.trim());
    }
  });

  it("contains zero arbitrary text-[...px/rem/em] classes in web/src/", () => {
    const files = collectFiles(SRC_ROOT, [".ts", ".tsx", ".css", ".html"]);
    const pattern = new RegExp("text-\\[\\d+(?:\\.\\d+)?(?:px|rem|em)\\]", "g");
    const violations: string[] = [];

    for (const file of files) {
      const content = fs.readFileSync(file, "utf8");
      const hits = content.match(pattern);
      if (hits) {
        violations.push(`${path.relative(WEB_ROOT, file)}: ${hits.join(", ")}`);
      }
    }

    expect(violations).toEqual([]);
  });

  it("contains zero em dashes in web/src/, web/index.html, and web/public/brand/", () => {
    const emDash = "\u2014";
    const files = [
      ...collectFiles(SRC_ROOT, [".ts", ".tsx", ".css"]),
      ...collectFiles(path.join(WEB_ROOT, "public", "brand"), [".svg"]),
      path.join(WEB_ROOT, "index.html"),
    ].filter((f) => fs.existsSync(f));

    expect(fs.existsSync(path.join(WEB_ROOT, "index.html"))).toBe(true);

    const violations = files.filter((file) =>
      fs.readFileSync(file, "utf8").includes(emDash)
    );
    expect(violations.map((f) => path.relative(WEB_ROOT, f))).toEqual([]);
  });

  it("uses xentinel-app-icon.svg as favicon and loads Exo 2, IBM Plex Sans, JetBrains Mono", () => {
    const html = fs.readFileSync(path.join(WEB_ROOT, "index.html"), "utf8");
    expect(html).toContain("/brand/xentinel-app-icon.svg");
    expect(html).toContain("Exo+2");
    expect(html).toContain("IBM+Plex+Sans");
    expect(html).toContain("JetBrains+Mono");
  });

  it("contains zero emojis, forbidden AI buzzwords, or fake placeholder names in UI code", () => {
    const uiFiles = [
      ...collectFiles(path.join(SRC_ROOT, "pages"), [".tsx"]),
      ...collectFiles(path.join(SRC_ROOT, "components"), [".tsx"]),
      path.join(WEB_ROOT, "index.html"),
    ].filter((f) => fs.existsSync(f));

    expect(uiFiles.length).toBeGreaterThan(0);

    const buzzwordRegex =
      /\b(seamless|next-gen|intelligent|revolutionary|cutting-edge|ultimate|powerful|effortless|unlock|elevate|empower)\b/i;
    const fakeNamesRegex = /\b(john doe|jane doe|johndoe@example\.com)\b/i;
    const emojiRegex = /\p{Extended_Pictographic}/u;

    const violations: string[] = [];
    for (const file of uiFiles) {
      const content = fs.readFileSync(file, "utf8");
      if (buzzwordRegex.test(content)) {
        violations.push(`buzzword in ${path.relative(WEB_ROOT, file)}`);
      }
      if (fakeNamesRegex.test(content)) {
        violations.push(`fake name in ${path.relative(WEB_ROOT, file)}`);
      }
      if (emojiRegex.test(content)) {
        violations.push(`emoji in ${path.relative(WEB_ROOT, file)}`);
      }
    }

    expect(violations).toEqual([]);
  });

  it("wraps custom component classes inside @layer components in index.css", () => {
    const css = fs.readFileSync(path.join(SRC_ROOT, "index.css"), "utf8");
    const layerIdx = css.indexOf("@layer components");
    expect(layerIdx).toBeGreaterThan(-1);

    const inputIdx = css.indexOf(".input-field {");
    const navIdx = css.indexOf(".sidebar-nav-item {");
    expect(inputIdx).toBeGreaterThan(layerIdx);
    expect(navIdx).toBeGreaterThan(layerIdx);
  });
});
