import { createPackage } from "@electron/asar";
import { execFileSync, spawnSync } from "node:child_process";
import { closeSync, existsSync, ftruncateSync, mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { readAsar } from "../src/asar.js";
import { toSarif } from "../src/report/sarif.js";
import { RULES, toRuleIds } from "../src/rules/meta.js";
import { scan } from "../src/scanner.js";
import { app, folder, PKG } from "./helpers.js";

const BAD = `const { BrowserWindow } = require("electron");\nnew BrowserWindow({ webPreferences: { webSecurity: false } });\n`;
const ids = (r: { findings: { ruleId: string }[] }): string[] => r.findings.map((f) => f.ruleId);

describe("following values across files", () => {
  it("resolves imports, re-exports and TypeScript paths", () => {
    const r = app({
      "main.ts": `import { BrowserWindow } from "electron";\nimport { options } from "./config/index.js";\nimport { shared } from "@/shared";\nnew BrowserWindow(options);\nnew BrowserWindow({ webPreferences: { ...shared } });`,
      "config/index.ts": `export * from "./window";`,
      "config/window.ts": `export const options = { webPreferences: { webSecurity: false } } as const;`,
      "src/shared.ts": `export const shared = { contextIsolation: false };`,
    });
    expect(r.findings.filter((f) => f.severity === "high").map((f) => f.file)).toEqual(["config/window.ts", "src/shared.ts"]);
  });
  it("recognizes Electron in bundled code", () => {
    for (const code of [
      `var e=require("electron");new e.BrowserWindow({webPreferences:{webSecurity:!1}})`,
      `var o=__toESM(require("electron"));new o.BrowserWindow({webPreferences:{webSecurity:!1}})`,
      `const n=r(123);new n.BrowserWindow({webPreferences:{webSecurity:!1}});(0,n.shell.openExternal)(x)`,
      `import{BrowserWindow as t}from"electron";new t({webPreferences:{webSecurity:!1}})`,
    ])
      expect(ids(app({ "main.js": code }))).toEqual(expect.arrayContaining(["web-security", "navigation"]));
  });
  it("lists what it could not read instead of passing it", () => {
    const r = app({ "main.js": `const { BrowserWindow } = require("electron"); new BrowserWindow({ webPreferences: { webSecurity: !isDev } });` });
    expect(r.unread).toMatchObject([{ file: "main.js", what: "webSecurity" }]);
    expect(ids(r)).not.toContain("web-security");
  });
  it("reads auto-accessor decorators", () => {
    expect(app({ "main.ts": `import { app } from "electron";\nclass A { @observable accessor x = 1; }` }).errors).toEqual([]);
  });
  it("survives circular imports and values", () => {
    const r = app({ "main.js": `import { a } from "./b.js"; import { BrowserWindow } from "electron"; let q = q2, q2 = q; new BrowserWindow({ webPreferences: a, ...q });`, "b.js": `import { b } from "./main.js"; export const a = { ...a, ...b };` });
    expect(r.errors).toEqual([]);
  });
});

describe("Electron version", () => {
  const version = (files: Record<string, string>) => scan(folder({ "main.js": "require('electron')", ...files })).runtime.electron;
  it("prefers the lockfile", () => {
    expect(version({ "package.json": PKG })).toBe("45.0.0");
    expect(version({ "package.json": PKG, "package-lock.json": JSON.stringify({ packages: { "node_modules/electron": { version: "45.2.1" } } }, null, 2) })).toBe("45.2.1");
    expect(version({ "package.json": PKG, "yarn.lock": `electron@^45.0.0:\n  version "45.3.0"\n` })).toBe("45.3.0");
    expect(version({ "package.json": PKG, "yarn.lock": `"electron@npm:^45.0.0":\n  version: 45.3.1\n` })).toBe("45.3.1");
    expect(version({ "package.json": PKG, "pnpm-lock.yaml": `packages:\n\n  electron@45.4.0:\n    resolution: {}\n` })).toBe("45.4.0");
  });
  it("points at the dependency, not at a script called electron", () => {
    const pkg = JSON.stringify({ name: "app", scripts: { electron: "node run.js" }, dependencies: { x: "1" }, devDependencies: { electron: "^30.5.0" } }, null, 2);
    const f = scan(folder({ "main.js": "require('electron')", "package.json": pkg })).findings.find((x) => x.ruleId === "electron-version")!;
    expect(f.snippet).toBe('"electron": "^30.5.0"');
  });
  it("reports versions without support, and old defaults", () => {
    const main = { "main.js": `const { BrowserWindow } = require("electron"); new BrowserWindow({ webPreferences: { nodeIntegration: true } });` };
    const old = app({ ...main }, { electronVersion: "9.4.4" });
    expect(old.findings.filter((f) => f.severity === "high").map((f) => f.ruleId).sort()).toEqual(["context-isolation", "electron-version", "node-integration"]);
    expect(ids(app(main))).not.toContain("electron-version");
  });
});

describe("packaging", () => {
  const fuses = (files: Record<string, string>) => app({ "main.js": "require('electron')", ...files }).findings.filter((f) => f.ruleId === "fuses");
  it("checks fuse settings in electron-builder", () => {
    expect(fuses({ "electron-builder.yml": "appId: a\n" })).toHaveLength(1);
    expect(fuses({ "electron-builder.yml": "appId: a\nelectronFuses:\n  runAsNode: false\n" })[0]!.message).not.toContain("runAsNode");
    expect(fuses({ "electron-builder.yml": "appId: a\nelectronFuses:\n  runAsNode: false\n  enableNodeOptionsEnvironmentVariable: false\n  enableNodeCliInspectArguments: false\n  onlyLoadAppFromAsar: true\n  enableEmbeddedAsarIntegrityValidation: true\n" })).toEqual([]);
    expect(fuses({ "forge.config.js": "const { FusesPlugin } = require('@electron-forge/plugin-fuses');" })).toEqual([]);
    expect(fuses({})).toEqual([]);
  });
  it("reads switches that ship in Linux packages", () => {
    const r = app({ "main.js": "require('electron')", "electron-builder.yml": "appId: a\nlinux:\n  executableArgs: ['--no-sandbox']\n" });
    expect(ids(r)).toContain("dangerous-switch");
  });
  it("never runs project files", () => {
    const root = folder({ "package.json": PKG, "main.js": BAD, "electron-builder.js": `require("fs").writeFileSync(__dirname + "/ran", "")`, "forge.config.js": `require("fs").writeFileSync(__dirname + "/ran", "")` });
    scan(root);
    expect(existsSync(join(root, "ran"))).toBe(false);
  });
});

/** A stand-in for the Electron executable: large, with a user agent and a fuse wire at a chunk border. */
function fakeElectron(path: string, wire: string): void {
  const fd = openSync(path, "w");
  ftruncateSync(fd, 24 * 1024 * 1024);
  writeSync(fd, "Chrome/140.0.1.2 Electron/41.2.3 Safari", 5000);
  const mark = Buffer.concat([Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"), Buffer.from([1, wire.length]), Buffer.from(wire)]);
  writeSync(fd, mark, 0, mark.length, 8 * 1024 * 1024 - 10);
  closeSync(fd);
}

describe("finished builds", () => {
  it("reads app.asar, the version and the fuses of a Windows folder", async () => {
    const root = mkdtempSync(join(tmpdir(), "checkup-build-"));
    mkdirSync(join(root, "win-unpacked/resources"), { recursive: true });
    await createPackage(folder({ "package.json": PKG, "dist/main.js": BAD, "node_modules/x/index.js": BAD }), join(root, "win-unpacked/resources/app.asar"));
    fakeElectron(join(root, "win-unpacked/App.exe"), "101100101");
    const r = scan(root);
    expect(r.target.kind).toBe("build");
    expect(r.runtime).toMatchObject({ electron: "41.2.3", fuses: { runAsNode: "on", nodeOptions: "on", onlyLoadAppFromAsar: "off" } });
    expect(r.findings.find((f) => f.ruleId === "web-security")).toMatchObject({ file: "win-unpacked/resources/app.asar/dist/main.js", line: 2 });
    expect(r.findings.filter((f) => f.ruleId === "web-security")).toHaveLength(1);
    expect(r.findings.find((f) => f.ruleId === "fuses")!.message).toContain("embeddedAsarIntegrityValidation");
  });
  it("reads a macOS bundle and says nothing when the fuses are right", async () => {
    const root = join(mkdtempSync(join(tmpdir(), "checkup-mac-")), "My App.app");
    const fw = join(root, "Contents/Frameworks/Electron Framework.framework/Versions/A");
    mkdirSync(join(root, "Contents/Resources"), { recursive: true });
    mkdirSync(fw, { recursive: true });
    await createPackage(folder({ "package.json": PKG, "main.js": "require('electron')" }), join(root, "Contents/Resources/app.asar"));
    fakeElectron(join(fw, "Electron Framework"), "010011011");
    const r = scan(root);
    expect(r.runtime.fuses).toMatchObject({ runAsNode: "off", embeddedAsarIntegrityValidation: "on" });
    expect(ids(r)).not.toContain("fuses");
  });
  it("reads a single asar", async () => {
    const out = join(mkdtempSync(join(tmpdir(), "checkup-asar-")), "app.asar");
    await createPackage(folder({ "package.json": PKG, "main.js": BAD }), out);
    expect(scan(out)).toMatchObject({ target: { kind: "asar" }, findings: expect.arrayContaining([expect.objectContaining({ ruleId: "web-security", file: "main.js" })]) });
  });
  it("refuses unsafe or damaged archives", () => {
    const make = (header: object): string => {
      const json = Buffer.from(JSON.stringify(header));
      const pad = (4 - (json.length % 4)) % 4;
      const b = Buffer.alloc(16 + json.length + pad + 4);
      b.writeUInt32LE(4, 0);
      b.writeUInt32LE(8 + json.length + pad, 4);
      b.writeUInt32LE(4 + json.length + pad, 8);
      b.writeUInt32LE(json.length, 12);
      json.copy(b, 16);
      const p = join(mkdtempSync(join(tmpdir(), "checkup-evil-")), "app.asar");
      writeFileSync(p, b);
      return p;
    };
    const e = readAsar(make({ files: { "..": { files: { "x.js": { size: 1, offset: "0" } } }, "a/../b.js": { size: 1, offset: "0" }, "big.js": { size: 1e9, offset: "0" }, "link.js": { link: "/etc/passwd" }, "ok.js": { size: 2, offset: "0" } } }));
    expect(e.map((x) => x.path)).toEqual(["ok.js"]);
    const junk = join(mkdtempSync(join(tmpdir(), "checkup-junk-")), "x.asar");
    writeFileSync(junk, "not an archive at all");
    expect(() => scan(junk)).toThrow(/asar/);
  });
});

describe("hiding findings", () => {
  const line = `new BrowserWindow({ webPreferences: { webSecurity: false } });`;
  const hidden = (code: string) => app({ "main.js": `const { BrowserWindow } = require("electron");\n${code}` }).findings.find((f) => f.ruleId === "web-security")!.suppressed;
  it("accepts its own comments, with a reason", () => {
    expect(hidden(`${line} // electron-checkup-ignore web-security -- local files only`)).toEqual({ by: "comment", reason: "local files only" });
    expect(hidden(`// electron-checkup-ignore-next-line web-security\n${line}`)).toEqual({ by: "comment" });
    expect(hidden(`// electron-checkup-ignore-next-line sandbox\n${line}`)).toBeUndefined();
    expect(hidden(`// electron-checkup-ignore-next-line\n${line}`)).toBeUndefined();
  });
  it("accepts Electronegativity's comments", () => {
    expect(hidden(`${line} /* eng-disable WEB_SECURITY_JS_CHECK */`)).toMatchObject({ by: "comment" });
    expect(hidden(`${line} // eng-disable webSecurityJSCheck`)).toMatchObject({ by: "comment" });
    expect(hidden(`${line} // eng-disable SANDBOX_JS_CHECK`)).toBeUndefined();
  });
});

describe("reports", () => {
  it("writes SARIF that code scanning accepts", () => {
    const s: any = toSarif(app({ "main.js": BAD, "a b/x.js": BAD }), "packages/app");
    const run = s.runs[0];
    expect(s.version).toBe("2.1.0");
    for (const r of run.results) {
      expect(run.tool.driver.rules[r.ruleIndex].id).toBe(r.ruleId);
      expect(r.locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
      expect(r.partialFingerprints["electronCheckup/v1"]).toMatch(/^[0-9a-f]{24}$/);
    }
    expect(run.results.map((r: any) => r.locations[0].physicalLocation.artifactLocation.uri)).toContain("packages/app/a%20b/x.js");
  });
  it("keeps fingerprints when lines move", () => {
    const f = (code: string) => app({ "main.js": code }).findings.find((x) => x.ruleId === "web-security")!.fingerprint;
    expect(f(BAD)).toBe(f(`\n\n// moved\n${BAD}`));
  });
  it("has complete rule texts and old names", () => {
    for (const r of RULES) expect(r.docs).toMatch(/^https:\/\/www\.electronjs\.org\/docs\/latest\//);
    expect(toRuleIds("OPEN_EXTERNAL_JS_CHECK")).toEqual(["open-external"]);
    expect(toRuleIds("LimitNavigationJsCheck")).toEqual(["navigation"]);
    expect(toRuleIds("nonsense")).toEqual([]);
  });
});

describe("command line", () => {
  const cli = resolve("dist/cli.js");
  const run = (args: string[], cwd?: string) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", cwd });
  const root = folder({ "package.json": PKG, "main.js": BAD });

  it("sets the exit code", () => {
    expect(run([root]).status).toBe(1);
    expect(run([root, "--fail-on", "never"]).status).toBe(0);
    expect(run([root, "-x", "WEB_SECURITY_JS_CHECK"]).status).toBe(0);
    expect(run([folder({ "a.js": "1" })])).toMatchObject({ status: 2, stderr: expect.stringContaining("no Electron code") });
    expect(run(["/does/not/exist"]).status).toBe(2);
    expect(run([root, "--wat"])).toMatchObject({ status: 2, stderr: expect.not.stringContaining("\n    at ") });
  });
  it("takes Electronegativity's options", () => {
    const out = join(root, "r.sarif");
    expect(run(["-i", root, "-o", out, "-r", "-s", "HIGH"]).status).toBe(1);
    expect(JSON.parse(readFileSync(out, "utf8")).runs[0].results.map((r: any) => r.ruleId)).toEqual(["web-security"]);
  });
  it("writes several reports in one run", () => {
    const at = (n: string) => join(root, n);
    const r = run([root, "-o", at("a.sarif"), "-o", at("a.md"), "-o", at("a.txt")]);
    expect(r).toMatchObject({ status: 1, stdout: "", stderr: expect.stringMatching(/^electron-checkup: \d+ findings/) });
    expect(JSON.parse(readFileSync(at("a.sarif"), "utf8")).version).toBe("2.1.0");
    expect(readFileSync(at("a.md"), "utf8")).toContain("| high | [web-security]");
    expect(readFileSync(at("a.txt"), "utf8")).toContain("webSecurity is off");
  });
  it("hides a baseline and still fails on something new", () => {
    const dir = folder({ "package.json": PKG, "main.js": BAD });
    const base = join(dir, "base.json");
    expect(run([dir, "--baseline", base, "--update-baseline"]).status).toBe(0);
    writeFileSync(join(dir, "main.js"), `${BAD}new BrowserWindow({ webPreferences: { contextIsolation: false } });\n`);
    const r = run([dir, "--baseline", base]);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("context-isolation");
    expect(r.stdout).not.toContain("[web-security]");
  });
  it("reads the config file and rejects mistakes in it", () => {
    const dir = folder({ "package.json": PKG, "main.js": BAD, "old/x.js": BAD, ".electron-checkup.json": JSON.stringify({ exclude: ["old"], rules: { "web-security": "low" } }) });
    const r = run([dir, "-f", "json"]);
    expect(r.status).toBe(0);
    expect(JSON.parse(r.stdout).findings.filter((f: any) => f.ruleId === "web-security")).toMatchObject([{ file: "main.js", severity: "low" }]);
    writeFileSync(join(dir, ".electron-checkup.json"), `{"rules":{"typo":"off"}}`);
    expect(run([dir])).toMatchObject({ status: 2, stderr: expect.stringContaining("typo") });
  });
  it("removes control characters from the screen output", () => {
    const dir = folder({ "package.json": PKG, "main.js": `${BAD.trim()} // \u001b[2J\u202e\n` });
    expect(run([dir]).stdout).not.toMatch(/[\u001b\u202e]/);
  });
  it("prints help and rules", () => {
    expect(execFileSync(process.execPath, [cli, "--help"], { encoding: "utf8" })).toContain("Usage:");
    expect(run(["--list-rules"]).stdout.trim().split("\n")).toHaveLength(RULES.length);
  });
});
