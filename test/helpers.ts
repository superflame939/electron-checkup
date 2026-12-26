import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scan } from "../src/scanner.js";
import type { Finding, ScanOptions } from "../src/types.js";

export function folder(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "checkup-"));
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), text);
  }
  return root;
}

export const PKG = JSON.stringify({ name: "app", main: "main.js", devDependencies: { electron: "^45.0.0" } }, null, 2);

export const app = (files: Record<string, string>, opts?: ScanOptions) => scan(folder({ "package.json": PKG, ...files }), opts);

/** Findings of one rule in an app made of a single main.js. */
export function check(rule: string, main: string, more: Record<string, string> = {}): Finding[] {
  return app({ "main.js": `const { app, BrowserWindow, shell, session, ipcMain, protocol } = require("electron");\n${main}`, ...more }).findings.filter((f) => f.ruleId === rule);
}
