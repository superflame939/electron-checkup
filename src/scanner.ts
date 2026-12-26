import { createHash } from "node:crypto";
import { walk } from "./ast.js";
import { Context, type RawFinding } from "./context.js";
import { loadProject, type SourceFile } from "./project.js";
import { finishContent, scanMarkup, visitContent } from "./rules/content.js";
import { finishIpc, visitIpc } from "./rules/ipc.js";
import { RULE_IDS } from "./rules/meta.js";
import { finishNavigation, visitNavigation } from "./rules/navigation.js";
import { checkFuses, checkVersion, detectVersion } from "./rules/packaging.js";
import { visitSession } from "./rules/session.js";
import { visitWindows } from "./rules/windows.js";
import { commentSuppression } from "./suppress.js";
import type { Finding, ScanOptions, ScanReport, Severity } from "./types.js";
import { NAME, VERSION } from "./version.js";

/** Files without any of these words cannot hold a finding, so they are not parsed unless something imports them. */
const RELEVANT =
  /electron|webPreferences|BrowserWindow|openExternal|ipcMain|ipcRenderer|exposeInMainWorld|executeJavaScript|<webview|webviewTag|PermissionRequestHandler|CertificateVerifyProc|certificate-error|appendSwitch|will-navigate|will-attach-webview|WindowOpenHandler|bypassCSP|Content-Security-Policy|contentSecurityPolicy|loadURL/i;
const ELECTRON_CODE = /["'`]electron(\/\w+)?["'`]|BrowserWindow|ipcRenderer|webPreferences/;

export const RANK: Record<Severity, number> = { note: 0, low: 1, medium: 2, high: 3 };

export class ScanError extends Error {}

export function scan(input: string, opts: ScanOptions = {}): ScanReport {
  const project = loadProject(input, opts);
  const found = detectVersion(project);
  if (opts.electronVersion) Object.assign(found, { version: opts.electronVersion, from: "the command line" });
  const major = found.version ? Number(/^\D*(\d+)/.exec(found.version)?.[1]) : undefined;
  const ctx = new Context(project, Number.isFinite(major) ? major : undefined);

  const pages: SourceFile[] = [];
  let electronSeen = found.version !== undefined;
  for (const file of project.files.values()) {
    const text = file.text;
    if (/^(html?|ejs|hbs)$/.test(file.ext) && /<head|<script|<html/i.test(text)) pages.push(file);
    if (file.isMarkup) scanMarkup(ctx, file);
    if (!RELEVANT.test(text)) continue;
    if (ELECTRON_CODE.test(text)) electronSeen = true;
    const ast = file.ast;
    if (!ast) continue;
    walk(ast, (n) => {
      visitWindows(ctx, file, n);
      visitNavigation(ctx, file, n);
      visitSession(ctx, file, n);
      visitIpc(ctx, file, n);
      visitContent(ctx, file, n);
    });
    file.release();
  }
  if (project.files.size === 0) throw new ScanError(`no code to scan in ${input}`);
  if (!electronSeen) throw new ScanError(`no Electron code found in ${input}`);
  if (ctx.facts.sandboxAll) {
    // app.enableSandbox() overrides sandbox: false on every window.
    for (let i = ctx.findings.length - 1; i >= 0; i--) if (ctx.findings[i]!.ruleId === "sandbox") ctx.findings.splice(i, 1);
  }
  finishNavigation(ctx);
  finishContent(ctx, pages);
  finishIpc(ctx);
  checkVersion(ctx, found);
  checkFuses(ctx);

  const allowed = (id: string): boolean => (!opts.only?.length || opts.only.includes(id)) && !opts.exclude?.includes(id) && opts.severityOverrides?.[id] !== "off";
  const findings = finalize(ctx.findings.filter((f) => allowed(f.ruleId)), opts);
  return {
    tool: { name: NAME, version: VERSION },
    target: { path: input, kind: project.kind },
    runtime: { ...project.runtime, electron: found.version, electronFrom: found.from, binary: undefined },
    filesRead: project.files.size,
    findings,
    unread: ctx.unread,
    errors: [...project.files.values()].filter((f) => f.error).map((f) => ({ file: f.path, message: f.error! })),
  };
}

function finalize(raw: RawFinding[], opts: ScanOptions): Finding[] {
  const counts = new Map<string, number>();
  return raw
    .map((f) => {
      const { line, column } = f.file.position(f.offset);
      const text = f.file.lineText(line);
      const from = text.length > 160 ? Math.max(0, column - 21) : 0;
      const snippet = text.slice(from, from + 160).trim();
      const override = opts.severityOverrides?.[f.ruleId];
      const severity = override && override !== "off" ? override : f.severity;
      return { ruleId: f.ruleId, severity, confidence: f.confidence, message: f.message, file: f.file.path, line, column, snippet, fingerprint: "", suppressed: commentSuppression(f.file, line, f.ruleId) };
    })
    .sort((a, b) => RANK[b.severity] - RANK[a.severity] || a.confidence.localeCompare(b.confidence) || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line || a.column - b.column))
    .map((f) => {
      // Built from the text of the line, not its number, so edits elsewhere in the file do not change it.
      const key = `${f.ruleId}\0${f.file}\0${f.snippet.replace(/\s+/g, " ")}`;
      const nth = counts.get(key) ?? 0;
      counts.set(key, nth + 1);
      return { ...f, fingerprint: createHash("sha256").update(`${key}\0${nth}`).digest("hex").slice(0, 24) };
    });
}

export { RULE_IDS };
