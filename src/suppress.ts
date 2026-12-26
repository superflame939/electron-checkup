import { existsSync, readFileSync, writeFileSync } from "node:fs";
import type { SourceFile } from "./project.js";
import { toRuleIds } from "./rules/meta.js";
import type { Finding, ScanReport } from "./types.js";

const OWN = /electron-checkup-ignore(-next-line|-file)?(?![\w-])([^\n]*)/g;
const OLD = /eng-disable\s+([\w\s,]+)/g;

function parse(rest: string): { ids: string[]; reason?: string } {
  const [names = "", ...why] = rest.replace(/(\*\/|-->).*$/, "").split(/\s--\s/);
  const ids = names.split(/[\s,]+/).filter(Boolean).flatMap(toRuleIds);
  const reason = why.join(" -- ").trim();
  return { ids, ...(reason ? { reason } : {}) };
}

/** Looks for an ignore comment on the line, the line above, or for the whole file. Electronegativity's eng-disable also works. */
export function commentSuppression(file: SourceFile, line: number, ruleId: string): Finding["suppressed"] {
  const text = file.text;
  if (!/electron-checkup-ignore|eng-disable/.test(text)) return undefined;
  for (const m of text.matchAll(OWN)) {
    const at = file.position(m.index).line;
    const applies = m[1] === "-file" || (m[1] === "-next-line" ? at + 1 === line : at === line);
    const { ids, reason } = parse(m[2] ?? "");
    if (applies && ids.includes(ruleId)) return { by: "comment", ...(reason ? { reason } : {}) };
  }
  for (const m of text.matchAll(OLD)) {
    const at = file.position(m.index).line;
    const top = /^(\s|\/\/|\/\*|\*|<!--|#!.*)*$/.test(text.slice(0, m.index));
    if ((at === line || top) && parse(m[1] ?? "").ids.includes(ruleId)) return { by: "comment", reason: "eng-disable" };
  }
  return undefined;
}

export function applyBaseline(report: ScanReport, path: string): void {
  if (!existsSync(path)) throw new Error(`no baseline file at ${path}; create it with --update-baseline`);
  const known = new Set<string>(JSON.parse(readFileSync(path, "utf8")).findings.map((f: { fingerprint: string }) => f.fingerprint));
  for (const f of report.findings) if (!f.suppressed && known.has(f.fingerprint)) f.suppressed = { by: "baseline" };
}

export function writeBaseline(report: ScanReport, path: string): number {
  const findings = report.findings.filter((f) => f.suppressed?.by !== "comment").map(({ ruleId, file, line, fingerprint }) => ({ ruleId, file, line, fingerprint }));
  writeFileSync(path, JSON.stringify({ tool: report.tool.name, findings }, null, 2) + "\n");
  return findings.length;
}
