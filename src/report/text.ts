import { ruleMeta } from "../rules/meta.js";
import type { Finding, ScanReport, Severity } from "../types.js";

const COLOR: Record<Severity, number> = { high: 31, medium: 33, low: 36, note: 90 };

/** File names and code come from the scanned app, so control characters are removed before printing. */
const safe = (s: string): string => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "?");

export function summary(report: ScanReport): string {
  const live = report.findings.filter((f) => !f.suppressed);
  const n = (s: Severity): number => live.filter((f) => f.severity === s).length;
  return live.length ? `${live.length} finding${live.length === 1 ? "" : "s"}: ${n("high")} high, ${n("medium")} medium, ${n("low")} low, ${n("note")} notes` : "No findings";
}

function target(report: ScanReport): string {
  const kind = { source: "source code", build: "finished build", asar: "asar archive" }[report.target.kind];
  const version = report.runtime.electron ? `Electron ${report.runtime.electron} (from ${report.runtime.electronFrom})` : "Electron version not found";
  return `${report.filesRead} file${report.filesRead === 1 ? "" : "s"} of ${kind}, ${version}`;
}

export function toText(report: ScanReport, color: boolean): string {
  const c = (code: number, s: string): string => (color ? `\u001b[${code}m${s}\u001b[0m` : s);
  const out: string[] = [];
  const live = report.findings.filter((f) => !f.suppressed);
  const groups = new Map<string, Finding[]>();
  for (const f of live) groups.set(f.ruleId, [...(groups.get(f.ruleId) ?? []), f]);
  for (const [id, list] of groups) {
    const m = ruleMeta(id);
    out.push(`${c(1, m.title)} ${c(90, `[${id}]`)}`);
    for (const f of list) {
      out.push(`  ${c(COLOR[f.severity], f.severity.padEnd(6))} ${safe(f.file)}:${f.line}:${f.column}${f.confidence === "review" ? c(90, "  (needs review)") : ""}`);
      out.push(`         ${safe(f.message)}`);
      if (f.snippet) out.push(c(90, `         > ${safe(f.snippet)}`));
    }
    out.push(`  Why: ${m.why}`, `  Fix: ${m.fix}`, c(90, `  ${m.docs}`), "");
  }
  out.push(c(1, summary(report)) + `. Read ${target(report)}.`);
  const hidden = report.findings.length - live.length;
  if (hidden) out.push(`${hidden} more hidden by ignore comments or the baseline.`);
  if (report.unread.length) {
    out.push(`${report.unread.length} setting${report.unread.length === 1 ? "" : "s"} could not be read, so check ${report.unread.length === 1 ? "it" : "them"} by hand:`);
    for (const u of report.unread.slice(0, 10)) out.push(`  ${safe(u.file)}:${u.line}  ${u.what}`);
    if (report.unread.length > 10) out.push(`  and ${report.unread.length - 10} more in the JSON output`);
  }
  if (report.errors.length) out.push(`${report.errors.length} file${report.errors.length === 1 ? "" : "s"} could not be parsed: ${report.errors.slice(0, 5).map((e) => safe(e.file)).join(", ")}`);
  return out.join("\n") + "\n";
}

const cell = (s: string): string => safe(s).replace(/\|/g, "\\|").replace(/</g, "&lt;").replace(/`/g, "'");

export function toMarkdown(report: ScanReport): string {
  const live = report.findings.filter((f) => !f.suppressed);
  const out = [`### electron-checkup: ${summary(report)}`, "", `Read ${target(report)}.`, ""];
  if (live.length) {
    out.push("| Severity | Finding | Where |", "| --- | --- | --- |");
    for (const f of live.slice(0, 100)) out.push(`| ${f.severity}${f.confidence === "review" ? " (review)" : ""} | [${f.ruleId}](${ruleMeta(f.ruleId).docs}): ${cell(f.message)} | \`${cell(f.file)}:${f.line}\` |`);
    if (live.length > 100) out.push("", `${live.length - 100} more not shown.`);
  }
  if (report.unread.length) out.push("", `${report.unread.length} settings could not be read.`);
  return out.join("\n") + "\n";
}
