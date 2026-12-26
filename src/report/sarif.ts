import { ruleMeta } from "../rules/meta.js";
import type { ScanReport, Severity } from "../types.js";
import { HOMEPAGE } from "../version.js";

const LEVEL: Record<Severity, string> = { high: "error", medium: "warning", low: "note", note: "note" };
const SCORE: Record<Severity, string> = { high: "8.0", medium: "5.5", low: "3.0", note: "1.0" };

/** SARIF 2.1.0, in the shape GitHub code scanning reads. `prefix` is the scanned folder inside the repository. */
export function toSarif(report: ScanReport, prefix = ""): object {
  const ids = [...new Set(report.findings.map((f) => f.ruleId))].sort();
  const uri = (file: string): string => `${prefix ? `${prefix.replace(/\/$/, "")}/` : ""}${file}`.split("/").map(encodeURIComponent).join("/");
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            version: report.tool.version,
            informationUri: HOMEPAGE,
            rules: ids.map((id) => {
              const m = ruleMeta(id);
              const worst = report.findings.filter((f) => f.ruleId === id).reduce((a, f) => Math.max(a, Number(SCORE[f.severity])), 0);
              return {
                id,
                name: id,
                shortDescription: { text: m.title },
                fullDescription: { text: m.why },
                help: { text: `${m.why}\n\nFix: ${m.fix}\n\n${m.docs}`, markdown: `${m.why}\n\n**Fix:** ${m.fix}\n\n[Electron documentation](${m.docs})` },
                helpUri: m.docs,
                properties: { tags: ["security", "electron"], "security-severity": worst.toFixed(1) },
              };
            }),
          },
        },
        columnKind: "utf16CodeUnits",
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          ruleIndex: ids.indexOf(f.ruleId),
          level: LEVEL[f.severity],
          message: { text: f.message },
          locations: [{ physicalLocation: { artifactLocation: { uri: uri(f.file) }, region: { startLine: f.line, startColumn: f.column } } }],
          partialFingerprints: { "electronCheckup/v1": f.fingerprint },
          properties: { confidence: f.confidence },
          ...(f.suppressed ? { suppressions: [{ kind: f.suppressed.by === "comment" ? "inSource" : "external", ...(f.suppressed.reason ? { justification: f.suppressed.reason } : {}) }] } : {}),
        })),
      },
    ],
  };
}
