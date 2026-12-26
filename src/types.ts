export type Severity = "high" | "medium" | "low" | "note";
/** certain: read directly in the code. review: likely, but a person has to look. */
export type Confidence = "certain" | "review";

export interface RuleMeta {
  id: string;
  title: string;
  why: string;
  fix: string;
  docs: string;
  /** Names of the Electronegativity checks this rule replaces. */
  electronegativity: string[];
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  confidence: Confidence;
  message: string;
  file: string;
  line: number;
  column: number;
  snippet: string;
  fingerprint: string;
  suppressed?: { by: "comment" | "baseline"; reason?: string };
}

export interface Unread {
  file: string;
  line: number;
  what: string;
}

export interface Runtime {
  electron?: string;
  /** Where the version was read. */
  electronFrom?: string;
  fuses?: Record<string, "on" | "off" | "removed">;
  binary?: string;
}

export interface ScanReport {
  tool: { name: string; version: string };
  target: { path: string; kind: "source" | "build" | "asar" };
  runtime: Runtime;
  filesRead: number;
  findings: Finding[];
  /** Settings the scanner saw but could not work out. They are not findings, and not a pass either. */
  unread: Unread[];
  /** Files that could not be parsed. */
  errors: { file: string; message: string }[];
}

export interface ScanOptions {
  only?: string[];
  exclude?: string[];
  excludePaths?: string[];
  severityOverrides?: Record<string, Severity | "off">;
  electronVersion?: string;
  includeTests?: boolean;
}
