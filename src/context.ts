import type { Node } from "./ast.js";
import type { Project, SourceFile } from "./project.js";
import { Resolver } from "./resolve.js";
import type { Confidence, Severity, Unread } from "./types.js";

/** Signs that a file is part of the Electron app itself. */
export const ELECTRON_CODE = /["'`]electron(\/\w+)?["'`]|BrowserWindow|ipcRenderer|webPreferences/;

export interface RawFinding {
  ruleId: string;
  severity: Severity;
  confidence: Confidence;
  message: string;
  file: SourceFile;
  offset: number;
}

/** A position, not a node: a node would keep the whole syntax tree of its file in memory. */
export interface Place {
  file: SourceFile;
  at: number;
}

/** What the scan has seen so far. Rules about something missing read this at the end. */
export interface Facts {
  windows: Place[];
  remoteContent?: Place;
  webviewTag?: Place;
  attachGuard: boolean;
  navigationGuard: boolean;
  openHandler: boolean;
  permissionHandler: boolean;
  cspInCode: boolean;
  /** The header name is compared somewhere, so the code may change it in a way that was not read. */
  cspCompared: boolean;
  sandboxAll: boolean;
  ipcHandlers: number;
  ipcUnchecked: Place[];
  openChannels: Map<SourceFile, { at: number; methods: Set<string> }>;
}

export class Context {
  readonly resolver: Resolver;
  readonly findings: RawFinding[] = [];
  readonly unread: Unread[] = [];
  readonly policiesSeen = new Set<string>();
  readonly facts: Facts = {
    windows: [],
    attachGuard: false,
    navigationGuard: false,
    openHandler: false,
    permissionHandler: false,
    cspInCode: false,
    cspCompared: false,
    sandboxAll: false,
    ipcHandlers: 0,
    ipcUnchecked: [],
    openChannels: new Map(),
  };

  constructor(
    readonly project: Project,
    /** Major version of Electron, if known. */
    readonly major: number | undefined,
  ) {
    this.resolver = new Resolver(project);
  }

  report(ruleId: string, severity: Severity, confidence: Confidence, message: string, file: SourceFile, at: Node | number): void {
    const offset = typeof at === "number" ? at : at.start;
    if (this.findings.some((f) => f.ruleId === ruleId && f.file === file && f.offset === offset)) return;
    this.findings.push({ ruleId, severity, confidence, message, file, offset });
  }

  couldNotRead(file: SourceFile, node: Node, what: string): void {
    const { line } = file.position(node.start);
    if (!this.unread.some((u) => u.file === file.path && u.line === line && u.what === what)) this.unread.push({ file: file.path, line, what });
  }
}
