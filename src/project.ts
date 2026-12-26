import { existsSync, lstatSync, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, extname, join, posix, relative, resolve, sep } from "node:path";
import { readAsar } from "./asar.js";
import { parseCode, type Node } from "./ast.js";
import { findRuntime, safeList } from "./runtime.js";
import type { Runtime, ScanOptions } from "./types.js";

const CODE = /\.(js|jsx|mjs|cjs|ts|tsx|mts|cts|vue|svelte|html?|ejs|hbs)$/i;
const CONFIG = /(^|\/)(package\.json|electron-builder[\w.-]*\.(ya?ml|json5?|[cm]?[jt]s)|forge\.config\.[cm]?[jt]s)$/i;
const LOCK = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$/;
const MAX_FILE = 40 * 1024 * 1024;

const SKIP_ALWAYS = new Set(["node_modules", ".git", ".hg", ".svn", ".yarn", ".pnpm-store", "bower_components", ".cache"]);
const SKIP_OUTPUT = new Set(["dist", "out", "release", "releases", "coverage", ".next", ".vite", ".webpack", "storybook-static", "docs", "website"]);
const TESTS = /(^|\/)(tests?|__tests__|__mocks__|e2e|spec|specs|fixtures?|cypress|playwright|stories)\/|[.-](test|spec|stories|e2e)\.[\w.]+$/i;

export class SourceFile {
  private _text?: string;
  private _ast?: Node | null;
  private _starts?: number[];
  error?: string;
  constructor(
    readonly path: string,
    private readonly load: () => string,
  ) {}
  get ext(): string {
    return extname(this.path).slice(1).toLowerCase();
  }
  get isMarkup(): boolean {
    return /^(html?|vue|svelte|ejs|hbs)$/.test(this.ext);
  }
  get text(): string {
    return (this._text ??= this.load());
  }
  /** The syntax tree. For HTML, Vue and Svelte only the scripts are parsed, at their real positions. */
  get ast(): Node | undefined {
    if (this._ast === undefined) {
      // Templates are not valid scripts until they are filled in, so only their tags are read.
      const code = /^(ejs|hbs)$/.test(this.ext) ? "" : this.isMarkup ? onlyScripts(this.text) : this.text;
      const r = code.trim() === "" ? { ast: undefined } : parseCode(code, /^html?$/.test(this.ext) ? "js" : this.ext);
      if ("error" in r && r.error) this.error = r.error;
      this._ast = r.ast ?? null;
    }
    return this._ast ?? undefined;
  }
  /** Lets go of a large syntax tree. It is parsed again if another file imports from this one. */
  release(): void {
    if (this.text.length > 500_000) this._ast = undefined;
  }
  private readonly words = new Map<string, boolean>();
  /** Whether the text holds a word, remembered because rules ask on every call. */
  mentions(word: string): boolean {
    let hit = this.words.get(word);
    if (hit === undefined) this.words.set(word, (hit = this.text.includes(word)));
    return hit;
  }
  position(offset: number): { line: number; column: number } {
    if (!this._starts) {
      this._starts = [0];
      for (let i = this.text.indexOf("\n"); i >= 0; i = this.text.indexOf("\n", i + 1)) this._starts.push(i + 1);
    }
    let lo = 0;
    let hi = this._starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this._starts[mid]! <= offset) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, column: offset - this._starts[lo]! + 1 };
  }
  lineText(line: number): string {
    this.position(0);
    const s = this._starts![line - 1];
    if (s === undefined) return "";
    const e = this._starts![line] ?? this.text.length + 1;
    return this.text.slice(s, e - 1).replace(/\r$/, "");
  }
}

function blank(s: string): string {
  return s.replace(/[^\r\n]/g, " ");
}

/** Keeps script bodies where they are and blanks the rest, so line numbers stay right. */
function onlyScripts(html: string): string {
  let out = "";
  let last = 0;
  const re = /<!--[\s\S]*?-->|<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  for (let m = re.exec(html); m; m = re.exec(html)) {
    if (m[2] === undefined || /type\s*=\s*["']?(application\/(ld\+)?json|text\/(template|x-|html)|importmap)/i.test(m[1] ?? "")) continue;
    const start = m.index + m[0].indexOf(">", 7) + 1;
    out += blank(html.slice(last, start)) + m[2] + ";";
    last = start + m[2].length + 1;
  }
  return out + blank(html.slice(last));
}

export interface Project {
  root: string;
  kind: "source" | "build" | "asar";
  files: Map<string, SourceFile>;
  configs: SourceFile[];
  locks: SourceFile[];
  runtime: Runtime;
}

const toPosix = (p: string): string => p.split(sep).join("/");

export function loadProject(input: string, opts: ScanOptions = {}): Project {
  const root = resolve(input);
  if (!existsSync(root)) throw new Error(`no such file or directory: ${input}`);
  const p: Project = { root, kind: "source", files: new Map(), configs: [], locks: [], runtime: {} };
  const skip = (path: string): boolean => (opts.excludePaths ?? []).some((g) => glob(g).test(path));
  const add = (path: string, load: () => string, asarred: boolean): void => {
    if (skip(path)) return;
    const f = new SourceFile(path, load);
    if (LOCK.test(path)) p.locks.push(f);
    else if (CONFIG.test(path)) p.configs.push(f);
    if (!CODE.test(path) || /\.d\.[cm]?ts$/.test(path)) return;
    if (!asarred && !opts.includeTests && TESTS.test(path)) return;
    p.files.set(path, f);
  };

  if (statSync(root).isFile()) {
    if (/\.asar$/i.test(root)) {
      p.kind = "asar";
      addAsar(root, "", add);
      return p;
    }
    if (!CODE.test(root)) throw new Error(`cannot scan ${basename(root)}: give a project folder, an unpacked build, a macOS .app or an .asar file`);
    add(basename(root), () => readFileSync(root, "utf8"), true);
    return p;
  }

  const build = findBuild(root);
  if (build) {
    p.kind = "build";
    p.runtime = findRuntime(build.app);
    const label = toPosix(relative(root, build.resources));
    const at = (name: string): string => (label ? `${label}/${name}` : name);
    const res = safeList(build.resources).filter((n) => /\.asar$/i.test(n) && !/^node_modules/.test(n));
    for (const name of res) addAsar(join(build.resources, name), at(name), add);
    if (existsSync(join(build.resources, "app"))) addDir(join(build.resources, "app"), at("app"), add, () => false);
    return p;
  }
  addDir(root, "", add, (name) => SKIP_OUTPUT.has(name));
  return p;
}

function addAsar(file: string, label: string, add: (path: string, load: () => string, asarred: boolean) => void): void {
  for (const e of readAsar(file)) {
    if (/(^|\/)node_modules\//.test(e.path) || e.size > MAX_FILE) continue;
    if (CODE.test(e.path) || CONFIG.test(e.path)) add(label ? `${label}/${e.path}` : e.path, () => e.read().toString("utf8"), true);
  }
}

function addDir(dir: string, label: string, add: (path: string, load: () => string, asarred: boolean) => void, skipDir: (name: string) => boolean): void {
  const stack: [string, string][] = [[dir, label]];
  while (stack.length) {
    const [d, rel] = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? 1 : -1))) {
      const path = rel ? `${rel}/${e.name}` : e.name;
      const full = join(d, e.name);
      // Links are not followed: they could lead out of the folder.
      if (e.isDirectory()) {
        if (!SKIP_ALWAYS.has(e.name) && !skipDir(e.name)) stack.push([full, path]);
      } else if (e.isFile() && (CODE.test(e.name) || CONFIG.test(path) || LOCK.test(path)) && lstatSync(full).size <= MAX_FILE) {
        add(path, () => readFileSync(full, "utf8"), !!label);
      }
    }
  }
}

/** Finds the resources folder of a packaged app: a macOS bundle, or a Windows or Linux folder. */
function findBuild(root: string): { app: string; resources: string } | undefined {
  const has = (r: string): boolean => existsSync(join(r, "app.asar")) || existsSync(join(r, "app", "package.json"));
  const check = (d: string): { app: string; resources: string } | undefined => {
    for (const r of [join(d, "Contents", "Resources"), join(d, "resources")]) if (has(r)) return { app: d, resources: r };
    return undefined;
  };
  const direct = check(root);
  if (direct) return direct;
  if (existsSync(join(root, "package.json"))) return undefined;
  let level = [root];
  for (let depth = 0; depth < 4; depth++) {
    const next: string[] = [];
    for (const d of level) {
      for (const n of safeList(d)) {
        const full = join(d, n);
        try {
          if (!lstatSync(full).isDirectory() || SKIP_ALWAYS.has(n)) continue;
        } catch {
          continue;
        }
        const hit = check(full);
        if (hit) return hit;
        next.push(full);
      }
    }
    level = next.slice(0, 500);
  }
  return undefined;
}

export function glob(g: string): RegExp {
  const body = g
    .replace(/^\.?\//, "")
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\/?|\*|\?/g, (m) => (m === "*" ? "[^/]*" : m === "?" ? "[^/]" : ".*"));
  return new RegExp(`^(?:${body})(?:$|/)`);
}

const TRY = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", "/index.ts", "/index.tsx", "/index.js", "/index.mjs", "/index.cjs"];

/** Finds the project file an import points at. Aliases such as "@/x" match by path ending, if exactly one file fits. */
export function resolveImport(p: Project, from: SourceFile, spec: string): SourceFile | undefined {
  const tryBase = (base: string): SourceFile | undefined => {
    for (const s of TRY) {
      const f = p.files.get(base + s);
      if (f) return f;
    }
    const swapped = base.replace(/\.([cm]?)js(x?)$/, ".$1ts$2");
    return swapped !== base ? p.files.get(swapped) ?? p.files.get(swapped + "x") : undefined;
  };
  if (/^\.\.?(\/|$)/.test(spec)) return tryBase(posix.normalize(posix.join(dirname(from.path), spec)));
  const m = /^(?:@|~|#|@[\w-]+)\/(.+)$/.exec(spec);
  if (!m) return undefined;
  const hits = new Set<SourceFile>();
  for (const s of TRY) {
    const end = `/${m[1]}${s}`;
    for (const [path, f] of p.files) if (path.endsWith(end) || path === end.slice(1)) hits.add(f);
    if (hits.size) break;
  }
  return hits.size === 1 ? [...hits][0] : undefined;
}
