import { isConditional, keyName, unwrap, type Node } from "../ast.js";
import type { Context } from "../context.js";
import type { SourceFile } from "../project.js";
import type { Value } from "../resolve.js";
import type { Confidence, Severity } from "../types.js";

type Read = { value: boolean | string | undefined; sure: boolean; node: Node; file: SourceFile } | { unread: true; node: Node; file: SourceFile };
type Prefs = Map<string, Read>;

const WATCHED = new Set([
  "nodeIntegration",
  "nodeIntegrationInWorker",
  "nodeIntegrationInSubFrames",
  "contextIsolation",
  "sandbox",
  "webSecurity",
  "allowRunningInsecureContent",
  "experimentalFeatures",
  "enableBlinkFeatures",
  "enableRemoteModule",
  "webviewTag",
]);

/** The value that weakens a setting. Used when only one side of a condition can be read. */
const WEAK: Record<string, unknown> = { contextIsolation: false, sandbox: false, webSecurity: false };

function read(v: Value, key: string): { value: boolean | string | undefined; sure: boolean } | undefined {
  if (v.t === "literal") return { value: v.v as boolean, sure: true };
  if (v.t === "either") {
    const a = read(v.a, key);
    const b = read(v.b, key);
    const weak = key in WEAK ? WEAK[key] : true;
    for (const side of [a, b]) if (side && (side.value === weak || (key === "enableBlinkFeatures" && side.value))) return { value: side.value, sure: !!a && !!b && a.value === b.value };
    if (a && b) return { value: a.value, sure: false };
  }
  return undefined;
}

/** Reads a webPreferences object with its spreads. The last write of a name wins, as at run time. */
function collect(ctx: Context, obj: Node, file: SourceFile, out: Prefs, sure: boolean, depth = 0): boolean {
  let whole = true;
  for (const p of obj.properties) {
    if (p.type === "SpreadElement") {
      const v = ctx.resolver.eval(p.argument, file);
      const parts = v.t === "either" ? [v.a, v.b] : [v];
      let any = false;
      for (const part of parts) {
        if (part.t !== "object" || depth > 6) continue;
        any = true;
        if (!collect(ctx, part.node, part.file, out, sure && parts.length === 1, depth + 1)) whole = false;
      }
      if (!any) whole = false;
      continue;
    }
    const key = keyName(p);
    if (!key || !WATCHED.has(key)) continue;
    const r = p.type === "ObjectMethod" ? undefined : read(ctx.resolver.eval(p.value, file), key);
    out.set(key, r ? { value: r.value, sure: r.sure && sure, node: p, file } : { unread: true, node: p, file });
  }
  return whole;
}

const seen = new WeakMap<Context, Set<string>>();

function judge(ctx: Context, obj: Node, file: SourceFile): void {
  const done = seen.get(ctx) ?? new Set<string>();
  seen.set(ctx, done);
  const id = `${file.path}:${obj.start}`;
  if (done.has(id)) return;
  done.add(id);

  const prefs: Prefs = new Map();
  const whole = collect(ctx, obj, file, prefs, true);
  const get = (key: string): Read | undefined => prefs.get(key);
  const is = (key: string, v: boolean): boolean => {
    const r = get(key);
    return !!r && !("unread" in r) && r.value === v;
  };
  const say = (rule: string, sev: Severity, key: string, message: string, conf?: Confidence): void => {
    const r = get(key)!;
    if ("unread" in r) return;
    ctx.report(rule, sev, conf ?? (r.sure ? "certain" : "review"), r.sure ? message : `${message} Only in some cases, depending on a condition.`, r.file, r.node);
  };

  for (const [key, r] of prefs) if ("unread" in r) ctx.couldNotRead(r.file, r.node, key);
  if (!whole) ctx.couldNotRead(file, obj, "part of webPreferences");

  const isolationOff = is("contextIsolation", false) || (!get("contextIsolation") && whole && (ctx.major ?? 99) < 12);
  const isolationUnknown = !get("contextIsolation") ? !whole : "unread" in get("contextIsolation")!;
  if (is("nodeIntegration", true)) {
    if (isolationOff) say("node-integration", "high", "nodeIntegration", "Pages in this window get full Node.js access: nodeIntegration is on and context isolation is off.");
    else if (isolationUnknown) say("node-integration", "high", "nodeIntegration", "nodeIntegration is on. Pages get full Node.js access unless context isolation is on, which could not be read here.", "review");
    else say("node-integration", "low", "nodeIntegration", "nodeIntegration is on. Context isolation keeps Node.js away from the page itself, but this setting turns off the sandbox.");
  }
  if (is("nodeIntegrationInWorker", true) && !is("nodeIntegration", true)) say("node-integration", "medium", "nodeIntegrationInWorker", "Web workers in this window get Node.js access.");
  if (is("nodeIntegrationInSubFrames", true)) say("node-integration", "low", "nodeIntegrationInSubFrames", "The preload script also runs in every iframe, including third-party ones.");
  if (is("contextIsolation", false)) say("context-isolation", "high", "contextIsolation", "contextIsolation is off, so the page can tamper with the preload script.");
  else if (isolationOff) ctx.report("context-isolation", "high", "certain", `contextIsolation is not set, and Electron ${ctx.major} leaves it off by default.`, file, obj);
  if (is("sandbox", false) && !is("nodeIntegration", true)) say("sandbox", "medium", "sandbox", "sandbox is off for this window.");
  if (is("webSecurity", false)) say("web-security", "high", "webSecurity", "webSecurity is off, so the same-origin policy does not apply in this window.");
  if (is("allowRunningInsecureContent", true)) say("insecure-content", "medium", "allowRunningInsecureContent", "HTTPS pages in this window may run scripts loaded over plain HTTP.");
  if (is("experimentalFeatures", true)) say("experimental-features", "low", "experimentalFeatures", "All experimental Chromium features are on in this window.");
  const blink = get("enableBlinkFeatures");
  if (blink && !("unread" in blink) && blink.value) say("experimental-features", "low", "enableBlinkFeatures", `Extra Blink features are on: ${blink.value}.`);
  if (is("enableRemoteModule", true) && (ctx.major ?? 0) < 14) say("remote-module", "high", "enableRemoteModule", "The remote module is on for this window.");
  if (is("webviewTag", true)) ctx.facts.webviewTag ??= { file: get("webviewTag")!.file, at: get("webviewTag")!.node.start };
}

export function visitWindows(ctx: Context, file: SourceFile, n: Node): void {
  if (n.type === "ObjectProperty" && keyName(n) === "webPreferences") {
    const v = ctx.resolver.eval(n.value, file);
    for (const side of v.t === "either" ? [v.a, v.b] : [v]) if (side.t === "object") judge(ctx, side.node, side.file);
    if (v.t === "unknown" || v.t === "param" || v.t === "module") if (n.parent?.type === "ObjectExpression") ctx.couldNotRead(file, n, "webPreferences");
  }
  if (n.type === "AssignmentExpression" && n.left.type === "MemberExpression") {
    const key = keyName(n.left);
    const owner = unwrap(n.left.object);
    if (key === "webPreferences") {
      const v = ctx.resolver.eval(n.right, file);
      if (v.t === "object") judge(ctx, v.node, v.file);
    } else if (key && WATCHED.has(key) && (keyName(owner) === "webPreferences" || (owner.type === "Identifier" && /^web_?preferences$/i.test(owner.name)))) {
      const r = read(ctx.resolver.eval(n.right, file), key);
      if (!r) return ctx.couldNotRead(file, n, key);
      const weak = key in WEAK ? WEAK[key] : true;
      if (r.value !== weak) return;
      const rule: Record<string, [string, Severity]> = {
        nodeIntegration: ["node-integration", "high"],
        contextIsolation: ["context-isolation", "high"],
        sandbox: ["sandbox", "medium"],
        webSecurity: ["web-security", "high"],
        allowRunningInsecureContent: ["insecure-content", "medium"],
        experimentalFeatures: ["experimental-features", "low"],
      };
      const hit = rule[key];
      if (hit) ctx.report(hit[0], hit[1], r.sure && !isConditional(n) ? "certain" : "review", `${key} is set to ${r.value} on the options of a window or webview.`, file, n);
    }
  }
  if (n.type === "NewExpression") {
    const name = ctx.resolver.electron(n.callee, file);
    if (name && /^(BrowserWindow|BrowserView|WebContentsView)$/.test(name)) {
      ctx.facts.windows.push({ file, at: n.start });
      if ((ctx.major ?? 99) < 12) {
        const o = n.arguments[0] ? ctx.resolver.eval(n.arguments[0], file) : undefined;
        if (!o || (o.t === "object" && !ctx.resolver.property(o.node, o.file, "webPreferences") && !o.node.properties.some((p: Node) => p.type === "SpreadElement")))
          ctx.report("context-isolation", "high", "certain", `This window has no webPreferences, and Electron ${ctx.major} leaves context isolation off by default.`, file, n);
      }
    }
  }
  if (n.type === "ClassDeclaration" || n.type === "ClassExpression") {
    if (n.superClass && ctx.resolver.electron(n.superClass, file) === "BrowserWindow") ctx.facts.windows.push({ file, at: n.start });
  }
  if (n.type === "CallExpression") {
    const callee = unwrap(n.callee);
    const name = keyName(callee) ?? callee.name;
    if (name === "enableSandbox" && ctx.resolver.electron(callee, file) === "app.enableSandbox") ctx.facts.sandboxAll = true;
    if (n.arguments.length === 1 && file.mentions("@electron/remote")) {
      const v = ctx.resolver.eval(callee, file);
      if (v.t === "module" && v.source === "@electron/remote/main" && v.path.at(-1) === "enable")
        ctx.report("remote-module", "medium", "certain", "@electron/remote is turned on for this window, so its page can call main process objects.", file, n);
    }
  }
}
