import { enclosingFunction, isConditional, keyName, lookup, unwrap, walk, type Node } from "../ast.js";
import type { Context } from "../context.js";
import type { SourceFile } from "../project.js";
import { returns } from "../resolve.js";
import type { Value } from "../resolve.js";

const LOCAL = /^https?:\/\/(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|[\w-]+\.localhost)(?=[:/?#]|$)/i;
/** A URL start that already fixes the scheme, and for the web the host too. */
const FIXED = /^(https?:\/\/[^/?#\s]+([/?#]|$)|(?!https?:|file:|javascript:|data:)[a-z][\w+.-]+:)/i;
/** Signs that the code around a call looks at the scheme or host of a URL. */
const CHECKS = /\.protocol\b|\.hostname\b|\.origin\b|startsWith\(\s*["'`](https?|mailto)|\^\(?\??:?\(?https?|["'`]https?:["'`]|\b(is|has|check|assert|ensure|validate|sanitize|allow)\w*(url|uri|link|scheme|protocol|external|safe|allowed|trusted|valid)\w*\s*\(|\b\w*safe\w*ur[il]\w*\(|ur[il]\w*\.test\(|\ballowed\w*\.(includes|has|test|some)\b/i;

export const isLocalUrl = (u: string): boolean => LOCAL.test(u);

export function sides(v: Value): Value[] {
  return v.t === "either" ? [...sides(v.a), ...sides(v.b)] : [v];
}

export function visitNavigation(ctx: Context, file: SourceFile, n: Node): void {
  if (n.type !== "CallExpression" && n.type !== "OptionalCallExpression") return;
  const callee = unwrap(n.callee);
  const method = keyName(callee);
  const arg = n.arguments[0];

  if ((method === "on" || method === "once" || method === "addListener") && arg?.type === "StringLiteral") {
    if (arg.value === "will-navigate" || arg.value === "will-frame-navigate") ctx.facts.navigationGuard = true;
    if (arg.value === "will-attach-webview") ctx.facts.attachGuard = true;
    if (arg.value === "new-window" && (ctx.major ?? 99) < 22) ctx.facts.openHandler = true;
  }

  if (method === "setWindowOpenHandler" && arg) {
    ctx.facts.openHandler = true;
    const fn = ctx.resolver.eval(arg, file);
    if (fn.t === "function") {
      const actions = returns(fn.node).map((r) => ctx.resolver.member(ctx.resolver.eval(r, fn.file), "action"));
      if (actions.length && actions.every((a) => a.t === "literal" && a.v === "allow"))
        ctx.report("window-open", "medium", "certain", "This handler allows every new window, whatever its URL.", file, n);
    }
  }

  if (method === "loadURL" && arg) {
    for (const v of sides(ctx.resolver.eval(arg, file))) {
      const url = v.t === "literal" ? String(v.v) : v.t === "text" ? v.prefix : "";
      if (!/^https?:\/\//i.test(url) || LOCAL.test(url)) continue;
      ctx.facts.remoteContent ??= { file, at: n.start };
      if (/^http:\/\/./i.test(url)) ctx.report("insecure-url", "high", isConditional(n) ? "review" : "certain", `This window loads ${url.slice(0, 80)} without encryption.`, file, n);
    }
  }

  const named = method ?? (callee.type === "Identifier" && /openExternal/i.test(callee.name) ? "openExternal" : undefined);
  if (named === "openExternal" && arg) {
    const shell = callee.type === "Identifier" ? undefined : unwrap(callee.object);
    if (ctx.resolver.electron(callee, file) === "shell.openExternal" || (shell && (keyName(shell) === "shell" || shell.name === "shell"))) openExternal(ctx, file, n, arg);
  }
}

function openExternal(ctx: Context, file: SourceFile, call: Node, arg: Node): void {
  const values = sides(ctx.resolver.eval(arg, file));
  const open = values.filter((v) => !(v.t === "literal" || (v.t === "text" && FIXED.test(v.prefix))));
  if (open.length === 0) return;

  // Look at the code around the call: the functions that contain it, and any `if` it depends on.
  let fn = enclosingFunction(call);
  for (let i = 0; fn && i < 3; i++, fn = enclosingFunction(fn)) {
    const before = file.text.slice(fn.start, call.end);
    if (before.length < 6000 && CHECKS.test(before)) return;
  }

  const helper = checkedByHelper(ctx, file, call);
  if (helper === "yes") return;
  const from = helper ? undefined : origin(ctx, file, arg);
  if (from) ctx.report("open-external", "medium", "certain", `The URL comes from ${from} and reaches shell.openExternal without a scheme check.`, file, call);
  else ctx.report("open-external", "medium", "review", "The URL passed to shell.openExternal is not fixed, and no scheme check was found next to it.", file, call);
}

/**
 * Looks for a condition on the call that depends on what a function said about a value, as in
 * `const r = check(url); if (r.ok) shell.openExternal(r.url)`. "yes" when that function looks at the
 * scheme or host, "maybe" when it does not or cannot be read.
 */
function checkedByHelper(ctx: Context, file: SourceFile, call: Node): "yes" | "maybe" | undefined {
  /** Conditions on the call, and whether each has to hold or to fail for the call to run. */
  const tests: { test: Node; holds: boolean }[] = [];
  const fn = enclosingFunction(call);
  if (!fn) return undefined;
  for (let c = call, p = call.parent; p && c !== fn; c = p, p = p.parent) {
    if ((p.type === "IfStatement" || p.type === "ConditionalExpression") && c !== p.test) tests.push({ test: p.test, holds: c === p.consequent });
    if (p.type === "LogicalExpression" && c === p.right) tests.push({ test: p.left, holds: p.operator === "&&" });
    if (p.type === "BlockStatement") for (const s of p.body) if (s.type === "IfStatement" && s.end <= call.start && leaves(s.consequent)) tests.push({ test: s.test, holds: false });
  }
  // The names the URL goes by: in the call itself, and in what those were made from.
  const names = new Set<string>();
  const collect = (n: Node, deeper: boolean): void =>
    walk(n, (m) => {
      if (m.type !== "Identifier" || (m.parent?.type === "MemberExpression" && m.parent.property === m && !m.parent.computed)) return;
      names.add(m.name);
      const init = deeper ? lookup(m.name, m)?.init : undefined;
      if (init) collect(init, false);
    });
  collect(call.arguments[0], true);
  const about = (a: Node): boolean => {
    while (a?.type === "MemberExpression") a = a.object;
    return a?.type === "Identifier" && names.has(a.name);
  };
  let found: "yes" | "maybe" | undefined;
  const asked = (n: Node): void => {
    if (n.type !== "CallExpression" || !n.arguments.some(about)) return;
    const f = ctx.resolver.eval(n.callee, file);
    if (f.t === "function" && CHECKS.test(f.file.text.slice(f.node.start, f.node.end))) found = "yes";
    else found ??= "maybe";
  };
  for (const { test, holds } of tests)
    walk(test, (n) => {
      // `if (mine(url)) return; open(url)` opens exactly what the check did not accept.
      if (!accepts(n, test, holds)) return;
      asked(n);
      const init = n.type === "Identifier" ? unwrap(lookup(n.name, n)?.init) : undefined;
      if (init) asked(init);
    });
  return found;
}

/** Whether the call runs when this part of the condition says yes. A comparison can go either way. */
function accepts(n: Node, test: Node, holds: boolean): boolean {
  let yes = holds;
  for (let c = n; c !== test; c = c.parent) {
    if (c.parent.type === "BinaryExpression") return true;
    if (c.parent.type === "UnaryExpression" && c.parent.operator === "!") yes = !yes;
  }
  return yes;
}

/** True for a statement that ends the function: `return`, `throw`, or a block that ends with one. */
function leaves(s: Node): boolean {
  if (s.type === "BlockStatement") return s.body.length > 0 && leaves(s.body.at(-1));
  return s.type === "ReturnStatement" || s.type === "ThrowStatement";
}

/** Names the outside source a value comes from, if it is a parameter of a handler that pages can trigger. */
function origin(ctx: Context, file: SourceFile, arg: Node): string | undefined {
  let found: string | undefined;
  walk(arg, (n) => {
    if (found || n.type !== "Identifier") return;
    const b = lookup(n.name, n);
    let param = b?.param;
    if (!param && b?.init) walk(b.init, (m) => (m.type === "Identifier" && m !== n ? (param ??= lookup(m.name, m)?.param) : undefined));
    const fn = param?.parent;
    const call = fn?.parent;
    if (call?.type !== "CallExpression") return;
    const name = keyName(unwrap(call.callee));
    const ev = call.arguments[0]?.type === "StringLiteral" ? call.arguments[0].value : "";
    if (name === "setWindowOpenHandler") found = "a link in the page";
    else if (/^(will-navigate|new-window|will-frame-navigate|did-create-window)$/.test(ev)) found = "a page navigation";
    else if ((name === "handle" || name === "on" || name === "handleOnce") && /ipcMain|\bipc\b/.test(ctx.resolver.electron(unwrap(call.callee).object, file) ?? "") && fn.params[0] !== param) found = "an IPC message";
  });
  return found;
}

export function finishNavigation(ctx: Context): void {
  const f = ctx.facts;
  const first = f.windows[0];
  if (f.webviewTag && !f.attachGuard) ctx.report("webview-unguarded", "medium", "certain", "webviewTag is on and no will-attach-webview listener was found.", f.webviewTag.file, f.webviewTag.at);
  if (!first) return;
  const remote = !!(f.remoteContent ?? f.webviewTag);
  const spot = f.remoteContent ?? first;
  const tail = remote ? "This app shows content from the web." : "No window was seen loading a web address, so the risk is lower.";
  if (!f.navigationGuard) ctx.report("navigation", remote ? "medium" : "low", "certain", `No will-navigate listener was found. ${tail}`, spot.file, spot.at);
  if (!f.openHandler) ctx.report("window-open", remote ? "medium" : "low", "certain", `No setWindowOpenHandler call was found. ${tail}`, spot.file, spot.at);
  if (!f.permissionHandler) ctx.report("permission-handler", remote ? "medium" : "low", "certain", `No setPermissionRequestHandler call was found. ${tail}`, spot.file, spot.at);
}
