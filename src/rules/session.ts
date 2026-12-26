import { enclosingFunction, isConditional, keyName, unwrap, walk, type Node } from "../ast.js";
import type { Context } from "../context.js";
import type { SourceFile } from "../project.js";
import type { Severity } from "../types.js";
import { sides } from "./navigation.js";

export const SWITCHES: Record<string, [Severity, string]> = {
  "no-sandbox": ["medium", "turns off the Chromium sandbox for the whole app"],
  "disable-web-security": ["high", "turns off the same-origin policy for the whole app"],
  "ignore-certificate-errors": ["high", "accepts every invalid HTTPS certificate"],
  "allow-running-insecure-content": ["medium", "lets HTTPS pages run scripts loaded over plain HTTP"],
  "disable-site-isolation-trials": ["medium", "puts pages from different sites in one process"],
  "unsafely-treat-insecure-origin-as-secure": ["medium", "treats a plain HTTP site as secure"],
  "remote-debugging-port": ["medium", "opens a debugging port that other programs on the computer can use to control the app"],
};

/** Calls of one parameter of a function with a given literal. */
function answers(ctx: Context, file: SourceFile, fn: Node, param: Node, yes: (v: unknown) => boolean): { sure: Node[]; maybe: Node[]; other: number } {
  const out = { sure: [] as Node[], maybe: [] as Node[], other: 0 };
  if (param?.type !== "Identifier") return out;
  walk(fn.body, (n) => {
    if (n.type !== "CallExpression" || n.callee.name !== param.name) return;
    const v = n.arguments[0] ? ctx.resolver.eval(n.arguments[0], file) : undefined;
    if (v?.t === "literal" && yes(v.v)) (isConditional(n) || enclosingFunction(n) !== fn || afterEarlyReturn(fn, n) ? out.maybe : out.sure).push(n);
    else out.other++;
  });
  return out;
}

/** True when a `return` under a condition comes before the node, so the node does not always run. */
function afterEarlyReturn(fn: Node, node: Node): boolean {
  let hit = false;
  walk(fn.body, (n) => {
    if (n.type === "ReturnStatement" && n.start < node.start && n.end <= node.start && enclosingFunction(n) === fn && isConditional(n)) hit = true;
  });
  return hit;
}

export function visitSession(ctx: Context, file: SourceFile, n: Node): void {
  if (n.type === "AssignmentExpression" && n.left.type === "MemberExpression" && keyName(n.left) === "ELECTRON_DISABLE_SECURITY_WARNINGS") {
    const v = ctx.resolver.eval(n.right, file);
    if (v.t !== "literal" || (v.v && v.v !== "false")) ctx.report("warnings-disabled", "note", "certain", "ELECTRON_DISABLE_SECURITY_WARNINGS is set here.", file, n);
  }
  if (n.type === "ObjectProperty" && keyName(n) === "bypassCSP") {
    const v = ctx.resolver.eval(n.value, file);
    if (v.t === "literal" && v.v === true) ctx.report("custom-protocol", "medium", "certain", "A custom scheme is registered with bypassCSP.", file, n);
  }
  if (n.type !== "CallExpression" && n.type !== "OptionalCallExpression") return;
  const method = keyName(unwrap(n.callee));
  const [a, b] = n.arguments;
  if (!a) return;

  if (method === "setPermissionRequestHandler") {
    const h = ctx.resolver.eval(a, file);
    if (h.t === "literal" && h.v === null) return;
    ctx.facts.permissionHandler = true;
    if (h.t === "function") {
      const r = answers(ctx, h.file, h.node, h.node.params[2], (v) => v === true);
      if (r.sure.length && !r.other && !r.maybe.length) ctx.report("permission-handler", "medium", "certain", "This handler grants every permission to every page.", file, n);
    }
  }

  if (method === "setCertificateVerifyProc") {
    const h = ctx.resolver.eval(a, file);
    if (h.t === "function") {
      const r = answers(ctx, h.file, h.node, h.node.params[1], (v) => v === 0);
      if (r.sure.length && isConditional(n)) ctx.report("certificate-errors", "medium", "review", "This verify function accepts every certificate. It is set only under a condition, so check when that is.", h.file, r.sure[0]);
      else if (r.sure.length) ctx.report("certificate-errors", "high", "certain", "This verify function accepts every certificate.", h.file, r.sure[0]);
      else if (r.maybe.length) ctx.report("certificate-errors", "medium", "review", "This verify function accepts certificates Chromium would refuse, under a condition. Check that the condition is strict.", h.file, r.maybe[0]);
    }
  }

  if ((method === "on" || method === "once") && a.type === "StringLiteral" && a.value === "certificate-error" && b) {
    const h = ctx.resolver.eval(b, file);
    if (h.t === "function") {
      // app: (event, webContents, url, error, certificate, callback); webContents: (event, url, error, certificate, callback)
      for (const p of h.node.params.slice(4, 6)) {
        const r = answers(ctx, h.file, h.node, p, (v) => v === true);
        if (r.sure.length && isConditional(n)) ctx.report("certificate-errors", "medium", "review", "Every invalid certificate is accepted here. The listener is added only under a condition, so check when that is.", h.file, r.sure[0]);
        else if (r.sure.length) ctx.report("certificate-errors", "high", "certain", "Every invalid certificate is accepted here.", h.file, r.sure[0]);
        else if (r.maybe.length) ctx.report("certificate-errors", "medium", "review", "Invalid certificates are accepted here under a condition. Check that the condition is strict.", h.file, r.maybe[0]);
      }
    }
  }

  if (method === "appendSwitch" || method === "appendArgument") {
    for (const v of sides(ctx.resolver.eval(a, file))) {
      if (v.t !== "literal" || typeof v.v !== "string") continue;
      const name = v.v.replace(/^--/, "").split("=")[0]!;
      const hit = SWITCHES[name];
      if (hit) ctx.report("dangerous-switch", hit[0], isConditional(n) ? "review" : "certain", `--${name} ${hit[1]}.${isConditional(n) ? " It is set under a condition." : ""}`, file, n);
      if (name === "disable-features" && b) {
        const f = ctx.resolver.eval(b, file);
        if (f.t === "literal" && /IsolateOrigins|site-per-process/i.test(String(f.v))) ctx.report("dangerous-switch", "medium", isConditional(n) ? "review" : "certain", "This turns off site isolation, so pages from different sites share a process.", file, n);
      }
    }
  }

  if ((method === "executeJavaScript" || method === "executeJavaScriptInIsolatedWorld") && a) {
    const code = method === "executeJavaScript" ? a : b;
    if (!code || code.type === "ArrayExpression") return;
    if (sides(ctx.resolver.eval(code, file)).every((v) => v.t === "literal")) return;
    if (escaped(code)) return;
    ctx.report("execute-javascript", "medium", "review", "The code to run is put together from values. Check that none of them can come from outside.", file, n);
  }
}

/** True for a template or sum whose every value goes through JSON.stringify or is a number. */
function escaped(code: Node): boolean {
  code = unwrap(code);
  const ok = (e: Node): boolean => {
    e = unwrap(e);
    if (e.type === "StringLiteral" || e.type === "NumericLiteral") return true;
    if (e.type === "CallExpression") return (keyName(unwrap(e.callee)) === "stringify" && unwrap(e.callee).object?.name === "JSON") || e.callee.name === "Number";
    return e.type === "TemplateLiteral" || e.type === "BinaryExpression" ? escaped(e) : false;
  };
  if (code.type === "TemplateLiteral") return code.expressions.every(ok);
  if (code.type === "BinaryExpression") return ok(code.left) && ok(code.right);
  return false;
}
