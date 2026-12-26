import { isFunction, keyName, lookup, unwrap, walk, type Node } from "../ast.js";
import type { Context } from "../context.js";
import type { SourceFile } from "../project.js";
import type { Value } from "../resolve.js";

/** Values that came from a page, by variable name. False means that something may have cleaned them on the way. */
type Tainted = Map<string, boolean>;

/** Node.js and the packages apps use for the same job. */
const RUNNERS = /^(node:)?child_process$|^(@[\w-]+\/)?sudo-prompt$|^shelljs$/;
const SHELL_CALL = /^(exec|execSync)$/;
const START_CALL = /^(spawn|spawnSync|execFile|execFileSync)$/;
/** Calls that hand their input on as it is. */
const KEEPS = /^(trim|trimStart|trimEnd|toString|String|normalize|resolve|join|concat|decodeURIComponent|decodeURI|parse|format|toLowerCase|toUpperCase|slice|substring|map|filter|flat|split)$/;
/** Calls that change it in a way that may or may not be enough. */
const CHANGES = /^(replace|replaceAll|stringify)$/;
const MAX_DEPTH = 4;

/** Follows what a page sends to an IPC handler and reports it when it reaches a shell, a program name or eval. */
export function followIpcInput(ctx: Context, file: SourceFile, handler: Node): void {
  const from = handler.params.slice(1);
  if (from.length) follow(ctx, file, handler, taintParams(from, () => true), 0, new Set());
}

function taintParams(params: Node[], sure: (i: number) => boolean | undefined): Tainted {
  const names: Tainted = new Map();
  params.forEach((p, i) => {
    const s = sure(i);
    if (s !== undefined) for (const name of bound(p)) names.set(name, s);
  });
  return names;
}

/** Every variable name a pattern creates. */
function bound(p: Node): string[] {
  switch (p?.type) {
    case "Identifier":
      return [p.name];
    case "AssignmentPattern":
      return bound(p.left);
    case "RestElement":
      return bound(p.argument);
    case "ArrayPattern":
      return p.elements.flatMap(bound);
    case "ObjectPattern":
      return p.properties.flatMap((x: Node) => bound(x.type === "RestElement" ? x : x.value));
    default:
      return [];
  }
}

function follow(ctx: Context, file: SourceFile, fn: Node, names: Tainted, depth: number, seen: Set<Node>): void {
  if (seen.has(fn) || depth > MAX_DEPTH) return;
  seen.add(fn);
  for (const name of names.keys()) if (names.get(name) && compared(fn, name)) names.set(name, false);
  // Twice, so that a variable set from another one further down is seen too.
  for (let round = 0; round < 2; round++) {
    walk(fn.body, (n) => {
      const [target, value] = assignment(n);
      if (!value) return;
      const s = taint(value, names, fn);
      if (s !== undefined) for (const name of bound(target)) if (!names.has(name)) names.set(name, s && !compared(fn, name));
    });
  }
  walk(fn.body, (n) => {
    if (n.type === "NewExpression" && n.callee.name === "Function" && n.arguments.length) return code(ctx, file, n, taint(n.arguments.at(-1), names, fn));
    if (n.type !== "CallExpression" && n.type !== "OptionalCallExpression") return;
    const [first, second] = n.arguments;
    if (!first) return;
    const callee = unwrap(n.callee);
    if (callee.type === "Identifier" && callee.name === "eval" && !lookup("eval", callee)) return code(ctx, file, n, taint(first, names, fn));
    const api = nodeApi(ctx, callee, file);
    if (api && /^(node:)?vm$/.test(api.source) && /^runIn(This|New)?Context$/.test(api.name)) return code(ctx, file, n, taint(first, names, fn));
    if (api && RUNNERS.test(api.source)) {
      const shell = SHELL_CALL.test(api.name) || (START_CALL.test(api.name) && usesShell(ctx, file, n.arguments));
      if (shell) {
        const s = strongest([taint(first, names, fn), START_CALL.test(api.name) ? taint(second, names, fn) : undefined]);
        if (s !== undefined) ctx.report("ipc-command", "high", s ? "certain" : "review", `A value sent by the page becomes part of a shell command in ${api.name}${s ? "" : ", after a check or change that may not be enough"}.`, file, n);
      } else if (START_CALL.test(api.name)) {
        // Only the bare value picks the program. In join(dir, name) the folder is still fixed.
        const s = taint(first, names, fn);
        const bare = /^(Identifier|(Optional)?MemberExpression)$/.test(unwrap(first).type);
        if (s !== undefined) ctx.report("ipc-command", "high", s && bare ? "certain" : "review", `A value sent by the page ${bare ? "chooses" : "helps choose"} which program ${api.name} starts.`, file, n);
      }
      return;
    }
    // Into the app's own functions.
    const passed = n.arguments.map((a: Node) => taint(a, names, fn));
    if (!passed.some((s: boolean | undefined) => s !== undefined)) return;
    const target = ctx.resolver.eval(callee, file);
    if (target.t === "function" && isFunction(target.node) && target.node !== fn) follow(ctx, target.file, target.node, taintParams(target.node.params, (i) => passed[i]), depth + 1, seen);
  });
}

/** What a node gives a value to, and the value: a declaration, an assignment, a for...of loop or a push onto a list. */
function assignment(n: Node): [Node?, Node?] {
  if (n.type === "VariableDeclarator") return [n.id, n.init];
  if (n.type === "AssignmentExpression") return [n.left, n.right];
  if (n.type === "ForOfStatement") return [n.left.type === "VariableDeclaration" ? n.left.declarations[0].id : n.left, n.right];
  if (n.type === "CallExpression" && /^(push|unshift)$/.test(keyName(n.callee) ?? "")) return [n.callee.object, n.arguments[0]];
  return [];
}

function code(ctx: Context, file: SourceFile, at: Node, s: boolean | undefined): void {
  if (s !== undefined) ctx.report("ipc-command", "high", s ? "certain" : "review", "A value sent by the page is run as code in the main process.", file, at);
}

/** Whether an expression holds a value from the page: true as it came, false if it may have been cleaned, undefined if it does not. */
function taint(n: Node, names: Tainted, fn: Node): boolean | undefined {
  n = unwrap(n);
  if (!n) return undefined;
  const any = (list: Node[]): boolean | undefined => strongest(list.map((x) => taint(x, names, fn)));
  switch (n.type) {
    case "Identifier":
      return names.has(n.name) && !shadowed(n, fn) ? names.get(n.name) : undefined;
    case "MemberExpression":
    case "OptionalMemberExpression":
      return keyName(n) === "length" ? undefined : taint(n.object, names, fn);
    case "TemplateLiteral":
      return any(n.expressions);
    case "BinaryExpression":
      return n.operator === "+" ? any([n.left, n.right]) : undefined;
    case "LogicalExpression":
      return n.operator === "&&" ? taint(n.right, names, fn) : any([n.left, n.right]);
    case "ConditionalExpression":
      return any([n.consequent, n.alternate]);
    case "ArrayExpression":
      return any(n.elements.filter(Boolean));
    case "SpreadElement":
      return taint(n.argument, names, fn);
    case "CallExpression":
    case "OptionalCallExpression": {
      const callee = unwrap(n.callee);
      const name = callee.type === "Identifier" ? callee.name : keyName(callee);
      const keeps = KEEPS.test(name ?? "");
      if (!keeps && !CHANGES.test(name ?? "")) return undefined;
      const s = any([...(callee.type === "Identifier" ? [] : [callee.object]), ...n.arguments]);
      return s && keeps;
    }
    default:
      return undefined;
  }
}

function strongest(list: (boolean | undefined)[]): boolean | undefined {
  return list.includes(true) ? true : list.includes(false) ? false : undefined;
}

/** True when a function in between has its own variable with this name. */
function shadowed(id: Node, fn: Node): boolean {
  for (let p = id.parent; p && p !== fn; p = p.parent) if (isFunction(p) && p.params.some((x: Node) => bound(x).includes(id.name))) return true;
  return false;
}

/** True when the value is looked up in a list, matched against a pattern or compared with fixed text. */
function compared(fn: Node, name: string): boolean {
  const is = (n: Node): boolean => {
    n = unwrap(n);
    while (n && /^(Optional)?MemberExpression$/.test(n.type)) n = unwrap(n.object);
    return n?.type === "Identifier" && n.name === name;
  };
  let hit = false;
  walk(fn.body, (n) => {
    if (hit) return;
    if (n.type === "BinaryExpression") hit = (/^[!=]==?$/.test(n.operator) && ((is(n.left) && n.right.type === "StringLiteral") || (is(n.right) && n.left.type === "StringLiteral"))) || (n.operator === "in" && is(n.left));
    else if (n.type === "SwitchStatement") hit = is(n.discriminant);
    else if (n.type === "MemberExpression" && n.computed) hit = is(n.property);
    else if (n.type === "CallExpression") {
      const method = keyName(unwrap(n.callee)) ?? n.callee.name ?? "";
      hit = (/^(includes|has|test|exec|indexOf|hasOwn|hasOwnProperty)$/.test(method) && n.callee.type !== "Identifier" && n.arguments.some(is)) || (/^(match|startsWith)$/.test(method) && is(n.callee.object)) || (/^(is|assert|validate|check|ensure|verify|sanitize|escape)([A-Z_]|$)/.test(method) && n.arguments.some(is));
    }
  });
  return hit;
}

/** The Node.js function an expression names, also when promisify wraps it. */
function nodeApi(ctx: Context, callee: Node, file: SourceFile): { source: string; name: string } | undefined {
  const direct = ctx.resolver.eval(callee, file);
  if (direct.t === "module") return named(direct);
  if (callee.type !== "Identifier") return undefined;
  const init = unwrap(lookup(callee.name, callee)?.init);
  if (init?.type !== "CallExpression" || (keyName(init.callee) ?? init.callee.name) !== "promisify" || !init.arguments[0]) return undefined;
  const inner = ctx.resolver.eval(init.arguments[0], file);
  return inner.t === "module" ? named(inner) : undefined;
}

function named(v: Extract<Value, { t: "module" }>): { source: string; name: string } {
  return { source: v.source, name: v.path.filter((x) => x !== "default").join(".") };
}

function usesShell(ctx: Context, file: SourceFile, args: Node[]): boolean {
  return args.slice(1).some((a) => {
    const v = ctx.resolver.eval(a, file);
    if (v.t !== "object") return false;
    const p = ctx.resolver.property(v.node, v.file, "shell");
    const s = p && ctx.resolver.eval(p.value, p.file);
    return s?.t === "literal" && !!s.v;
  });
}
