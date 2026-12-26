import { parse, type ParserOptions } from "@babel/parser";

/** Babel nodes, plus the two links this tool adds: parent and scope. */
export type Node = any;

export interface Binding {
  name: string;
  /** Import source, for import declarations. */
  source?: string;
  /** Property path from the initializer or the import, such as ["shell"] for `const { shell } = x`. */
  path: string[];
  init?: Node;
  param?: Node;
  writes: Node[];
}
export type Scope = Map<string, Binding>;

const SKIP = new Set(["loc", "start", "end", "extra", "errors", "range", "comments", "tokens", "parent", "scope", "leadingComments", "trailingComments", "innerComments"]);

export function children(node: Node): Node[] {
  const out: Node[] = [];
  for (const key in node) {
    if (SKIP.has(key)) continue;
    const v = node[key];
    if (Array.isArray(v)) {
      for (const c of v) if (c && typeof c.type === "string") out.push(c);
    } else if (v && typeof v === "object" && typeof v.type === "string") out.push(v);
  }
  return out;
}

export function parseCode(text: string, ext: string): { ast: Node; error?: string } {
  const ts = /^(ts|mts|cts|tsx|vue|svelte)$/.test(ext);
  const jsx = !/^(ts|mts|cts)$/.test(ext);
  const attempts: ParserOptions["plugins"][] = ts
    ? [["typescript", "decorators-legacy", "decoratorAutoAccessors", ...(jsx ? (["jsx"] as const) : [])]]
    : [["jsx", "decorators-legacy"], ["jsx", "flow", "decorators-legacy"], ["typescript", "decorators-legacy"]];
  let error = "";
  for (const plugins of attempts) {
    try {
      const ast = parse(text, {
        sourceType: "unambiguous",
        errorRecovery: true,
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowSuperOutsideMethod: true,
        allowUndeclaredExports: true,
        attachComment: false,
        plugins,
      });
      link(ast.program);
      return { ast: ast.program };
    } catch (e) {
      error ||= (e as Error).message;
    }
  }
  return { ast: undefined, error };
}

const isFn = (n: Node): boolean => /^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod|ClassPrivateMethod)$/.test(n.type);
export { isFn as isFunction };

/** Sets parents, collects bindings per scope, then records reassignments. Iterative, so huge bundles do not overflow the stack. */
function link(root: Node): void {
  root.scope = new Map();
  const assigns: Node[] = [];
  const stack: Node[] = [root];
  while (stack.length) {
    const n = stack.pop()!;
    if (n !== root && (isFn(n) || /^(BlockStatement|ForStatement|ForInStatement|ForOfStatement|CatchClause|SwitchStatement|StaticBlock)$/.test(n.type))) n.scope ??= new Map();
    switch (n.type) {
      case "ImportDeclaration":
        for (const s of n.specifiers) {
          const path = s.type === "ImportSpecifier" ? [s.imported.name ?? s.imported.value] : s.type === "ImportDefaultSpecifier" ? ["default"] : [];
          declare(root.scope, s.local.name, { source: n.source.value, path });
        }
        break;
      case "TSImportEqualsDeclaration":
        if (n.moduleReference?.type === "TSExternalModuleReference") declare(root.scope, n.id.name, { source: n.moduleReference.expression.value, path: [] });
        break;
      case "VariableDeclaration": {
        const target = n.kind === "var" ? functionScope(n) : blockScope(n);
        for (const d of n.declarations) pattern(d.id, [], (name, path) => declare(target, name, { init: d.init ?? undefined, path }));
        break;
      }
      case "FunctionDeclaration":
        if (n.id) declare(blockScope(n.parent ?? root), n.id.name, { init: n, path: [] });
        break;
      case "ClassDeclaration":
        if (n.id) declare(blockScope(n.parent ?? root), n.id.name, { init: n, path: [] });
        break;
      case "CatchClause":
        if (n.param) pattern(n.param, [], (name, path) => declare(n.scope, name, { param: n, path }));
        break;
      case "AssignmentExpression":
        if (n.left.type === "Identifier") assigns.push(n);
        break;
    }
    if (isFn(n)) for (const p of n.params) pattern(p, [], (name, path) => declare(n.scope, name, { param: p, path }));
    for (const c of children(n)) {
      c.parent = n;
      stack.push(c);
    }
  }
  for (const a of assigns) lookup(a.left.name, a)?.writes.push(a.right);
}

function declare(scope: Scope, name: string, b: Omit<Binding, "name" | "writes">): void {
  const had = scope.get(name);
  if (had && had.init && !b.init) return;
  scope.set(name, { name, writes: had?.writes ?? [], ...b });
}

function blockScope(n: Node): Scope {
  for (let p = n; p; p = p.parent) if (p.scope) return p.scope;
  return new Map();
}

function functionScope(n: Node): Scope {
  for (let p = n; p; p = p.parent) if (p.scope && (isFn(p) || p.type === "Program")) return p.scope;
  return new Map();
}

function pattern(p: Node, path: string[], add: (name: string, path: string[]) => void): void {
  if (!p) return;
  switch (p.type) {
    case "Identifier":
      return add(p.name, path);
    case "AssignmentPattern":
      return pattern(p.left, path, add);
    case "RestElement":
      return pattern(p.argument, [...path, "*"], add);
    case "TSParameterProperty":
      return pattern(p.parameter, path, add);
    case "ArrayPattern":
      return p.elements.forEach((e: Node, i: number) => pattern(e, [...path, String(i)], add));
    case "ObjectPattern":
      for (const prop of p.properties) {
        if (prop.type === "RestElement") pattern(prop.argument, [...path, "*"], add);
        else pattern(prop.value, [...path, keyName(prop) ?? "*"], add);
      }
  }
}

export function lookup(name: string, from: Node): Binding | undefined {
  for (let p = from; p; p = p.parent) {
    const b = p.scope?.get(name);
    if (b) return b;
  }
  return undefined;
}

/** The static name of a property or member, if it has one. */
export function keyName(n: Node): string | undefined {
  const key = n.type === "MemberExpression" || n.type === "OptionalMemberExpression" ? n.property : n.key;
  if (!key) return undefined;
  if (!n.computed && key.type === "Identifier") return key.name;
  if (key.type === "StringLiteral") return key.value;
  if (key.type === "TemplateLiteral" && key.expressions.length === 0) return key.quasis[0].value.cooked;
  return undefined;
}

export function unwrap(n: Node): Node {
  for (;;) {
    if (!n) return n;
    if (/^(TSAsExpression|TSSatisfiesExpression|TSNonNullExpression|TSTypeAssertion|ParenthesizedExpression|TypeCastExpression|AwaitExpression|ChainExpression)$/.test(n.type)) n = n.expression ?? n.argument;
    else if (n.type === "SequenceExpression") n = n.expressions.at(-1);
    else return n;
  }
}

export function enclosingFunction(n: Node): Node | undefined {
  for (let p = n.parent; p; p = p.parent) if (isFn(p)) return p;
  return undefined;
}

/** True when the node runs only under some condition inside its function. */
export function isConditional(n: Node): boolean {
  for (let c = n, p = n.parent; p && !isFn(p); c = p, p = p.parent) {
    if ((p.type === "IfStatement" || p.type === "ConditionalExpression") && c !== p.test) return true;
    if (p.type === "LogicalExpression" && c === p.right) return true;
    if (p.type === "SwitchCase") return true;
  }
  return false;
}

export function walk(root: Node, visit: (n: Node) => void): void {
  const stack = [root];
  while (stack.length) {
    const n = stack.pop()!;
    visit(n);
    const kids = children(n);
    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
  }
}
