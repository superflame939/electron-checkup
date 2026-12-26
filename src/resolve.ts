import { enclosingFunction, isFunction, keyName, lookup, unwrap, walk, type Binding, type Node } from "./ast.js";
import { resolveImport, type Project, type SourceFile } from "./project.js";

/** What an expression is, as far as it can be read without running anything. */
export type Value =
  | { t: "literal"; v: string | number | boolean | null | undefined }
  | { t: "text"; prefix: string }
  | { t: "object"; node: Node; file: SourceFile }
  | { t: "function"; node: Node; file: SourceFile }
  | { t: "electron"; path: string }
  | { t: "module"; source: string; path: string[] }
  | { t: "either"; a: Value; b: Value }
  | { t: "param"; binding: Binding; file: SourceFile }
  | { t: "unknown" };

const UNKNOWN: Value = { t: "unknown" };
/** Names that only Electron uses, for bundles whose require calls are gone. */
const DISTINCT = new Set(["BrowserWindow", "BrowserView", "WebContentsView", "ipcMain", "ipcRenderer", "contextBridge", "webFrame", "webUtils", "desktopCapturer", "safeStorage"]);
const ELECTRON = /^electron(\/(main|renderer|common))?$/;

export class Resolver {
  constructor(readonly project: Project) {}

  eval(node: Node, file: SourceFile, depth = 0): Value {
    node = unwrap(node);
    if (!node || depth > 24) return UNKNOWN;
    const next = (n: Node, f = file): Value => this.eval(n, f, depth + 1);
    switch (node.type) {
      case "StringLiteral":
      case "NumericLiteral":
      case "BooleanLiteral":
        return { t: "literal", v: node.value };
      case "NullLiteral":
        return { t: "literal", v: null };
      case "ObjectExpression":
        return { t: "object", node, file };
      case "ArrowFunctionExpression":
      case "FunctionExpression":
      case "FunctionDeclaration":
      case "ObjectMethod":
      case "ClassMethod":
        return { t: "function", node, file };
      case "UnaryExpression": {
        if (node.operator === "void") return { t: "literal", v: undefined };
        if (node.operator !== "!") return UNKNOWN;
        const v = next(node.argument);
        return v.t === "literal" ? { t: "literal", v: !v.v } : UNKNOWN;
      }
      case "TemplateLiteral": {
        let prefix = "";
        for (let i = 0; i < node.quasis.length; i++) {
          prefix += node.quasis[i].value.cooked ?? "";
          if (i === node.quasis.length - 1) return { t: "literal", v: prefix };
          const v = next(node.expressions[i]);
          if (v.t !== "literal") return { t: "text", prefix: prefix + (v.t === "text" ? v.prefix : "") };
          prefix += String(v.v);
        }
        return UNKNOWN;
      }
      case "BinaryExpression": {
        if (node.operator !== "+") return UNKNOWN;
        const a = next(node.left);
        if (a.t === "text") return a;
        if (a.t !== "literal") return UNKNOWN;
        const b = next(node.right);
        if (b.t === "literal") return { t: "literal", v: (a.v as any) + (b.v as any) };
        return { t: "text", prefix: String(a.v) + (b.t === "text" ? b.prefix : "") };
      }
      case "ConditionalExpression":
        return { t: "either", a: next(node.consequent), b: next(node.alternate) };
      case "LogicalExpression":
        return node.operator === "&&" ? { t: "either", a: next(node.right), b: UNKNOWN } : { t: "either", a: next(node.left), b: next(node.right) };
      case "Identifier": {
        if (node.name === "undefined") return { t: "literal", v: undefined };
        const b = lookup(node.name, node);
        if (!b) return DISTINCT.has(node.name) ? { t: "electron", path: node.name } : UNKNOWN;
        return this.binding(b, file, depth + 1);
      }
      case "MemberExpression":
      case "OptionalMemberExpression": {
        const key = keyName(node);
        if (key === undefined) return this.anyOf(next(node.object), depth + 1);
        if (key === "href") {
          const url = this.url(node.object, file, depth + 1);
          if (url.t !== "unknown") return url;
        }
        const v = this.member(next(node.object), key, depth + 1);
        return v.t === "unknown" && DISTINCT.has(key) ? { t: "electron", path: key } : v;
      }
      case "CallExpression":
        return this.call(node, file, depth + 1);
      case "NewExpression":
        return this.url(node, file, depth + 1);
      default:
        return UNKNOWN;
    }
  }

  /** `table[x]` on an object literal: one of its values. */
  private anyOf(v: Value, depth: number): Value {
    if (v.t !== "object" || !v.node.properties.length || v.node.properties.length > 50) return UNKNOWN;
    return v.node.properties.map((p: Node) => (p.type === "ObjectProperty" ? this.eval(p.value, v.file, depth) : UNKNOWN)).reduce((a: Value, b: Value): Value => ({ t: "either", a, b }));
  }

  /** `new URL("https://host/...")`: the start of the address is known, the rest may change later. */
  private url(node: Node, file: SourceFile, depth: number): Value {
    node = unwrap(node);
    if (node?.type === "Identifier") {
      const b = lookup(node.name, node);
      if (!b?.init || b.writes.length || b.path.length) return UNKNOWN;
      node = unwrap(b.init);
    }
    if (node?.type !== "NewExpression" || node.callee.name !== "URL" || !node.arguments[0]) return UNKNOWN;
    const v = this.eval(node.arguments[node.arguments.length > 1 ? 1 : 0], file, depth);
    const m = /^https?:\/\/[^/?#\s]+(?=[/?#]|$)/i.exec(v.t === "literal" ? String(v.v) : v.t === "text" ? v.prefix : "");
    return m && (node.arguments.length === 1 || !/^(\w+:|\/\/)/.test(this.start(node.arguments[0], file, depth))) ? { t: "text", prefix: `${m[0]}/` } : UNKNOWN;
  }

  private start(node: Node, file: SourceFile, depth: number): string {
    const v = this.eval(node, file, depth);
    return v.t === "literal" ? String(v.v) : v.t === "text" && v.prefix ? v.prefix : "//";
  }

  private binding(b: Binding, file: SourceFile, depth: number): Value {
    const distinct = DISTINCT.has(b.path.at(-1) ?? "") ? ({ t: "electron", path: b.path.at(-1)! } as const) : UNKNOWN;
    if (b.source !== undefined) {
      if (ELECTRON.test(b.source)) return { t: "electron", path: b.path.filter((x) => x !== "default").join(".") };
      const target = resolveImport(this.project, file, b.source);
      if (!target) return distinct.t === "electron" ? distinct : { t: "module", source: b.source, path: b.path };
      const v = b.path.length ? this.exported(target, b.path[0]!, depth) : UNKNOWN;
      return v.t === "unknown" ? distinct : v;
    }
    if (b.param) return { t: "param", binding: b, file };
    const init = b.init ?? (b.writes.length === 1 ? b.writes[0] : undefined);
    if (!init || (b.init && b.writes.length)) return distinct;
    let v = this.eval(init, file, depth);
    for (const key of b.path) v = this.member(v, key, depth);
    return v.t === "unknown" ? distinct : v;
  }

  member(v: Value, key: string, depth = 0): Value {
    switch (v.t) {
      case "electron":
        return key === "default" ? v : { t: "electron", path: v.path ? `${v.path}.${key}` : key };
      case "module":
        return { ...v, path: [...v.path, key] };
      case "object": {
        const p = this.property(v.node, v.file, key);
        return p ? this.eval(p.value, p.file, depth + 1) : UNKNOWN;
      }
      case "either":
        return { t: "either", a: this.member(v.a, key, depth + 1), b: this.member(v.b, key, depth + 1) };
      default:
        return UNKNOWN;
    }
  }

  /** The last property with this name in an object literal, looking into spreads. */
  property(obj: Node, file: SourceFile, key: string, depth = 0): { value: Node; file: SourceFile } | undefined {
    if (depth > 8) return undefined;
    for (let i = obj.properties.length - 1; i >= 0; i--) {
      const p = obj.properties[i];
      if (p.type === "SpreadElement") {
        const v = this.eval(p.argument, file, depth + 1);
        if (v.t === "object") {
          const hit = this.property(v.node, v.file, key, depth + 1);
          if (hit) return hit;
        }
      } else if (keyName(p) === key) return { value: p.type === "ObjectMethod" ? p : p.value, file };
    }
    return undefined;
  }

  private call(node: Node, file: SourceFile, depth: number): Value {
    const callee = unwrap(node.callee);
    const arg = node.arguments[0];
    if (callee.type === "Identifier" && callee.name === "require" && arg?.type === "StringLiteral") {
      if (ELECTRON.test(arg.value)) return { t: "electron", path: "" };
      const target = resolveImport(this.project, file, arg.value);
      return target ? this.exported(target, "*", depth) : { t: "module", source: arg.value, path: [] };
    }
    if (callee.type === "MemberExpression" && keyName(callee) === "freeze" && callee.object.name === "Object" && arg) return this.eval(arg, file, depth);
    if (callee.type === "MemberExpression" && keyName(callee) === "toString") {
      const url = this.url(callee.object, file, depth);
      if (url.t !== "unknown") return url;
    }
    // Interop helpers that bundlers and TypeScript wrap around require("electron").
    if (arg) {
      const inner = unwrap(arg);
      if (inner.type === "CallExpression" || inner.type === "Identifier") {
        const v = this.eval(inner, file, depth);
        if (v.t === "electron" && v.path === "") return v;
      }
    }
    const fn = this.eval(callee, file, depth);
    if (fn.t === "function") {
      const returned = returns(fn.node);
      if (returned.length === 1) return this.eval(returned[0], fn.file, depth);
    }
    return UNKNOWN;
  }

  /** What a project file exports under a name; "*" is all of module.exports. */
  exported(file: SourceFile, name: string, depth = 0): Value {
    const ast = file.ast;
    if (!ast || depth > 24) return UNKNOWN;
    for (const s of ast.body) {
      if (s.type === "ExportDefaultDeclaration" && name === "default") return this.eval(s.declaration, file, depth + 1);
      if (s.type === "ExportNamedDeclaration") {
        if (s.declaration) {
          const names = s.declaration.type === "VariableDeclaration" ? s.declaration.declarations.map((d: Node) => d.id.name) : [s.declaration.id?.name];
          if (names.includes(name)) {
            const b = lookup(name, ast);
            if (b) return this.binding(b, file, depth + 1);
          }
        }
        for (const sp of s.specifiers ?? []) {
          if ((sp.exported?.name ?? sp.exported?.value) !== name) continue;
          const local = sp.local?.name ?? sp.local?.value;
          if (s.source) {
            const t = resolveImport(this.project, file, s.source.value);
            if (t) return this.exported(t, local, depth + 1);
            if (ELECTRON.test(s.source.value)) return { t: "electron", path: local };
            return UNKNOWN;
          }
          const b = lookup(local, ast);
          return b ? this.binding(b, file, depth + 1) : UNKNOWN;
        }
      }
      if (s.type === "ExportAllDeclaration") {
        const t = resolveImport(this.project, file, s.source.value);
        const v = t ? this.exported(t, name, depth + 1) : UNKNOWN;
        if (v.t !== "unknown") return v;
      }
      if (s.type === "ExpressionStatement" && s.expression.type === "AssignmentExpression" && s.expression.left.type === "MemberExpression") {
        const { left, right } = s.expression;
        const isModule = left.object.name === "module" && keyName(left) === "exports";
        if (isModule) {
          const v = this.eval(right, file, depth + 1);
          return name === "*" ? v : this.member(v, name, depth + 1);
        }
        if (left.object.name === "exports" && keyName(left) === name) return this.eval(right, file, depth + 1);
      }
    }
    return UNKNOWN;
  }

  /** The Electron API an expression names, such as "shell.openExternal". */
  electron(node: Node, file: SourceFile): string | undefined {
    const v = this.eval(node, file);
    if (v.t === "electron") return v.path;
    if (v.t === "either") {
      if (v.a.t === "electron") return v.a.path;
      if (v.b.t === "electron") return v.b.path;
    }
    return undefined;
  }
}

/** Every value a function returns, not counting functions inside it. */
export function returns(fn: Node): Node[] {
  if (fn.body?.type !== "BlockStatement") return fn.body ? [fn.body] : [];
  const out: Node[] = [];
  walk(fn.body, (n) => {
    if (n.type === "ReturnStatement" && enclosingFunction(n) === fn) out.push(n.argument);
  });
  return out.filter(Boolean);
}

export { isFunction };
