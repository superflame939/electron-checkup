import { keyName, type Node } from "../ast.js";
import { ELECTRON_CODE } from "../context.js";
import type { Context } from "../context.js";
import type { SourceFile } from "../project.js";
import { isLocalUrl } from "./navigation.js";

const TAG = /<!--[\s\S]*?-->|<(webview|meta|script|link|iframe)\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
const ATTR = /([:@\w.-]+)(?:\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+))?/g;

function attributes(s: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of s.matchAll(ATTR)) out.set(m[1]!.toLowerCase(), (m[2] ?? "").replace(/^["']|["']$/g, "").replace(/&(#39|apos);/g, "'").replace(/&quot;/g, '"'));
  return out;
}

export function scanMarkup(ctx: Context, file: SourceFile): void {
  for (const m of file.text.matchAll(TAG)) {
    if (!m[1]) continue;
    const tag = m[1].toLowerCase();
    const at = attributes(m[2] ?? "");
    if (tag === "webview") webview(ctx, file, m.index, at);
    else if (tag === "meta") {
      if (/^content-security-policy$/i.test(at.get("http-equiv") ?? "") && at.get("content")) policy(ctx, file, m.index, at.get("content")!);
    } else {
      const url = at.get(tag === "link" ? "href" : "src") ?? "";
      const loads = tag !== "link" || /stylesheet|preload|modulepreload/i.test(at.get("rel") ?? "");
      if (loads && /^http:\/\/./i.test(url) && !isLocalUrl(url)) ctx.report("insecure-url", tag === "link" ? "medium" : "high", "certain", `<${tag}> loads ${url.slice(0, 80)} without encryption.`, file, m.index);
    }
  }
}

const on = (v: string | undefined): boolean => v !== undefined && !/^(false|0|no)$/i.test(v);

function webview(ctx: Context, file: SourceFile, where: Node | number, at: Map<string, string>): void {
  const bad: string[] = [];
  let severe = false;
  if (on(at.get("allowpopups"))) bad.push("allowpopups");
  if (on(at.get("nodeintegration"))) bad.push("nodeintegration"), (severe = true);
  if (on(at.get("disablewebsecurity"))) bad.push("disablewebsecurity"), (severe = true);
  if (at.get("enableblinkfeatures") || at.get("blinkfeatures")) bad.push("blinkfeatures");
  for (const part of (at.get("webpreferences") ?? "").split(",")) {
    const [k = "", v = "yes"] = part.split("=").map((s) => s.trim());
    const yes = !/^(no|0|false)$/i.test(v);
    if (/^(nodeIntegration|allowRunningInsecureContent|experimentalFeatures)$/i.test(k) && yes) bad.push(part.trim()), (severe ||= /^node/i.test(k));
    if (/^(contextIsolation|sandbox|webSecurity)$/i.test(k) && !yes) bad.push(part.trim()), (severe ||= !/^sandbox$/i.test(k));
  }
  if (bad.length) ctx.report("webview-insecure", severe ? "high" : "medium", "certain", `This <webview> uses ${bad.join(", ")}.`, file, where);
}

/** Judges one policy. Only script loading counts: inline styles are common and far less dangerous. */
function policy(ctx: Context, file: SourceFile, where: Node | number, text: string, whole = true): void {
  ctx.facts.cspInCode = true;
  // In a file without Electron the policy may belong to a website in the same repository.
  const sure = file.isMarkup || ELECTRON_CODE.test(file.text) ? "certain" : "review";
  const rules = new Map<string, string[]>();
  for (const d of text.split(";")) {
    const [name, ...src] = d.trim().split(/\s+/);
    if (name && !rules.has(name.toLowerCase())) rules.set(name.toLowerCase(), src);
  }
  const src = rules.get("script-src-elem") ?? rules.get("script-src") ?? rules.get("default-src");
  if (!src && !whole) return typeof where === "number" ? undefined : ctx.couldNotRead(file, where, "part of a Content Security Policy");
  if (!src) return ctx.report("csp", "medium", sure, "The policy sets neither script-src nor default-src, so it does not limit scripts.", file, where);
  const all = [...src, ...(rules.get("script-src") ?? [])].map((s) => s.toLowerCase());
  const bad: string[] = [];
  if (all.includes("'unsafe-inline'") && !all.some((s) => /^'(nonce-|sha\d+-|strict-dynamic)/.test(s))) bad.push("'unsafe-inline'");
  if (all.includes("'unsafe-eval'")) bad.push("'unsafe-eval'");
  for (const s of ["*", "http:", "https:", "data:", "blob:"]) if (all.includes(s)) bad.push(s);
  const serious = bad.filter((b) => b !== "blob:");
  if (serious.length) ctx.report("csp", serious.every((b) => b === "'unsafe-eval'") ? "low" : "medium", sure, `The policy lets scripts load from ${serious.join(", ")}.`, file, where);
}

export function visitContent(ctx: Context, file: SourceFile, n: Node): void {
  if (n.type === "JSXOpeningElement" && n.name.name === "webview") {
    const at = new Map<string, string>();
    for (const a of n.attributes) {
      if (a.type !== "JSXAttribute") continue;
      const v = !a.value ? "" : a.value.type === "StringLiteral" ? a.value.value : literal(ctx, file, a.value.expression);
      if (v !== undefined) at.set(String(a.name.name).toLowerCase(), v);
    }
    webview(ctx, file, n, at);
  }
  // A policy written in code: a header value, or a build plugin that adds the meta tag.
  if (n.type === "StringLiteral" ? /-src\s|security-policy/i.test(n.value) : n.type === "TemplateLiteral" && /-src\s|security-policy/i.test(n.quasis[0].value.raw)) {
    const v = ctx.resolver.eval(n, file);
    const s = v.t === "literal" ? String(v.v) : v.t === "text" ? v.prefix : "";
    if (/^content-security-policy(-report-only)?$/i.test(s)) {
      const p = n.parent;
      if (p?.type === "MemberExpression" && p.parent?.type === "UnaryExpression" && p.parent.operator === "delete") {
        if (!ctx.findings.some((f) => f.file === file && f.message.startsWith("The policy that sites")))
          ctx.report("csp", "medium", "certain", "The policy that sites send with their pages is removed here, so injected scripts run in them.", file, p.parent);
      } else if (p?.type === "BinaryExpression" || p?.type === "SwitchCase") ctx.facts.cspCompared = true;
      else if (!/only$/i.test(s)) ctx.facts.cspInCode = true;
    }
    if (/(^|;)\s*[\w-]+-src(-\w+)?\s+\S/i.test(s) && underPolicyKey(n)) writtenPolicy(ctx, file, n);
  } else if (n.type === "Identifier" && /^contentSecurityPolicy$/i.test(n.name)) ctx.facts.cspInCode = true;
}

/** Judges a policy in code as a whole, also when it is a list or a sum of parts. */
function writtenPolicy(ctx: Context, file: SourceFile, part: Node): void {
  let root = part;
  while ((root.parent.type === "BinaryExpression" && root.parent.operator === "+") || root.parent.type === "ArrayExpression") root = root.parent;
  const key = `${file.path}:${root.start}`;
  if (ctx.policiesSeen.has(key)) return;
  ctx.policiesSeen.add(key);
  const values = (root.type === "ArrayExpression" ? root.elements : [root]).map((e: Node) => (e ? ctx.resolver.eval(e, file) : { t: "unknown" }));
  const text = values.map((v: any) => (v.t === "literal" ? String(v.v) : v.t === "text" ? v.prefix : "")).join(";");
  policy(ctx, file, root, text, values.every((v: any) => v.t === "literal"));
}

function underPolicyKey(n: Node): boolean {
  for (let p = n.parent, i = 0; p && i < 8; p = p.parent, i++) if (p.type === "ObjectProperty" && /^content-security-policy$/i.test(keyName(p) ?? "")) return true;
  return false;
}

function literal(ctx: Context, file: SourceFile, e: Node): string | undefined {
  if (!e || e.type === "JSXEmptyExpression") return undefined;
  const v = ctx.resolver.eval(e, file);
  return v.t === "literal" ? String(v.v) : undefined;
}

export function finishContent(ctx: Context, pages: SourceFile[]): void {
  if (ctx.facts.cspInCode || !ctx.facts.windows.length) return;
  const page = pages.find((p) => /(^|\/)index\.html?$/i.test(p.path)) ?? pages[0];
  const spot = page ? { file: page, at: Math.max(0, page.text.search(/<head|<html/i)) } : ctx.facts.windows[0]!;
  ctx.report("csp", "medium", page && !ctx.facts.cspCompared ? "certain" : "review", page ? "No Content Security Policy was found in the app's pages or code." : "No Content Security Policy was found in the app's code, and no HTML page was found to check.", spot.file, spot.at);
}
