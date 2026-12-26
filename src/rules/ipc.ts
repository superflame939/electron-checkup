import { keyName, unwrap, walk, type Node } from "../ast.js";
import type { Context } from "../context.js";
import type { SourceFile } from "../project.js";
import { followIpcInput } from "./command.js";

const GUARD = /\.(includes|has|indexOf|startsWith|some|test|hasOwnProperty)\s*\(|\bin\s+\w*(channel|allow|valid)|\b(allowed|valid|whitelist|allowlist|permitted)\w*/i;
const POWERFUL = /^(ipcRenderer|shell|clipboard|webFrame|desktopCapturer|)$/;
const NODE_MODULES = /^(node:)?(fs|child_process|os|path|net|http|https|vm|process|module)(\/.*)?$/;

export function visitIpc(ctx: Context, file: SourceFile, n: Node): void {
  if (n.type !== "CallExpression" && n.type !== "OptionalCallExpression") return;
  const callee = unwrap(n.callee);
  const method = keyName(callee);
  if (method === "exposeInMainWorld" && n.arguments[1]) exposed(ctx, file, n.arguments[1], n, 0);

  if ((method === "handle" || method === "on" || method === "handleOnce") && n.arguments[1] && ctx.resolver.electron(callee.object, file) === "ipcMain") {
    ctx.facts.ipcHandlers++;
    const h = ctx.resolver.eval(n.arguments[1], file);
    if (h.t !== "function") return;
    followIpcInput(ctx, h.file, h.node);
    const ev = h.node.params[0];
    const body = h.file.text.slice(h.node.start, h.node.end);
    const checks = /senderFrame|\bsender\.(getURL|mainFrame|id)\b/.test(body) || (ev?.type === "Identifier" && passesOn(h.node, ev.name));
    if (!checks) ctx.facts.ipcUnchecked.push({ file, at: n.start });
  }
}

/** True when the event itself is handed to another function, which may do the check. */
function passesOn(fn: Node, name: string): boolean {
  let hit = false;
  walk(fn.body, (n) => {
    if (n.type === "CallExpression" && n.arguments.some((a: Node) => a.type === "Identifier" && a.name === name)) hit = true;
  });
  return hit;
}

function exposed(ctx: Context, file: SourceFile, value: Node, at: Node, depth: number): void {
  if (depth > 5) return;
  const v = ctx.resolver.eval(value, file);
  // Point at the exposed member when it is in the same file, otherwise at the exposeInMainWorld call.
  const spot = value.start >= at.start && value.end <= at.end ? value : at;
  if (v.t === "electron" && POWERFUL.test(v.path)) {
    ctx.report("ipc-exposed", "high", "certain", `The page gets all of ${v.path || "electron"}${v.path === "ipcRenderer" ? ", so it can send any message to the main process" : ""}.`, file, spot);
  } else if (v.t === "module" && v.path.length === 0 && NODE_MODULES.test(v.source)) {
    ctx.report("ipc-exposed", "high", "certain", `The page gets the whole Node.js module ${v.source}.`, file, spot);
  } else if (v.t === "module" && v.source === "@electron-toolkit/preload" && v.path[0] === "electronAPI") {
    ctx.report("ipc-exposed", "medium", "certain", "electronAPI from @electron-toolkit/preload lets the page send on any IPC channel.", file, spot);
  } else if (v.t === "object") {
    for (const p of v.node.properties) {
      const here = v.file === file ? at : p;
      if (p.type === "SpreadElement") exposed(ctx, v.file, p.argument, here, depth + 1);
      else if (p.type === "ObjectMethod") bridge(ctx, v.file, p);
      else exposed(ctx, v.file, p.value, p, depth + 1);
    }
  } else if (v.t === "function") bridge(ctx, v.file, v.node);
}

/** An exposed function that lets the page choose the channel. */
function bridge(ctx: Context, file: SourceFile, fn: Node): void {
  const names = new Set<string>();
  for (const p of fn.params) {
    const id = p.type === "AssignmentPattern" ? p.left : p.type === "RestElement" ? p.argument : p;
    if (id?.type === "Identifier") names.add(id.name);
  }
  walk(fn.body, (n) => {
    if (n.type !== "CallExpression" && n.type !== "OptionalCallExpression") return;
    const callee = unwrap(n.callee);
    if (!/^(send|sendSync|invoke|postMessage|sendToHost|on|once)$/.test(keyName(callee) ?? "")) return;
    if (ctx.resolver.electron(callee.object, file) !== "ipcRenderer") return;
    const first = n.arguments[0]?.type === "SpreadElement" ? n.arguments[0].argument : n.arguments[0];
    if (first?.type === "Identifier" && names.has(first.name) && !guarded(ctx, file, fn, first.name))
      openChannel(ctx, file, n, keyName(callee)!);
  });
}

/** True when the channel is compared with a list or prefix here, or in a function it is handed to first. */
function guarded(ctx: Context, file: SourceFile, fn: Node, channel: string): boolean {
  if (GUARD.test(file.text.slice(fn.start, fn.end))) return true;
  let hit = false;
  walk(fn.body, (n) => {
    if (hit || n.type !== "CallExpression" || n.arguments[0]?.name !== channel) return;
    const f = ctx.resolver.eval(n.callee, file);
    if (f.t === "function") hit = GUARD.test(f.file.text.slice(f.node.start, f.node.end));
  });
  return hit;
}

/** One finding per preload file: the cause is the same however many functions it has. */
function openChannel(ctx: Context, file: SourceFile, node: Node, method: string): void {
  const had = ctx.facts.openChannels.get(file) ?? { at: node.start, methods: new Set<string>() };
  had.at = Math.min(had.at, node.start);
  had.methods.add(method);
  ctx.facts.openChannels.set(file, had);
}

export function finishIpc(ctx: Context): void {
  for (const [file, { at, methods }] of ctx.facts.openChannels) {
    const sends = [...methods].some((m) => m !== "on" && m !== "once");
    ctx.report("ipc-exposed", sends ? "medium" : "low", "certain", `The page chooses the channel for ipcRenderer.${[...methods].join(", ")}, so it can ${sends ? "reach every IPC handler" : "listen to every IPC message"}.`, file, at);
  }
  const { ipcUnchecked: open, ipcHandlers: all, remoteContent, webviewTag } = ctx.facts;
  if (!open.length) return;
  const remote = !!(remoteContent ?? webviewTag);
  ctx.report("ipc-sender", remote ? "low" : "note", "review", `${open.length} of ${all} IPC handlers do not look at who sent the message. This is the first one.`, open[0]!.file, open[0]!.at);
}
