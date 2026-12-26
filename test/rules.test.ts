import { describe, expect, it } from "vitest";
import { app, check } from "./helpers.js";

const prefs = (p: string): string => `new BrowserWindow({ webPreferences: { ${p} } });`;

/** rule, what it is, code that must be reported, severity, confidence */
const BAD: [string, string, string, string, string][] = [
  ["node-integration", "with isolation off", prefs("nodeIntegration: true, contextIsolation: false"), "high", "certain"],
  ["node-integration", "with isolation on", prefs("nodeIntegration: true"), "low", "certain"],
  ["node-integration", "minified", "new BrowserWindow({webPreferences:{nodeIntegration:!0,contextIsolation:!1}})", "high", "certain"],
  ["node-integration", "in workers", prefs("nodeIntegrationInWorker: true"), "medium", "certain"],
  ["context-isolation", "off", prefs("contextIsolation: false"), "high", "certain"],
  ["context-isolation", "through a constant", `const off = false; ${prefs("contextIsolation: off")}`, "high", "certain"],
  ["context-isolation", "through a spread", `const base = { contextIsolation: false }; ${prefs("...base")}`, "high", "certain"],
  ["context-isolation", "through a function", `function p() { return { contextIsolation: false }; } new BrowserWindow({ webPreferences: p() });`, "high", "certain"],
  ["context-isolation", "assigned later", "const options = { webPreferences: {} }; options.webPreferences.contextIsolation = false; new BrowserWindow(options);", "high", "certain"],
  ["context-isolation", "under a condition", prefs("contextIsolation: old ? false : true"), "high", "review"],
  ["sandbox", "off", prefs("sandbox: false"), "medium", "certain"],
  ["web-security", "off", prefs("webSecurity: false"), "high", "certain"],
  ["insecure-content", "on", prefs("allowRunningInsecureContent: true"), "medium", "certain"],
  ["experimental-features", "blink", prefs("enableBlinkFeatures: 'Foo'"), "low", "certain"],
  ["webview-unguarded", "no listener", prefs("webviewTag: true"), "medium", "certain"],
  ["navigation", "no listener, web content", "const w = new BrowserWindow(); w.loadURL('https://example.com');", "medium", "certain"],
  ["navigation", "no listener, local content", "const w = new BrowserWindow(); w.loadFile('index.html');", "low", "certain"],
  ["window-open", "always allowed", "w.webContents.setWindowOpenHandler(() => ({ action: 'allow' }));", "medium", "certain"],
  ["open-external", "from a link", "w.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });", "medium", "certain"],
  ["open-external", "from an IPC message", "ipcMain.handle('open', (_e, url) => shell.openExternal(url));", "medium", "certain"],
  ["open-external", "unknown value", "function open(u) { shell.openExternal(u); }", "medium", "review"],
  ["open-external", "host left open", "const f = (h) => shell.openExternal(`https://${h}`);", "medium", "review"],
  ["permission-handler", "grants all", "session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => callback(true));", "medium", "certain"],
  ["insecure-url", "http page", "new BrowserWindow().loadURL('http://example.com');", "high", "certain"],
  ["certificate-errors", "event", "app.on('certificate-error', (event, wc, url, error, cert, callback) => { event.preventDefault(); callback(true); });", "high", "certain"],
  ["certificate-errors", "event with a condition", "app.on('certificate-error', (event, wc, url, error, cert, callback) => { if (ok(cert)) callback(true); else callback(false); });", "medium", "review"],
  ["certificate-errors", "verify proc", "session.defaultSession.setCertificateVerifyProc((request, callback) => callback(0));", "high", "certain"],
  ["certificate-errors", "verify proc set under a condition", "if (!config.verify) session.defaultSession.setCertificateVerifyProc((request, callback) => callback(0));", "medium", "review"],
  ["certificate-errors", "listener added under a condition", "if (dev) app.on('certificate-error', (event, wc, url, error, cert, callback) => callback(true));", "medium", "review"],
  ["open-external", "a helper that checks something else", "function log(u) { return u.length; } w.webContents.setWindowOpenHandler(({ url }) => { if (log(url)) shell.openExternal(url); return { action: 'deny' }; });", "medium", "review"],
  ["open-external", "what a check did not accept", "const mine = (u) => new URL(u).host === 'example.com'; w.webContents.on('will-navigate', (event, url) => { if (mine(url)) return; event.preventDefault(); shell.openExternal(url); });", "medium", "certain"],
  ["open-external", "a condition about something else", "w.webContents.setWindowOpenHandler(({ url }) => { if (enabled(user)) shell.openExternal(url); return { action: 'deny' }; });", "medium", "certain"],
  ["ipc-command", "straight to exec", "const { exec } = require('child_process'); ipcMain.handle('run', (_e, cmd) => { exec(cmd); });", "high", "certain"],
  ["ipc-command", "inside a longer command", "const cp = require('node:child_process'); ipcMain.on('open', (_e, { file }) => { const target = file.trim(); cp.execSync(`open \"${target}\"`); });", "high", "certain"],
  ["ipc-command", "through promisify and a helper", "const run = require('util').promisify(require('child_process').exec); async function ping(host) { return run('ping -c 1 ' + host); } ipcMain.handle('ping', (_e, host) => ping(host));", "high", "certain"],
  ["ipc-command", "spawn with a shell", "const { spawn } = require('child_process'); ipcMain.handle('git', (_e, args) => { spawn('git', args, { shell: true }); });", "high", "certain"],
  ["ipc-command", "the program itself", "const { spawn } = require('child_process'); ipcMain.handle('start', (_e, program, ...args) => { spawn(program, args); });", "high", "certain"],
  ["ipc-command", "through a list and a loop", "const { spawn } = require('child_process'); ipcMain.handle('find', (_e, tool) => { const all = []; all.push('/opt/' + tool); for (const one of all) spawn(one, ['-v']); });", "high", "certain"],
  ["ipc-command", "as administrator", "const sudo = require('sudo-prompt'); ipcMain.handle('dns', (_e, name) => { sudo.exec(`netsh interface ip set dns ${name} dhcp`, {}, done); });", "high", "certain"],
  ["ipc-command", "after a check", "const { exec } = require('child_process'); ipcMain.handle('run', (_e, cmd) => { if (list.includes(cmd)) exec(cmd); });", "high", "review"],
  ["ipc-command", "after a change", "const { exec } = require('child_process'); ipcMain.handle('run', (_e, name) => { exec('say ' + name.replace(/\"/g, '')); });", "high", "review"],
  ["ipc-command", "eval", "ipcMain.handle('calc', (_e, text) => eval(text));", "high", "certain"],
  ["dangerous-switch", "always", "app.commandLine.appendSwitch('disable-web-security');", "high", "certain"],
  ["dangerous-switch", "under a condition", "if (dev) app.commandLine.appendSwitch('ignore-certificate-errors');", "high", "review"],
  ["dangerous-switch", "site isolation", "app.commandLine.appendSwitch('disable-features', 'IsolateOrigins,site-per-process');", "medium", "certain"],
  ["custom-protocol", "bypassCSP", "protocol.registerSchemesAsPrivileged([{ scheme: 'app', privileges: { bypassCSP: true } }]);", "medium", "certain"],
  ["execute-javascript", "value in code", "w.webContents.executeJavaScript(`show('${name}')`);", "medium", "review"],
  ["warnings-disabled", "set", "process.env.ELECTRON_DISABLE_SECURITY_WARNINGS = 'true';", "note", "certain"],
  ["remote-module", "@electron/remote", "const remote = require('@electron/remote/main'); remote.enable(w.webContents);", "medium", "certain"],
];

/** rule, what it is, code that must stay quiet */
const GOOD: [string, string, string][] = [
  ["node-integration", "off", prefs("nodeIntegration: false")],
  ["context-isolation", "default", "new BrowserWindow({ webPreferences: { preload: 'p.js' } });"],
  ["context-isolation", "a later spread turns it back on", `const safe = { contextIsolation: true }; ${prefs("contextIsolation: false, ...safe")}`],
  ["sandbox", "app.enableSandbox wins", `app.enableSandbox(); ${prefs("sandbox: false")}`],
  ["web-security", "on", prefs("webSecurity: true")],
  ["webview-unguarded", "listener", `${prefs("webviewTag: true")} app.on('web-contents-created', (e, c) => c.on('will-attach-webview', check));`],
  ["navigation", "listener", "const w = new BrowserWindow(); w.webContents.on('will-navigate', (e) => e.preventDefault());"],
  ["window-open", "denied", "new BrowserWindow().webContents.setWindowOpenHandler(() => ({ action: 'deny' }));"],
  ["open-external", "fixed URL", "shell.openExternal('https://example.com/help');"],
  ["open-external", "fixed system page", "shell.openExternal('ms-settings:privacy-webcam');"],
  ["open-external", "fixed host", "const f = (id) => shell.openExternal(`https://example.com/${id}`);"],
  ["open-external", "table of fixed URLs", "const links = { a: 'https://a.example/', b: 'https://b.example/' }; const f = (k) => shell.openExternal(links[k]);"],
  ["open-external", "URL object with a fixed host", "function u(q) { const x = new URL('https://example.com/new'); x.searchParams.set('q', q); return x.toString(); } const f = (q) => shell.openExternal(u(q));"],
  ["open-external", "scheme check", "ipcMain.handle('open', (_e, url) => { if (new URL(url).protocol === 'https:') return shell.openExternal(url); });"],
  ["open-external", "scheme check in a helper", "function target(u) { if (u.startsWith('https://')) return { kind: 'web', url: u }; return { kind: 'drop' }; } w.webContents.setWindowOpenHandler(({ url }) => { const r = target(url); if (r.kind === 'web') shell.openExternal(r.url); return { action: 'deny' }; });"],
  ["open-external", "early return after a helper", "const fine = (u) => u.startsWith('https://'); ipcMain.handle('open', (_e, url) => { if (!fine(url)) return; shell.openExternal(url); });"],
  ["open-external", "not Electron's shell", "window.api.openExternal(url);"],
  ["permission-handler", "decides", "new BrowserWindow(); session.defaultSession.setPermissionRequestHandler((wc, p, cb) => cb(p === 'notifications'));"],
  ["insecure-url", "local server", "new BrowserWindow().loadURL('http://localhost:5173');"],
  ["certificate-errors", "refuses", "app.on('certificate-error', (event, wc, url, error, cert, callback) => callback(false));"],
  ["dangerous-switch", "harmless", "app.commandLine.appendSwitch('lang', 'en');"],
  ["ipc-command", "fixed command", "const { exec } = require('child_process'); ipcMain.handle('run', (_e, name) => { log(name); exec('ls -la'); });"],
  ["ipc-command", "separate arguments without a shell", "const { execFile } = require('child_process'); ipcMain.handle('probe', (_e, file) => { execFile('ffprobe', [file]); });"],
  ["ipc-command", "a number", "const { exec } = require('child_process'); ipcMain.handle('stop', (_e, pid) => { exec(`kill ${Number(pid)}`); });"],
  ["ipc-command", "a value looked up by id", "const { exec } = require('child_process'); ipcMain.handle('run', async (_e, id) => { exec(await db.commandFor(id)); });"],
  ["ipc-command", "a pattern's exec", "ipcMain.handle('match', (_e, text) => /a+/.exec(text));"],
  ["ipc-command", "a value that is not from a page", "const { exec } = require('child_process'); function run(cmd) { exec(cmd); }"],
  ["execute-javascript", "fixed code", "w.webContents.executeJavaScript('document.title');"],
  ["execute-javascript", "escaped value", "w.webContents.executeJavaScript(`show(${JSON.stringify(name)})`);"],
];

describe("reports", () => {
  it.each(BAD)("%s: %s", (rule, _what, code, severity, confidence) => {
    const f = check(rule, code);
    expect(f.map((x) => [x.severity, x.confidence])).toContainEqual([severity, confidence]);
  });
});

describe("stays quiet", () => {
  it.each(GOOD)("%s: %s", (rule, _what, code) => {
    expect(check(rule, code)).toEqual([]);
  });
});

describe("preload scripts", () => {
  const preload = (body: string) =>
    app({ "preload.ts": `import { contextBridge, ipcRenderer } from "electron";\n${body}` }).findings.filter((f) => f.ruleId === "ipc-exposed");

  it("reports ipcRenderer handed to the page", () => {
    expect(preload(`contextBridge.exposeInMainWorld("api", { ipc: ipcRenderer });`)).toMatchObject([{ severity: "high", line: 2 }]);
  });
  it("reports one finding per file when the page picks the channel", () => {
    const f = preload(`contextBridge.exposeInMainWorld("api", {\n  send: (c: string, v: unknown) => ipcRenderer.send(c, v),\n  on: (c: string, f: any) => ipcRenderer.on(c, f),\n});`);
    expect(f).toMatchObject([{ severity: "medium", line: 3 }]);
    expect(f[0]!.message).toMatch(/send.*on|on.*send/);
  });
  it("accepts a fixed channel, a list, and a check in a helper", () => {
    expect(preload(`contextBridge.exposeInMainWorld("api", { save: (v: string) => ipcRenderer.invoke("save", v) });`)).toEqual([]);
    expect(preload(`const allowed = ["a"]; contextBridge.exposeInMainWorld("api", { send: (c: string) => { if (allowed.includes(c)) ipcRenderer.send(c); } });`)).toEqual([]);
    expect(preload(`function ok(c: string) { if (!c.startsWith("app:")) throw new Error(); } contextBridge.exposeInMainWorld("api", { send(c: string) { ok(c); ipcRenderer.send(c); } });`)).toEqual([]);
  });
  it("counts handlers that ignore the sender", () => {
    const f = check("ipc-sender", "ipcMain.handle('a', () => 1); ipcMain.handle('b', (event) => { if (event.senderFrame.url !== home) return; });");
    expect(f).toHaveLength(1);
    expect(f[0]!.message).toMatch(/^1 of 2/);
  });
});

describe("pages", () => {
  const html = (head: string, body = "") => app({ "main.js": `const { BrowserWindow } = require("electron"); new BrowserWindow().loadFile("index.html");`, "index.html": `<html>\n<head>${head}</head>\n<body>${body}</body></html>` }).findings;
  const csp = (p: string) => html(`<meta http-equiv="Content-Security-Policy" content="${p}">`).filter((f) => f.ruleId === "csp");

  it("judges the policy", () => {
    expect(html("").filter((f) => f.ruleId === "csp")).toMatchObject([{ message: expect.stringMatching(/^No Content/) }]);
    expect(csp("default-src 'self'")).toEqual([]);
    expect(csp("default-src 'self'; style-src 'self' 'unsafe-inline'")).toEqual([]);
    expect(csp("script-src 'self' 'unsafe-inline'")).toHaveLength(1);
    expect(csp("script-src 'nonce-abc' 'unsafe-inline'")).toEqual([]);
    expect(csp("img-src *")).toMatchObject([{ message: expect.stringContaining("neither") }]);
  });
  it("accepts a policy set by a response header", () => {
    const f = check("csp", `new BrowserWindow(); session.defaultSession.webRequest.onHeadersReceived((d, cb) => cb({ responseHeaders: { "Content-Security-Policy": ["default-src 'self'"] } }));`);
    expect(f).toEqual([]);
  });
  it("reads policies in templates and reports removed ones", () => {
    const main = `const { BrowserWindow, session } = require("electron"); new BrowserWindow().loadFile("index.html");`;
    const of = (files: Record<string, string>) => app(files).findings.filter((f) => f.ruleId === "csp");
    expect(of({ "main.js": main, "index.ejs": `<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'self'"><title><%= t %></title></head></html>` })).toEqual([]);
    const cut = of({ "main.js": `${main}\nsession.defaultSession.webRequest.onHeadersReceived((d, cb) => {\ndelete d.responseHeaders["content-security-policy"];\ncb(d); });`, "index.html": `<head><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head>` });
    expect(cut).toMatchObject([{ line: 3, message: expect.stringContaining("removed here") }]);
  });
  it("reads a policy written in parts as one", () => {
    const of = (value: string, electron = true) => app({ "main.js": electron ? `const { BrowserWindow } = require("electron");\nconst h = { "Content-Security-Policy": ${value} };` : "require('electron')", "server.mjs": electron ? "" : `export const h = { "Content-Security-Policy": ${value} };` }).findings.filter((f) => f.ruleId === "csp");
    expect(of(`["default-src 'none'", "script-src 'self'", "img-src data:", "style-src 'unsafe-inline'"].join("; ")`)).toEqual([]);
    expect(of(`"default-src 'none'; " + "img-src data:; " + "connect-src " + host`)).toEqual([]);
    expect(of(`["default-src 'none'", "script-src 'unsafe-inline'", "img-src data:"].join("; ")`)).toMatchObject([{ confidence: "certain", line: 2 }]);
    expect(of(`["img-src data:", "object-src 'none'"].join("; ")`)).toMatchObject([{ message: expect.stringContaining("neither") }]);
    expect(of(`["img-src data:", scripts].join("; ")`)).toEqual([]);
    expect(of(`"script-src 'unsafe-inline'"`, false)).toMatchObject([{ confidence: "review", file: "server.mjs" }]);
  });
  it("reports plain HTTP scripts, but not in comments", () => {
    expect(html(`<script src="http://cdn.example/x.js"></script>`).filter((f) => f.ruleId === "insecure-url")).toMatchObject([{ line: 2, severity: "high" }]);
    expect(html(`<!-- <script src="http://cdn.example/x.js"></script> -->`).filter((f) => f.ruleId === "insecure-url")).toEqual([]);
  });
  it("reads webview tags in HTML, JSX and Vue", () => {
    const of = (files: Record<string, string>) => app({ "main.js": "require('electron')", ...files }).findings.filter((f) => f.ruleId === "webview-insecure");
    expect(of({ "a.html": `<webview src="https://x" nodeintegration></webview>` })).toMatchObject([{ severity: "high" }]);
    expect(of({ "a.tsx": `export const V = () => <webview src="https://x" allowpopups />;` })).toMatchObject([{ severity: "medium" }]);
    expect(of({ "a.vue": `<template>\n<webview webpreferences="contextIsolation=no" />\n</template>` })).toMatchObject([{ severity: "high", line: 2 }]);
    expect(of({ "a.html": `<webview src="https://x"></webview>` })).toEqual([]);
  });
  it("keeps line numbers inside Vue scripts", () => {
    const f = app({ "main.js": "", "a.vue": `<template>\n  <a/>\n</template>\n<script setup lang="ts">\nimport { shell } from "electron";\nconst go = (u: string) => shell.openExternal(u);\n</script>` }).findings.filter((x) => x.ruleId === "open-external");
    expect(f).toMatchObject([{ file: "a.vue", line: 6 }]);
  });
});
