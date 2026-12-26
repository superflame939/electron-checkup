import type { RuleMeta } from "../types.js";

const SEC = "https://www.electronjs.org/docs/latest/tutorial/security#";

export const RULES: RuleMeta[] = [
  {
    id: "node-integration",
    title: "Node.js is available to web pages",
    why: "With nodeIntegration on, any script that runs in the page can read files and start programs, so one injected script takes over the computer.",
    fix: "Remove nodeIntegration, keep contextIsolation on, and expose the few functions the page needs from a preload script with contextBridge.",
    docs: SEC + "2-do-not-enable-nodejs-integration-for-remote-content",
    electronegativity: ["NODE_INTEGRATION_JS_CHECK", "NODE_INTEGRATION_ATTACH_EVENT_JS_CHECK"],
  },
  {
    id: "context-isolation",
    title: "Context isolation is off",
    why: "The page and the preload script share one JavaScript world, so the page can change built-in objects and reach what the preload script can reach.",
    fix: "Remove contextIsolation: false and expose functions with contextBridge.exposeInMainWorld instead of writing to window.",
    docs: SEC + "3-enable-context-isolation",
    electronegativity: ["CONTEXT_ISOLATION_JS_CHECK"],
  },
  {
    id: "sandbox",
    title: "The renderer sandbox is off",
    why: "Without the Chromium sandbox, a browser exploit in the page runs with the user's full rights.",
    fix: "Remove sandbox: false (Electron 20 and newer sandbox by default), and move Node.js work from the preload script to the main process.",
    docs: SEC + "4-enable-process-sandboxing",
    electronegativity: ["SANDBOX_JS_CHECK"],
  },
  {
    id: "web-security",
    title: "webSecurity is off",
    why: "The same-origin policy no longer applies, so any page in the window can read data from any site and from local files.",
    fix: "Remove webSecurity: false. Set CORS headers on your server, or answer the requests from a custom protocol.",
    docs: SEC + "6-do-not-disable-websecurity",
    electronegativity: ["WEB_SECURITY_JS_CHECK"],
  },
  {
    id: "insecure-content",
    title: "HTTPS pages may load plain HTTP scripts",
    why: "Anyone on the network path can replace a script loaded over plain HTTP.",
    fix: "Remove allowRunningInsecureContent and load everything over HTTPS.",
    docs: SEC + "8-do-not-enable-allowrunninginsecurecontent",
    electronegativity: ["INSECURE_CONTENT_JS_CHECK"],
  },
  {
    id: "experimental-features",
    title: "Experimental Chromium features are on",
    why: "These features have not been through Chromium's normal security review.",
    fix: "Remove experimentalFeatures and enableBlinkFeatures unless one named feature is essential.",
    docs: SEC + "9-do-not-enable-experimental-features",
    electronegativity: ["EXPERIMENTAL_FEATURES_JS_CHECK", "BLINK_FEATURES_JS_CHECK"],
  },
  {
    id: "remote-module",
    title: "The remote module is on",
    why: "The remote module lets page code call main process objects directly, which undoes process separation.",
    fix: "Replace remote calls with ipcRenderer.invoke and ipcMain.handle for the specific actions the page needs.",
    docs: "https://www.electronjs.org/docs/latest/breaking-changes#removed-remote-module",
    electronegativity: ["REMOTE_MODULE_JS_CHECK"],
  },
  {
    id: "webview-insecure",
    title: "A <webview> has unsafe attributes",
    why: "These attributes give the embedded page popups, Node.js, or a way around the same-origin policy.",
    fix: "Remove allowpopups, nodeintegration, disablewebsecurity and unsafe webpreferences from the tag.",
    docs: SEC + "11-do-not-use-allowpopups-for-webviews",
    electronegativity: ["ALLOWPOPUPS_HTML_CHECK", "NODE_INTEGRATION_HTML_CHECK", "WEB_SECURITY_HTML_CHECK", "INSECURE_CONTENT_HTML_CHECK", "BLINK_FEATURES_HTML_CHECK", "EXPERIMENTAL_FEATURES_HTML_CHECK"],
  },
  {
    id: "webview-unguarded",
    title: "Webviews are allowed but never checked",
    why: "With webviewTag on, a script in the page can add a <webview> with its own preload script and settings.",
    fix: "Listen for will-attach-webview, delete the preload setting, force nodeIntegration to false, and check the URL.",
    docs: SEC + "12-verify-webview-options-before-creation",
    electronegativity: [],
  },
  {
    id: "navigation",
    title: "Nothing limits where windows can navigate",
    why: "If a link or script sends the window to another site, that site runs with your preload script.",
    fix: "Listen for will-navigate on every webContents and call preventDefault for URLs that are not yours.",
    docs: SEC + "13-disable-or-limit-navigation",
    electronegativity: ["LIMIT_NAVIGATION_JS_CHECK", "LIMIT_NAVIGATION_GLOBAL_CHECK"],
  },
  {
    id: "window-open",
    title: "Pages can open new windows freely",
    why: "New windows opened by a page inherit settings from the window that opened them.",
    fix: "Call setWindowOpenHandler and return { action: 'deny' } except for URLs you expect.",
    docs: SEC + "14-disable-or-limit-creation-of-new-windows",
    electronegativity: [],
  },
  {
    id: "open-external",
    title: "shell.openExternal gets an unchecked URL",
    why: "The operating system opens whatever it is given. A file:, smb: or custom scheme URL can start programs.",
    fix: "Parse the URL and allow only https: (and mailto: if needed) before calling shell.openExternal.",
    docs: SEC + "15-do-not-use-shellopenexternal-with-untrusted-content",
    electronegativity: ["OPEN_EXTERNAL_JS_CHECK"],
  },
  {
    id: "permission-handler",
    title: "Permission requests are not limited",
    why: "Electron grants camera, microphone, location and other permission requests by default.",
    fix: "Call session.setPermissionRequestHandler and approve only the permissions and origins you expect.",
    docs: SEC + "5-handle-session-permission-requests-from-remote-content",
    electronegativity: ["PERMISSION_REQUEST_HANDLER_JS_CHECK", "PERMISSION_REQUEST_HANDLER_GLOBAL_CHECK"],
  },
  {
    id: "csp",
    title: "Content Security Policy is missing or weak",
    why: "A Content Security Policy stops injected scripts from running, which is the first step of most attacks on Electron apps.",
    fix: "Add a policy such as default-src 'self'; script-src 'self' in a <meta> tag or a response header, without 'unsafe-inline' or 'unsafe-eval' for scripts.",
    docs: SEC + "7-define-a-content-security-policy",
    electronegativity: ["CSP_JS_CHECK", "CSP_HTML_CHECK", "CSP_GLOBAL_CHECK"],
  },
  {
    id: "insecure-url",
    title: "Content is loaded over plain HTTP",
    why: "Anyone on the network path can change the page or script.",
    fix: "Use an https: URL.",
    docs: SEC + "1-only-load-secure-content",
    electronegativity: ["HTTP_RESOURCES_JS_CHECK", "HTTP_RESOURCES_HTML_CHECK", "HTTP_RESOURCES_WITH_NODE_INTEGRATION_GLOBAL_CHECK"],
  },
  {
    id: "ipc-exposed",
    title: "The preload script exposes too much",
    why: "A page that can pick the IPC channel, or gets a whole Electron or Node.js module, can call every handler in the main process.",
    fix: "Expose one function per action with the channel name fixed inside it, or check the channel against a list.",
    docs: SEC + "20-do-not-expose-electron-apis-to-untrusted-web-content",
    electronegativity: ["PRELOAD_JS_CHECK"],
  },
  {
    id: "ipc-sender",
    title: "IPC handlers do not check who is calling",
    why: "Any frame in a window, including an embedded third-party page, can send IPC messages.",
    fix: "Check event.senderFrame.url at the start of handlers that do something sensitive.",
    docs: SEC + "17-validate-the-sender-of-all-ipc-messages",
    electronegativity: [],
  },
  {
    id: "execute-javascript",
    title: "Page code is built from values",
    why: "If a value in the string comes from outside, it runs as code in the page.",
    fix: "Send data with webContents.send, or put every value through JSON.stringify.",
    docs: "https://www.electronjs.org/docs/latest/api/web-contents#contentsexecutejavascriptcode-usergesture",
    electronegativity: ["DANGEROUS_FUNCTIONS_JS_CHECK"],
  },
  {
    id: "certificate-errors",
    title: "Invalid certificates are accepted",
    why: "HTTPS no longer protects the connection: anyone on the network path can read and change it.",
    fix: "Remove the override. To trust one private certificate, compare its fingerprint and accept only that one.",
    docs: "https://www.electronjs.org/docs/latest/api/app#event-certificate-error",
    electronegativity: ["CERTIFICATE_ERROR_EVENT_JS_CHECK", "CERTIFICATE_VERIFY_PROC_JS_CHECK"],
  },
  {
    id: "dangerous-switch",
    title: "A command line switch turns off protection",
    why: "Chromium switches apply to every window in the app.",
    fix: "Remove the switch, or set it only when app.isPackaged is false.",
    docs: "https://www.electronjs.org/docs/latest/api/command-line-switches",
    electronegativity: ["CUSTOM_ARGUMENTS_JS_CHECK", "CUSTOM_ARGUMENTS_JSON_CHECK"],
  },
  {
    id: "custom-protocol",
    title: "A custom protocol skips the Content Security Policy",
    why: "Content from a scheme with bypassCSP loads even where the policy forbids it.",
    fix: "Remove bypassCSP and add the scheme to the policy.",
    docs: "https://www.electronjs.org/docs/latest/api/protocol#protocolregisterschemesasprivilegedcustomschemes",
    electronegativity: ["PROTOCOL_HANDLER_JS_CHECK"],
  },
  {
    id: "warnings-disabled",
    title: "Electron's security warnings are hidden",
    why: "Electron prints a warning in the console for several of these problems. Hiding it hides new ones too.",
    fix: "Remove ELECTRON_DISABLE_SECURITY_WARNINGS and fix what the warnings name.",
    docs: SEC + "security-is-everyones-responsibility",
    electronegativity: ["SECURITY_WARNINGS_DISABLED_JS_CHECK", "SECURITY_WARNINGS_DISABLED_JSON_CHECK"],
  },
  {
    id: "electron-version",
    title: "This Electron version no longer gets security fixes",
    why: "Electron supports its newest three major versions. Older ones keep known Chromium and Node.js holes.",
    fix: "Update Electron to a supported major version.",
    docs: SEC + "16-use-a-current-version-of-electron",
    electronegativity: ["ELECTRON_VERSION_JSON_CHECK", "AVAILABLE_SECURITY_FIXES_GLOBAL_CHECK"],
  },
  {
    id: "fuses",
    title: "Electron fuses are left at their open defaults",
    why: "Local malware can use your signed app to run its own code, and your app's code can be swapped without being noticed.",
    fix: "Turn off runAsNode, nodeOptions and nodeCliInspect, and turn on onlyLoadAppFromAsar and embeddedAsarIntegrityValidation, with electronFuses in electron-builder or @electron/fuses.",
    docs: SEC + "19-check-which-fuses-you-can-change",
    electronegativity: [],
  },
];

export const RULE_IDS = new Set(RULES.map((r) => r.id));

/** Accepts this tool's rule names and Electronegativity's, in either of its two spellings. */
export function toRuleIds(name: string): string[] {
  if (RULE_IDS.has(name)) return [name];
  const flat = name.replace(/_/g, "").toLowerCase();
  return RULES.filter((r) => r.electronegativity.some((e) => e.replace(/_/g, "").toLowerCase() === flat)).map((r) => r.id);
}

export const ruleMeta = (id: string): RuleMeta => RULES.find((r) => r.id === id)!;
