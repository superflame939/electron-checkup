import { parse as parseYaml } from "yaml";
import { DATA_DATE, MAJOR_RELEASED } from "../data/electron.js";
import type { Context } from "../context.js";
import type { Project, SourceFile } from "../project.js";
import { SWITCHES } from "./session.js";

const json = (f: SourceFile): any => {
  try {
    return JSON.parse(f.text.replace(/^\uFEFF/, ""));
  } catch {
    return undefined;
  }
};

/** Works out the Electron version: the build itself, then lockfiles, then package.json. */
export function detectVersion(p: Project): { version?: string; from?: string; file?: SourceFile } {
  if (p.runtime.electron) return { version: p.runtime.electron, from: "the build" };
  let wanted: { range: string; file: SourceFile } | undefined;
  for (const f of [...p.configs].sort((a, b) => a.path.split("/").length - b.path.split("/").length)) {
    if (!/package\.json$/.test(f.path)) continue;
    const j = json(f);
    const range = j?.devDependencies?.electron ?? j?.dependencies?.electron ?? j?.optionalDependencies?.electron;
    if (typeof range === "string") {
      wanted = { range, file: f };
      break;
    }
  }
  if (!wanted) return {};
  for (const l of p.locks) {
    const m = /package-lock\.json$/.test(l.path)
      ? /"node_modules\/electron":\s*\{\s*"version":\s*"([\d.]+[\w.-]*)"/.exec(l.text)
      : /yarn\.lock$/.test(l.path)
        ? /^"?electron@[^\n]*:\n\s+version:?\s+"?([\d.]+[\w.-]*)/m.exec(l.text)
        : /^\s+'?\/?electron[@/](\d+\.\d+\.\d+[\w.-]*)'?(?:\(.*\))?:/m.exec(l.text);
    if (m) return { version: m[1], from: l.path, file: wanted.file };
  }
  const m = /(\d+)(?:\.(\d+|x))?(?:\.(\d+|x))?/.exec(wanted.range);
  return m ? { version: m[0], from: wanted.file.path, file: wanted.file } : {};
}

export function checkVersion(ctx: Context, found: ReturnType<typeof detectVersion>): void {
  const { major } = ctx;
  if (major === undefined) return;
  const ended = MAJOR_RELEASED[major + 3];
  if (!ended) return;
  const newest = Math.max(...Object.keys(MAJOR_RELEASED).map(Number));
  const file = found.file ?? anyFile(ctx.project);
  if (!file) return;
  const at = found.file ? dependencyAt(file) : 0;
  const old = newest - major >= 6;
  ctx.report("electron-version", old ? "high" : "medium", "certain", `Electron ${found.version ?? major} stopped getting security fixes on ${ended}. Supported now: ${newest - 2}, ${newest - 1} and ${newest} (list from ${DATA_DATE}).`, file, at);
}

/** Where package.json names Electron as a dependency. A script may have the same name. */
function dependencyAt(file: SourceFile): number {
  const deps = json(file);
  for (const list of ["devDependencies", "dependencies", "optionalDependencies"]) {
    if (deps?.[list]?.electron === undefined) continue;
    const start = file.text.search(new RegExp(`"${list}"\\s*:\\s*\\{`));
    const at = start < 0 ? -1 : file.text.slice(start).search(/"electron"\s*:/);
    if (at >= 0) return start + at;
  }
  return 0;
}

function anyFile(p: Project): SourceFile | undefined {
  return p.configs.find((f) => /package\.json$/.test(f.path)) ?? [...p.files.values()][0];
}

/** The state each fuse should have, whether its default is wrong, and what goes wrong otherwise. */
const WANTED: [string, "on" | "off", string][] = [
  ["runAsNode", "off", "ELECTRON_RUN_AS_NODE turns the app into a plain Node.js"],
  ["nodeOptions", "off", "NODE_OPTIONS can load code into the app"],
  ["nodeCliInspect", "off", "--inspect opens a debugger into the app"],
  ["onlyLoadAppFromAsar", "on", "an app folder placed next to app.asar replaces the app's code"],
  ["embeddedAsarIntegrityValidation", "on", "changes to app.asar go unnoticed"],
];

export function checkFuses(ctx: Context): void {
  const p = ctx.project;
  if (p.kind === "build") {
    const fuses = p.runtime.fuses;
    const file = anyFile(p);
    if (!fuses || !file) return;
    // Electron checks asar integrity on macOS and Windows only.
    const linux = !/\.exe$|Electron Framework$/i.test(p.runtime.binary ?? "");
    const bad = WANTED.filter(([n, want]) => fuses[n] && fuses[n] !== "removed" && fuses[n] !== want && !(n === "embeddedAsarIntegrityValidation" && linux));
    if (!bad.length) return;
    const open = bad.some(([, want]) => want === "off");
    ctx.report("fuses", open ? "medium" : "low", "certain", `Read from the build: ${bad.map(([n, , risk]) => `${n} is ${fuses[n]} (${risk})`).join("; ")}.`, file, 0);
    return;
  }
  if (p.kind !== "source") return;
  let packager: SourceFile | undefined;
  let set: Record<string, unknown> | undefined;
  for (const f of p.configs) {
    const name = f.path.split("/").at(-1)!;
    if (/^forge\.config|\.[cm]?[jt]s$/.test(name)) {
      packager ??= f;
      if (/FusesPlugin|electronFuses|flipFuses|FuseV1Options/.test(f.text)) return;
      continue;
    }
    let conf: any;
    if (name === "package.json") {
      const j = json(f);
      conf = j?.build;
      if (!conf?.appId && !conf?.files && !conf?.productName && !conf?.mac && !conf?.win && !j?.config?.forge) continue;
    } else if (/ya?ml$/.test(name)) {
      try {
        conf = parseYaml(f.text);
      } catch {
        continue;
      }
    } else conf = json(f);
    packager ??= f;
    if (conf?.electronFuses) set = conf.electronFuses;
    const args = conf?.linux?.executableArgs;
    for (const a of Array.isArray(args) ? args : []) {
      const hit = SWITCHES[String(a).replace(/^--/, "").split("=")[0]!];
      if (hit) ctx.report("dangerous-switch", hit[0], "certain", `The Linux package starts the app with ${a}, which ${hit[1]}.`, f, Math.max(0, f.text.indexOf(String(a))));
    }
  }
  if (!packager) return;
  if (set) {
    const flipped: Record<string, string> = {
      runAsNode: "runAsNode",
      nodeOptions: "enableNodeOptionsEnvironmentVariable",
      nodeCliInspect: "enableNodeCliInspectArguments",
      onlyLoadAppFromAsar: "onlyLoadAppFromAsar",
      embeddedAsarIntegrityValidation: "enableEmbeddedAsarIntegrityValidation",
    };
    const bad = WANTED.filter(([n, want]) => set![flipped[n]!] !== (want === "on"));
    if (bad.length) ctx.report("fuses", "low", "certain", `These fuses keep an unsafe value: ${bad.map(([n]) => flipped[n]).join(", ")}.`, packager, Math.max(0, packager.text.indexOf("electronFuses")));
    return;
  }
  for (const f of p.files.values()) if (/flipFuses|FuseV1Options/.test(f.text)) return;
  ctx.report("fuses", "low", "certain", "No fuse settings were found in the packaging setup, so the build keeps Electron's open defaults.", packager, Math.max(0, packager.text.search(/"build"\s*:/)));
}
