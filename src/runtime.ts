import { closeSync, openSync, readSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Runtime } from "./types.js";

/** The marker Electron puts in front of its fuses, from the @electron/fuses documentation. */
const SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
const VERSION_MARK = /Chrome\/[\d.]+ Electron\/(\d+\.\d+\.\d+(?:-[\w.]+)?)/;

export const FUSES = [
  "runAsNode",
  "cookieEncryption",
  "nodeOptions",
  "nodeCliInspect",
  "embeddedAsarIntegrityValidation",
  "onlyLoadAppFromAsar",
  "loadBrowserProcessSpecificV8Snapshot",
  "grantFileProtocolExtraPrivileges",
  "wasmTrapHandlers",
] as const;

/** Reads the fuses and the Electron version from one executable, in chunks. */
export function readBinary(path: string): Runtime | undefined {
  const fd = openSync(path, "r");
  const CHUNK = 8 * 1024 * 1024;
  const OVERLAP = 256;
  const buf = Buffer.alloc(CHUNK + OVERLAP);
  let fuses: Runtime["fuses"];
  let electron: string | undefined;
  try {
    let pos = 0;
    let kept = 0;
    for (;;) {
      const n = readSync(fd, buf, kept, CHUNK, pos);
      if (n === 0) break;
      const view = buf.subarray(0, kept + n);
      if (!fuses) {
        const at = view.indexOf(SENTINEL);
        const wire = at + SENTINEL.length;
        if (at >= 0 && wire + 2 < view.length && view[wire] === 1) {
          const count = Math.min(view[wire + 1]!, 32);
          if (wire + 2 + count <= view.length) {
            fuses = {};
            for (let i = 0; i < count; i++) {
              const c = String.fromCharCode(view[wire + 2 + i]!);
              fuses[FUSES[i] ?? `fuse${i + 1}`] = c === "1" ? "on" : c === "r" ? "removed" : "off";
            }
          }
        }
      }
      if (!electron) {
        for (let at = view.indexOf("Electron/"); at >= 0; at = view.indexOf("Electron/", at + 1)) {
          const m = VERSION_MARK.exec(view.toString("latin1", Math.max(0, at - 60), at + 40));
          if (m) {
            electron = m[1];
            break;
          }
        }
      }
      if (fuses && electron) break;
      pos += n;
      kept = Math.min(OVERLAP, view.length);
      view.copy(buf, 0, view.length - kept, view.length);
    }
  } finally {
    closeSync(fd);
  }
  return fuses || electron ? { fuses, electron, electronFrom: electron ? "binary" : undefined, binary: path } : undefined;
}

/** Finds the file that holds Electron itself in an install directory or a macOS bundle. */
export function findRuntime(root: string): Runtime {
  const candidates: { path: string; size: number }[] = [];
  const consider = (path: string): void => {
    try {
      const s = statSync(path);
      if (s.isFile() && s.size > 20 * 1024 * 1024) candidates.push({ path, size: s.size });
    } catch {
      /* unreadable */
    }
  };
  const framework = join(root, "Contents/Frameworks/Electron Framework.framework");
  for (const p of ["Versions/A/Electron Framework", "Versions/Current/Electron Framework", "Electron Framework"]) consider(join(framework, p));
  if (candidates.length === 0) {
    for (const name of safeList(root)) if (!/\.(pak|dat|bin|so(\.\d+)*|dll|asar|dylib)$/i.test(name)) consider(join(root, name));
  }
  candidates.sort((a, b) => b.size - a.size);
  for (const c of candidates.slice(0, 3)) {
    const found = readBinary(c.path);
    if (found) return found;
  }
  return {};
}

export function safeList(dir: string): string[] {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}
