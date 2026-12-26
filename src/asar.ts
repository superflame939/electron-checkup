import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { join } from "node:path";

const MAX_HEADER = 128 * 1024 * 1024;

export interface AsarEntry {
  path: string;
  size: number;
  read(): Buffer;
}

/** Lists the files of an asar archive without extracting anything. Links and unsafe names are skipped. */
export function readAsar(archive: string): AsarEntry[] {
  const fd = openSync(archive, "r");
  let header: any;
  let base: number;
  let total: number;
  try {
    total = fstatSync(fd).size;
    const head = Buffer.alloc(16);
    if (readSync(fd, head, 0, 16, 0) !== 16 || head.readUInt32LE(0) !== 4) throw new Error("not an asar archive");
    const headerSize = head.readUInt32LE(4);
    const jsonSize = head.readUInt32LE(12);
    if (headerSize > MAX_HEADER || headerSize + 8 > total || jsonSize > headerSize - 8) throw new Error("damaged asar header");
    const json = Buffer.alloc(jsonSize);
    readSync(fd, json, 0, jsonSize, 16);
    header = JSON.parse(json.toString("utf8"));
    base = 8 + headerSize;
  } finally {
    closeSync(fd);
  }
  const out: AsarEntry[] = [];
  const walk = (node: any, prefix: string, depth: number): void => {
    if (!node?.files || typeof node.files !== "object" || depth > 64) return;
    for (const [name, child] of Object.entries<any>(node.files)) {
      if (name === "" || name === "." || name === ".." || /[/\\\0]/.test(name)) continue;
      const path = prefix ? `${prefix}/${name}` : name;
      if (child?.files) walk(child, path, depth + 1);
      else if (child && !child.link && Number.isSafeInteger(child.size) && child.size >= 0) {
        const size: number = child.size;
        if (child.unpacked) {
          const disk = join(`${archive}.unpacked`, path);
          if (existsSync(disk) && statSync(disk).isFile()) out.push({ path, size, read: () => readFileSync(disk) });
          continue;
        }
        const offset = Number(child.offset);
        if (!Number.isSafeInteger(offset) || offset < 0 || base + offset + size > total) continue;
        out.push({
          path,
          size,
          read: () => {
            const f = openSync(archive, "r");
            try {
              const buf = Buffer.alloc(size);
              readSync(f, buf, 0, size, base + offset);
              return buf;
            } finally {
              closeSync(f);
            }
          },
        });
      }
    }
  };
  walk(header, "", 0);
  return out;
}
