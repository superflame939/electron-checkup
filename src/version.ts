import { readFileSync } from "node:fs";
export const NAME = "electron-checkup";
export const VERSION: string = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
export const HOMEPAGE = "https://github.com/superflame939/electron-checkup";
