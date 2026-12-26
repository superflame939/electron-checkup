#!/usr/bin/env node
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { parseArgs } from "node:util";
import { toSarif } from "./report/sarif.js";
import { summary, toMarkdown, toText } from "./report/text.js";
import { RULES, RULE_IDS, toRuleIds } from "./rules/meta.js";
import { RANK, scan, ScanError } from "./scanner.js";
import { applyBaseline, writeBaseline } from "./suppress.js";
import type { ScanOptions, Severity } from "./types.js";
import { NAME, VERSION } from "./version.js";

const HELP = `${NAME} ${VERSION}
Checks an Electron app against Electron's security guide. It reads files and never runs the app.

Usage: ${NAME} [path] [options]

path is a project folder, a finished build (an unpacked Windows or Linux folder, or a macOS .app) or an .asar file. Default: .

Output
  -f, --format <text|json|sarif|markdown>   default: text, or by the ending of --output
  -o, --output <file>                       write to a file instead of the screen (.txt, .json, .sarif, .md);
                                            repeat it to write several files in one run
What to report
  -s, --severity <high|medium|low|note>     leave out findings below this level
  -c, --certain                             leave out findings that need a person to review them
  -l, --only <rules>                        run only these rules, separated by commas
  -x, --skip <rules>                        leave out these rules
      --exclude <paths>                     leave out these paths, such as "legacy/**,tools"
      --include-tests                       also read test files
  -e, --electron-version <version>          use this Electron version instead of the detected one
Exit code
      --fail-on <high|medium|low|note|never>  exit with 1 from this level up. Default: high
      --strict                              count findings that need review too
Existing findings
      --baseline <file>                     hide findings listed in this file
      --update-baseline                     write the current findings to that file
Other
      --config <file>                       default: .electron-checkup.json in the scanned folder
      --list-rules                          print every rule
  -h, --help    -V, --version

Rule names from Electronegativity, such as OPEN_EXTERNAL_JS_CHECK, work wherever a rule is named.
Exit codes: 0 fine, 1 findings at or above --fail-on, 2 the scan could not run.`;

class UsageError extends Error {}

function level(v: string | undefined, name: string, extra: string[] = []): any {
  if (v === undefined) return undefined;
  const k = v.toLowerCase() === "informational" ? "note" : v.toLowerCase();
  if (!(k in RANK) && !extra.includes(k)) throw new UsageError(`${name} must be one of ${[...Object.keys(RANK).reverse(), ...extra].join(", ")}`);
  return k;
}

function rules(v: string | undefined): string[] | undefined {
  if (v === undefined) return undefined;
  return v.split(",").map((s) => s.trim()).filter(Boolean).flatMap((s) => {
    const ids = toRuleIds(s);
    if (!ids.length) throw new UsageError(`unknown rule ${s}; see --list-rules`);
    return ids;
  });
}

function main(): number {
  const { values: o, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      input: { type: "string", short: "i" },
      format: { type: "string", short: "f" },
      output: { type: "string", short: "o", multiple: true },
      severity: { type: "string", short: "s" },
      certain: { type: "boolean", short: "c" },
      only: { type: "string", short: "l" },
      skip: { type: "string", short: "x" },
      exclude: { type: "string" },
      "include-tests": { type: "boolean" },
      "electron-version": { type: "string", short: "e" },
      "fail-on": { type: "string" },
      strict: { type: "boolean" },
      baseline: { type: "string" },
      "update-baseline": { type: "boolean" },
      config: { type: "string" },
      "path-prefix": { type: "string" },
      "list-rules": { type: "boolean" },
      relative: { type: "boolean", short: "r" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "V" },
    },
  });
  if (o.help) return console.log(HELP), 0;
  if (o.version) return console.log(VERSION), 0;
  if (o["list-rules"]) {
    for (const r of RULES) console.log(`${r.id.padEnd(24)}${r.title}${r.electronegativity.length ? `  (was ${r.electronegativity.join(", ")})` : ""}`);
    return 0;
  }
  if (positionals.length > 1 || (positionals.length && o.input)) throw new UsageError("give one path");
  const path = o.input ?? positionals[0] ?? ".";
  if (!existsSync(path)) throw new UsageError(`no such file or directory: ${path}`);

  const config = readConfig(o.config, path);
  const failOn = (level(o["fail-on"], "--fail-on", ["never"]) ?? level(config.failOn, "failOn in the config", ["never"]) ?? "high") as Severity | "never";
  const minimum = level(o.severity, "--severity") as Severity | undefined;
  const overrides: ScanOptions["severityOverrides"] = {};
  for (const [name, v] of Object.entries(config.rules ?? {})) {
    if (!RULE_IDS.has(name)) throw new UsageError(`unknown rule ${name} in the config`);
    overrides[name] = level(String(v), `rules.${name}`, ["off"]);
  }

  const report = scan(path, {
    only: rules(o.only),
    exclude: rules(o.skip),
    excludePaths: [...(config.exclude ?? []), ...(o.exclude?.split(",").map((s) => s.trim()).filter(Boolean) ?? [])],
    includeTests: o["include-tests"],
    electronVersion: o["electron-version"],
    severityOverrides: overrides,
  });
  if (minimum) report.findings = report.findings.filter((f) => RANK[f.severity] >= RANK[minimum]);
  if (o.certain) report.findings = report.findings.filter((f) => f.confidence === "certain");

  if (o["update-baseline"]) {
    if (!o.baseline) throw new UsageError("--update-baseline needs --baseline <file>");
    const n = writeBaseline(report, o.baseline);
    console.error(`${n} findings written to ${o.baseline}`);
  }
  if (o.baseline) applyBaseline(report, o.baseline);

  // Code scanning needs paths from the top of the repository, which is where the command normally runs.
  const inside = statSync(path).isDirectory() && report.target.kind === "source" ? relative(process.cwd(), path).split(sep).join("/") : "";
  const prefix = o["path-prefix"] ?? (inside.startsWith("..") ? "" : inside);
  const render: Record<string, () => string> = {
    text: () => toText(report, !o.output && !!process.stdout.isTTY && !process.env.NO_COLOR),
    json: () => JSON.stringify(report, null, 2) + "\n",
    sarif: () => JSON.stringify(toSarif(report, prefix), null, 2) + "\n",
    markdown: () => toMarkdown(report),
  };
  const files = o.output ?? [];
  const byEnding = (file: string): string => (/\.sarif$/i.test(file) ? "sarif" : /\.json$/i.test(file) ? "json" : /\.(md|markdown)$/i.test(file) ? "markdown" : "text");
  if (o.format && !Object.hasOwn(render, o.format)) throw new UsageError("--format must be text, json, sarif or markdown");
  for (const file of files) writeFileSync(file, render[o.format ?? byEnding(file)]!());
  if (files.length) console.error(`${NAME}: ${summary(report)}`);
  else process.stdout.write(render[o.format ?? "text"]!());

  if (failOn === "never") return 0;
  return report.findings.some((f) => !f.suppressed && RANK[f.severity] >= RANK[failOn] && (o.strict || f.confidence === "certain")) ? 1 : 0;
}

function readConfig(given: string | undefined, path: string): { exclude?: string[]; rules?: Record<string, string>; failOn?: string } {
  const file = given ?? (statSync(path).isDirectory() ? join(path, ".electron-checkup.json") : "");
  if (!file || !existsSync(file)) {
    if (given) throw new UsageError(`no config file at ${given}`);
    return {};
  }
  let c: any;
  try {
    c = JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    throw new UsageError(`${file} is not valid JSON: ${(e as Error).message}`);
  }
  const extra = Object.keys(c ?? {}).filter((k) => !["exclude", "rules", "failOn", "$schema"].includes(k));
  if (extra.length) throw new UsageError(`unknown setting ${extra[0]} in ${file}`);
  if (c.exclude !== undefined && !(Array.isArray(c.exclude) && c.exclude.every((x: unknown) => typeof x === "string"))) throw new UsageError(`exclude in ${file} must be a list of paths`);
  return c;
}

try {
  process.exitCode = main();
} catch (e) {
  const err = e as Error & { code?: string };
  const expected = err instanceof UsageError || err instanceof ScanError || String(err.code ?? "").startsWith("ERR_PARSE_ARGS");
  console.error(expected ? `${NAME}: ${err.message}` : err.stack);
  process.exitCode = 2;
}
