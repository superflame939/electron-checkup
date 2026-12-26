# Contributing

```bash
npm ci --ignore-scripts
npm test
node dist/cli.js path/to/an/electron/app
```

## Where things are

- `src/project.ts` finds and reads files, `src/asar.ts` and `src/runtime.ts` read builds.
- `src/ast.ts` and `src/resolve.ts` parse code and work out values without running anything.
- `src/rules/` holds the rules, and `src/rules/meta.ts` their texts.

## Rules for rules

- Base a rule on Electron's documentation and link to it.
- Report `certain` only for what can be read in the code. Use `review` for the rest, and `couldNotRead` for values that cannot be worked out.
- Add at least one case that must be reported and one that must stay quiet to `test/rules.test.ts`.
- Never run, import or evaluate anything from the scanned app.

A wrong finding is a bug. Open an issue with a few lines of code that cause it. A missed problem is worth an issue too.

Run `npm test` before you open a pull request, and add a line to `CHANGELOG.md` when users will notice the change.

When a new Electron major comes out, the weekly "Electron versions" job fails. Run `npm run update-electron-data` and commit the result.
