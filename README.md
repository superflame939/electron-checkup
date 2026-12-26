# electron-checkup

A security scanner for Electron apps. It checks your source code or your finished build against [Electron's own security guide](https://www.electronjs.org/docs/latest/tutorial/security), tells you the file and line, and says how to fix each problem.

- **Source and builds.** Point it at a project folder, an unpacked Windows or Linux build, a macOS `.app`, or an `app.asar`. In builds it also reads the Electron version and the fuses from the executable.
- **Made for today's Electron.** It knows the defaults of each Electron version, so it does not warn about settings that are already safe.
- **Follows values.** Shared settings, spreads, imports and bundled code are resolved, so findings point at the line to change.
- **Honest about doubt.** Findings are either `certain` or marked `needs review`, and settings it could not read are listed, not passed.
- **Only reads.** It never runs your app, its build scripts or its config files, and it makes no network requests.

Coming from Electronegativity, which was archived in October 2026? Your options, rule names and `eng-disable` comments still work. See [Moving from Electronegativity](docs/electronegativity.md).

## Try it

```bash
npx electron-checkup            # the current folder
npx electron-checkup dist/mac/MyApp.app
npx electron-checkup app.asar
```

It needs Node.js 20 or newer.

```text
Node.js is available to web pages [node-integration]
  high   main.js:5:53
         Pages in this window get full Node.js access: nodeIntegration is on and context isolation is off.
         > const win = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });
  Why: With nodeIntegration on, any script that runs in the page can read files and start programs, ...
  Fix: Remove nodeIntegration, keep contextIsolation on, and expose the few functions the page needs ...
```

## Check every pull request

```yaml
name: electron-checkup
on: [push, pull_request]
permissions:
  contents: read
  security-events: write # only for code-scanning
jobs:
  checkup:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: superflame939/electron-checkup@v0.2.0
        with:
          code-scanning: true # shows findings in the Security tab and on pull requests
```

The job fails when there is a `high` finding that is `certain`. Results also appear in the job summary. Code scanning is free for public repositories; leave that line out for a private repository without it.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Folder, build, `.app` or `.asar` to check |
| `fail-on` | `high` | Fail from this level up: `high`, `medium`, `low`, `note` or `never` |
| `strict` | `false` | Also fail on findings that need review |
| `baseline` | | File with known findings to hide |
| `code-scanning` | `false` | Send results to GitHub code scanning |

## What it checks

Run `npx electron-checkup --list-rules` for the full list with the old Electronegativity names.

| Rule | Finds |
| --- | --- |
| `node-integration`, `context-isolation`, `sandbox`, `web-security` | Windows with weakened isolation, as they take effect in your Electron version |
| `insecure-content`, `experimental-features`, `remote-module` | Other risky window settings, and `@electron/remote` |
| `webview-insecure`, `webview-unguarded` | Unsafe `<webview>` attributes in HTML, JSX and Vue, and webviews nobody checks |
| `navigation`, `window-open`, `permission-handler` | Missing or always-yes handlers |
| `open-external` | `shell.openExternal` with a URL that nothing checks |
| `ipc-exposed`, `ipc-sender` | Preload scripts that hand the page `ipcRenderer` or let it pick any channel, and handlers that ignore the sender |
| `ipc-command` | Values from a page that reach a shell, pick the program to start, or run as code in the main process |
| `csp` | Missing, weak or removed Content Security Policies |
| `insecure-url`, `certificate-errors` | Plain HTTP content and accepted invalid certificates |
| `dangerous-switch`, `custom-protocol`, `execute-javascript`, `warnings-disabled` | Switches such as `--no-sandbox`, `bypassCSP`, code built from values, hidden warnings |
| `electron-version` | Electron versions that no longer get security fixes |
| `fuses` | Fuses left open, from your packaging config or from the build itself |

## Start with an app that already has findings

Write today's findings to a file and fail only on new ones:

```bash
npx electron-checkup --baseline .electron-checkup-baseline.json --update-baseline
npx electron-checkup --baseline .electron-checkup-baseline.json
```

To accept one finding for good, say why next to it:

```js
// electron-checkup-ignore-next-line sandbox -- the preload script needs fs, see issue 12
sandbox: false,
```

Settings for the whole project go in `.electron-checkup.json`:

```json
{
  "exclude": ["legacy/**"],
  "rules": { "ipc-sender": "off", "sandbox": "high" },
  "failOn": "medium"
}
```

## Use it from code

```js
import { scan, toSarif } from "electron-checkup";

const report = scan("path/to/app");
console.log(report.findings, report.unread);
```

## What it cannot do

- It reads code and does not run it. Values made at run time are listed as unread. A clean result is not proof that an app is safe.
- It does not look for general bugs, or for known holes in npm packages. Use a general scanner and `npm audit` for those. It follows shell commands only from IPC messages, through functions but not through methods of a class.
- Test files, `node_modules` and output folders are left out when scanning source.
- Installers (`.exe` setups, `.dmg`, `.AppImage`, `.deb`) have to be unpacked first.
- In minified code it finds less, because names are gone.
- Asar integrity is not judged on Linux, where Electron does not check it.

How it did on 20 real apps, misses included: [docs/comparison.md](docs/comparison.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A wrong finding is a bug: please report it.

## License

[MIT](LICENSE)
