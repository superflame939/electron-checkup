# Moving from Electronegativity

[Electronegativity](https://github.com/doyensec/electronegativity) was archived in October 2026, and its last release is from March 2023. electron-checkup is an independent project with its own code. It covers the same ground and accepts the old names, so switching is usually one line.

## The command

```diff
- npx @doyensec/electronegativity -i . -o results.sarif
+ npx electron-checkup -i . -o results.sarif
```

| Electronegativity | electron-checkup |
| --- | --- |
| `-i`, `-s`, `-e`, `-r`, `-l`, `-x` | The same |
| `-o file.sarif` | The same |
| `-o file.csv` | Not supported. Use `.json`, `.md` or `.sarif` |
| `-c certain` | `-c` alone |
| `-v false` | Not needed. Use `-f json` or `-f markdown` for short output |
| `-u 7..8` (upgrade checks) | Not supported. See Electron's [breaking changes](https://www.electronjs.org/docs/latest/breaking-changes) |
| `-p` (parser plugins) | Not needed |

**Exit code.** electron-checkup exits with 1 when it is certain of a `high` finding. Add `--fail-on never` to only report.

## The GitHub Action

```diff
- - uses: doyensec/electronegativity-action@v2
- - uses: github/codeql-action/upload-sarif@v1
-   with:
-     sarif_file: ../electronegativity_results
+ - uses: superflame939/electron-checkup@v0.1.1
+   with:
+     code-scanning: true
+     fail-on: never # remove this line to block pull requests
```

## Comments in your code

`eng-disable` comments keep working on the same line, or at the top of a file for the whole file. New comments can use the new names and give a reason:

```js
// electron-checkup-ignore-next-line open-external -- the URL comes from our own list
```

## Checks

Old names work with `-l`, `-x` and `eng-disable`.

| Electronegativity | electron-checkup |
| --- | --- |
| `NODE_INTEGRATION_JS_CHECK`, `NODE_INTEGRATION_ATTACH_EVENT_JS_CHECK` | `node-integration` |
| `CONTEXT_ISOLATION_JS_CHECK` | `context-isolation` |
| `SANDBOX_JS_CHECK` | `sandbox` |
| `WEB_SECURITY_JS_CHECK` | `web-security` |
| `INSECURE_CONTENT_JS_CHECK` | `insecure-content` |
| `EXPERIMENTAL_FEATURES_JS_CHECK`, `BLINK_FEATURES_JS_CHECK` | `experimental-features` |
| `REMOTE_MODULE_JS_CHECK` | `remote-module` |
| `ALLOWPOPUPS_HTML_CHECK`, `NODE_INTEGRATION_HTML_CHECK`, `WEB_SECURITY_HTML_CHECK`, `INSECURE_CONTENT_HTML_CHECK`, `BLINK_FEATURES_HTML_CHECK`, `EXPERIMENTAL_FEATURES_HTML_CHECK` | `webview-insecure` |
| `LIMIT_NAVIGATION_JS_CHECK`, `LIMIT_NAVIGATION_GLOBAL_CHECK` | `navigation` |
| `OPEN_EXTERNAL_JS_CHECK` | `open-external` |
| `PERMISSION_REQUEST_HANDLER_JS_CHECK`, `PERMISSION_REQUEST_HANDLER_GLOBAL_CHECK` | `permission-handler` |
| `CSP_JS_CHECK`, `CSP_HTML_CHECK`, `CSP_GLOBAL_CHECK` | `csp` |
| `HTTP_RESOURCES_JS_CHECK`, `HTTP_RESOURCES_HTML_CHECK`, `HTTP_RESOURCES_WITH_NODE_INTEGRATION_GLOBAL_CHECK` | `insecure-url` |
| `PRELOAD_JS_CHECK` | `ipc-exposed` |
| `DANGEROUS_FUNCTIONS_JS_CHECK` | `execute-javascript` |
| `CERTIFICATE_ERROR_EVENT_JS_CHECK`, `CERTIFICATE_VERIFY_PROC_JS_CHECK` | `certificate-errors` |
| `CUSTOM_ARGUMENTS_JS_CHECK`, `CUSTOM_ARGUMENTS_JSON_CHECK` | `dangerous-switch` |
| `PROTOCOL_HANDLER_JS_CHECK` | `custom-protocol` |
| `SECURITY_WARNINGS_DISABLED_JS_CHECK`, `SECURITY_WARNINGS_DISABLED_JSON_CHECK` | `warnings-disabled` |
| `ELECTRON_VERSION_JSON_CHECK`, `AVAILABLE_SECURITY_FIXES_GLOBAL_CHECK` | `electron-version` |
| `AUXCLICK_JS_CHECK`, `AUXCLICK_HTML_CHECK`, `AFFINITY_JS_CHECK`, `AFFINITY_HTML_CHECK`, `AFFINITY_GLOBAL_CHECK` | Left out: these options are gone from Electron or no longer matter |
| Upgrade checks (`-u`) | Left out |

Three checks behave differently on purpose:

- `context-isolation` and `sandbox` stay quiet when your Electron version already has the safe default.
- `csp` judges only what limits scripts. Inline styles are not reported.
- `custom-protocol` reports `bypassCSP`, not every protocol handler.

These checks are new: `webview-unguarded`, `window-open`, `ipc-sender` and `fuses`.
