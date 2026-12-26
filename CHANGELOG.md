# Changelog

## 0.1.1

Fixes for mistakes found by scanning more projects.

- `csp` reads a policy written as a list or a sum of parts as one policy. A policy in a file without Electron now needs review, because it may belong to a website in the same repository.
- `open-external` follows a check made in a helper function, such as `const r = check(url); if (r.ok) ...`.
- `certificate-errors` is no longer certain when the override is set only under a condition.
- `electron-version` points at the dependency in `package.json`, not at a script named `electron`.
- Files with auto-accessor decorators can be read.

## 0.1.0

First version.

- 24 rules based on Electron's security guide, for source code and finished builds.
- Text, JSON, Markdown and SARIF reports, a baseline, ignore comments and a config file.
- A GitHub Action with code scanning.
- Accepts Electronegativity's options, check names and `eng-disable` comments.
