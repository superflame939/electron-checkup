# How it compares

Measured on 26 December 2026 with electron-checkup 0.1.0, 0.1.1 and 0.2.0, [Electronegativity](https://github.com/doyensec/electronegativity) 1.10.3 and [electron-audit](https://github.com/gyugyu86/electron-audit) 0.1.11, on the source code of 20 public Electron apps.

These numbers come from the author of electron-checkup, so weigh them with that in mind. The rules were tuned while looking at the first 14 apps. The other 6 were scanned once, after the rules were finished.

**Apps.** First group: Caprine, dnsChanger, Element, Etcher, Ferdium, Jitsi Meet, LosslessCut, MarkText, minimal-repro, Pear Desktop, Responsively, Rocket.Chat, Signal, Zonote. Second group: draw.io, Electron Fiddle, FreeTube, Mattermost, Wire, Zettlr.

This page gives totals only. Which finding belongs to which app is left out on purpose.

## Did the scan finish?

| | Finished |
| --- | --- |
| electron-checkup | 20 of 20 |
| electron-audit | 20 of 20 |
| Electronegativity | 16 of 20 (it stopped with an error on four) |

## One setting, checked by hand

Context isolation is the setting that matters most, and all three tools report it. The app code of the 20 apps turns it off in 14 places, found with a text search and by reading each place. Test files are not counted.

| | Found | Reported where it is on |
| --- | --- | --- |
| electron-checkup | 14 of 14 | 0 |
| electron-audit | 13 of 14 | 37, all marked "heuristic" |
| Electronegativity | 5 of 14 | 25 |

Most of the wrong reports come from not knowing Electron's current default, or not following options kept in a variable.

## Findings called certain

Every `high` finding that electron-checkup was certain of was read by hand: 30 in all. 29 were right. One was in a test file whose name was not recognized, which is fixed.

In the first group, electron-audit had 50 findings of `high` or `critical` that it marked as high confidence. 26 were right, 7 repeated another finding on the same window, and 17 were not problems in the app: fixed URLs passed to `shell.openExternal`, commands in build scripts and tests, and Node.js integration that context isolation already keeps away from the page.

## Mistakes found later

Scanning ten more projects turned up four mistakes in 0.1.0: two kinds of false alarm, one finding that was too sure of itself, and one that pointed at the wrong line. They are fixed in 0.1.1, and the results above are the same in every version since. There will be more: please report them.

## Commands from a page (new in 0.2.0)

The `ipc-command` rule follows values from IPC messages to shells, programs and eval. It was run on the 20 apps and the ten later projects, and reported four places. All four were read by hand, and in all four a value from the page does get there, one of them called certain and three marked for review. That does not mean they can be attacked: a page has to be taken over first. Reading the other files in these projects that both handle IPC and start programs turned up no direct case that it missed, but it does not follow values through methods of a class.

## What the others do better

- **electron-audit** finds commands built from values and passed to a shell, anywhere in the code. electron-checkup looks only at what arrives in IPC messages.
- **Electronegativity** has checks for moving between two Electron versions.
- **[hexvero](https://github.com/maximilianfeix/hexvero)** compares two finished builds and shows which IPC channels, preload functions and hosts changed. It also has an audit command for a single build. It was not run for this comparison; going by its documentation, it reads finished builds, not source code.
- **[bundle-provenance](https://github.com/koodikiht/bundle-provenance)** checks fuses, macOS entitlements and bundled packages in finished builds in more depth. It was not run either.

## Finished builds

electron-checkup was run on one real build, Visual Studio Code 1.151.1 for Linux: about 40 seconds for 280 files, with the Electron version and all nine fuses read from the executable. Reading macOS and Windows builds is tested only with small made-up builds so far.
