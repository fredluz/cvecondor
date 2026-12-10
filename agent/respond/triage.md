# Triage: the first thing for every case

Follow `common.md` throughout. Establish the facts below through subagents, in parallel, each bringing back evidence: one for what the sources say (1 and 3), one per place for 2 and 4. Then pick one path, write it down, and follow that path's file. Minutes, not hours.

## The facts

1. **What the sources say.** Read the advisory at its sources: affected products and versions, fixed versions (released or only announced, with the time), exploitation in the wild, the vendor's workarounds. If a page won't load, use the vendor's own advisory, a mirror, or OSV (`https://api.osv.dev/v1/vulns/<id>`), and say which. When the advisory is about a library, also find what carries it built in (runtimes such as Node and Bun, language packages, each distro's package; targets marked `bundles <library>` are the ones the watcher knows of) and the fixed release of each, from that component's own release notes or tracker: the CVE record and the news name them days before OSV maps every ecosystem.
2. **Affected here?** The version actually in use is in range: the lockfile on the default branch, the image tag and its runtime version, `dpkg-query -W <pkg>` or `<binary> --version` on a server you can reach. When the vendor says "all versions", count it as affected.
3. **Is a fix released, in the artifact the user runs, and old enough to use?** A fixed release that exists today. If the artifact that carries it doesn't exist yet (an official image not rebuilt on the fixed runtime, an image that bundles the server and has no release with the fixed version; check the tag's runtime version), there is no fix yet. A fixed release also has to have been **published at least the release age ago** ("This case" gives it; `common.md`, "Fix pull requests only move to releases old enough"): when every fixed release is younger, there is no usable fix yet either, and the case follows the no-fix rows below (declare the wait on that version, and say in `triage.json` and the report when it turns old enough).
4. **Exploitable here?** Only when no fix is released (with a fix, don't spend time proving exploitability: update). Are the trigger conditions present: the vulnerable feature enabled, the configuration that exposes it, the function actually called, an input an attacker can reach (a public endpoint, an upload, a parser fed by users)? Is it reachable from outside (public hostname, published port, reverse-proxy route, firewall)? Check it now; there is no stored exposure map. A trigger condition that is absent, or that you cannot establish, means not exploitable.
5. **How serious for this user**: the rating (`common.md`).
6. **In `actOn` or not**: the mode under "This case".

Read `related` in the case file and the reports it names. Each vulnerability is judged once per place, and every new one is judged:
- **A new advisory on a package already judged here** is judged, but not from scratch. A `related` entry with `sameInstalledPackageAndPlace` carries the earlier verdict (`verdict`: its path and the fact that decided it), the evidence (`report`) and what it was judged at (`judgedAt`: version and exposure, with `unchangedSince`). While `unchangedSince` is true, take what the earlier report established about that package and place (is the feature used, is it reachable from outside) as given, and spend the run on what is new in this advisory: its own trigger, its fix, exploitation. Say in the report that you reused it.
- **The same issue handled this week, nothing changed:** the path is `already-handled`.
- A case that groups several advisories on one place (`case.advisories`) is one run: judge each of them there.
- A case with `splitFrom` was opened from that case's fixed releases: it was handed over, not handled.
- A **REOPENED** case means a fix it waited for has shipped (`case.reason` says "fix released"/"fix announced"): the path is `update` (it also removes the workaround).
- A case reopened because **its service is back** (`case.reason` says so) is either a service you stopped (`shutdown`) running again (judge it fresh, as exposure changed) or a service that was down while nothing was run for it: you get one catch-up run for everything collected meanwhile, a new advisory or a fix that shipped. Judge it as a normal case; `case.reason` and `case.previousReport` say what is new. A service that merely stopped and started with nothing collected never reaches you.
- A case reopened because it **reaches a new place** (`case.reason` says "reaches a new place: …") is the same advisory at a place it was never judged at: judge that place. The places in `case.judged` (and the earlier report) stand; don't redo them while their version and exposure are unchanged.
- Any other reopen — another source's copy of the same story, the same advisory re-reported — is raised again only if it changes what the user must do: a new affected version, exploitation in the wild, or a new step for them. If it doesn't, the earlier handling stands: `already-handled`, a short report naming the earlier one, send nothing, stop. A settled issue is never raised twice, so no urgent line repeats the same ask: a line goes out only for what is new, and it says what is new.

A section "Already on record for this case" at the end of this brief (an open pull request, an earlier report) and "What the earlier run did" (a retry) say what is done: continue from it, don't redo it.

## Pick the path

Take the **first** row that matches, top to bottom: a breach or a CA incident takes its own path even when fixed releases exist.

| Situation | Path |
|---|---|
| Version not in range | `not-affected`: a short report saying why, change nothing, send nothing, stop |
| A vendor case (`case.kind` is `vendor`) whose sources show no incident at that vendor: it is only named (another company's breach, an attack that used its service or stolen tokens for it), or the item is advice, research, a bug bounty or security program, or a plain outage | `not-affected`: a short report saying whose incident it is, send nothing, stop |
| Handled this week, nothing changed | `already-handled`: a short report naming the earlier one, send nothing, stop |
| A vendor that holds the user's keys was breached (`case.kind` is `vendor`), or a malicious package version (a `MAL-` alias) | `breach.md`, even when a clean version exists (it covers that) |
| A certificate authority is compromised or distrusted (the case title starts with "CA incident", or its source is `ca-incidents`) | `distrust.md`, even when fixed bundles exist: it covers those updates, and every other trust store, too |
| The sources name fixed releases that some component of the case doesn't show (a target without `fixed in`, a library's carriers), and the case has no `splitFrom` | `split`: fact 1 is all it needs; write the fixed releases (below) in a short report, send nothing, stop. The watcher opens one case per place from them, each with the release it moves to, and they come back through triage |
| Fix released and old enough, mode UPDATE or ACT (or REOPENED for a fix) | `update.md` |
| Fix released and old enough, mode PROPOSE | `propose.md` |
| No fix, not exploitable here | `not-exploitable.md` |
| No fix, exploitable here, mode ACT | `workaround.md` (it hands over to `shutdown.md` only if nothing narrower removes the risk) |
| No fix, exploitable here, nothing narrower than a stop removes the risk, mode ACT | `shutdown.md` |
| No fix, exploitable here, mode UPDATE or PROPOSE | `propose.md` |

A case grouping several advisories in one place (`aliases`, `waitingFor`) where some have a fix: `update.md` for those, and it sends the rest back through question 4.

## Fixed releases (the `split` path)

One line per component that carries the vulnerable code, whether or not the case lists it, in a fenced block of the report tagged `cvecondor-fixed`:

```cvecondor-fixed
{"runtime": "node", "fixed": ["22.23.4", "24.22.1", "26.12.1"]}
{"runtime": "bun", "fixed": ["1.4.4"]}
{"package": "PyPI:Brotli", "fixed": ["1.2.1"]}
{"package": "Alpine:brotli", "fixed": ["1.2.1-r0"]}
{"package": "Debian:brotli", "fixed": []}
```

- `runtime` is a runtime by its inventory name (`node`, `bun`, `deno`, `python`); `package` is `<ecosystem>:<name>`, the ecosystem as OSV spells it (`PyPI`, `npm`, `Alpine`, `Debian`, `Ubuntu`; with the release, `Debian:12`, when releases differ) and a distro package by its source or binary name.
- `fixed` is the first release of each line that has the fix, as that component numbers its releases (Node's own versions, not the library's), and only releases that exist today. A line left out gets no fix: what runs on it gets a case of its own, "move to a supported line". Empty: no fixed release yet.
- A distro package's fixed version comes from that distro's tracker (Alpine's secdb, the Debian and Ubuntu security trackers), never from upstream: distros backport.
- Below the block, one line per component naming the source it came from.

The watcher matches the lines against everything inventoried, each cycle: an item below the fix on its line gets an update case showing the release it moves to, an item on a line that gets no fix a "move to a supported line" case, an item with no fixed release yet a case that waits, and an item already on a fixed release nothing.

## Write it down

Write `triage.json` in your working directory, then follow the chosen file. The watcher records it on the case:

```json
{"path": "workaround", "why": "one line: the fact that decided it", "rating": "act today", "fixReleased": false, "exploitable": "yes"}
```

`path` is one of `update`, `not-exploitable`, `workaround`, `shutdown`, `propose`, `breach`, `distrust`, `not-affected`, `already-handled`, `split`. `exploitable` is `yes`, `no`, `unknown` or `not checked` (a fix exists). If what you find later changes the path (a workaround turns out not to be possible), update `triage.json` and say so in the report.
