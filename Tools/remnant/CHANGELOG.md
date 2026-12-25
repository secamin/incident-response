# Changelog

## 1.3.0 (2026-12-25)

- Remnant for PowerShell (`powershell/`): scans one Windows host with no Python and no executable.
  Same modes, resume, report and recommendations; its case folders work in the fleet view.
- Public IOC lists are included for the PowerShell version; `-Update` refreshes them.
- Repeated identical events are one finding with a count and first/last time (PowerShell version).
- Fixed: the Python version flagged Microsoft Defender's own service as running from an unusual folder.

## 1.2.0 (2026-11-11)

- Fleet view: `remnant fleet <folder>` combines the case folders of many hosts into one report
  (`fleet.html`): network map of the likely attack path, patient zero with confidence and reasons,
  step-by-step story, kill chain per host, indicators shared between hosts, and machines to scan next.
- Each host scan now records inbound and outbound remote access (RDP, network logons, explicit
  credentials, SSH, live connections) with times, and the host's own addresses, so hosts can be linked.
- Suspected hosts are grouped into separate intrusions when nothing links them.

## 1.1.3 (2026-11-10)

- Added `docs/RUNNING.md`: how to run on Windows and Linux, with and without installing dependencies.
- `build/build_linux.sh` now produces a ready-to-copy `dist/remnant-linux64` folder and tarball.

## 1.1.2 (2026-11-10)

- Windows executable: `build\build_windows.ps1` now produces a ready-to-copy `dist\remnant-win64` folder
  (remnant.exe plus signatures). The executable finds the signatures folder next to itself.

## 1.1.1 (2026-11-10)

- Verdict wording no longer states a compromise as fact: "Suspected compromise" and "Possible compromise" until an analyst confirms.

## 1.1.0 (2026-11-10)

- Scan modes: quick, full and deep, chosen at start or with `--mode`. Deep mode warns and asks to confirm.
- Network inspection and YARA on process memory run in every mode.
- Stop and resume: checkpoints during the scan; the next run offers to resume or start again.
- Recommendations: every finding carries ordered next steps, in the report, CSV and JSON.
- Live progress line with percentage, current step, finding counts and elapsed time; summary at the end.
- Start-up banner with tool information, developer and available commands.
- Report: logo and "by Secamin"; findings shown under "System and network".
- Remnant no longer scans its own folder, rules or output.
- Quick mode covers critical locations only.

## 1.0.0 (2026-11-09)

- First version: IOC and YARA scan, event logs, persistence, memory and injection checks for Windows and Unix.
- Signature updater (YARA Forge, Signature-Base, Feodo Tracker, ThreatFox) and VirusTotal hash lookup.
- Offline HTML report, Velociraptor artifacts and `velo-push`.
