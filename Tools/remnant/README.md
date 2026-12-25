# Remnant

by Secamin

- Developer: https://github.com/secamin

Compromise assessment for Windows and Unix servers. One run checks a host for
leftovers of an intrusion and writes a case folder with an offline HTML report.

Needs Python 3.6+ and nothing else. `yara-python` is optional (see below).

## Which version to use

| Version | Where | Needs on the host | Best for |
|---|---|---|---|
| PowerShell | `powershell/` | nothing (Windows PowerShell 4 or newer) | one Windows server or PC |
| Python | `remnant.py` | Python 3.6+ | Linux and Unix, full YARA, your own machines |
| Executable | built with `build/` | nothing | full YARA and raw memory checks without Python |
| Fleet view | `remnant.py fleet` | Python, on your primary host only | combining the results of many hosts |

PowerShell quick start, from an Administrator PowerShell in the `powershell` folder:

    powershell -ExecutionPolicy Bypass -File .\Remnant.ps1

See `powershell/README.md`. The rest of this page covers the Python version.

## Quick start

Full instructions for Windows and Linux, with and without installing anything
on the server, are in `docs/RUNNING.md`.

    # 1. On a machine with internet: pull the latest public rules and IOCs
    python3 remnant.py update

    # 2. Copy the whole folder to the server, then run as root / Administrator
    python3 remnant.py scan

    # 3. Open cases/<host>_<time>/report.html in any browser

While it runs, the scan shows a live line with the overall percentage, the
current step, the file or process being checked, and the critical and high
counts so far. Press Ctrl+C to stop early; a report is still written.

Exit code: 0 nothing strong, 10 high findings, 20 critical findings.

## What it checks

| Area | Windows | Unix |
|---|---|---|
| IOC and YARA | file names, hashes, YARA, C2 addresses against live connections and DNS cache | same |
| Event logs | Security, System, PowerShell, Defender, RDP, Sysmon, Task Scheduler, WMI, BITS, IIS logs | auth/secure/journal, wtmp, shell history, web access logs |
| Persistence | Run keys, services, scheduled tasks, startup folders, WMI subscriptions, Winlogon, LSA, IFEO, accessibility backdoors | cron, at, systemd, init, rc.local, shell profiles, ld.so.preload, SSH keys, sudoers, PAM, SUID |
| Memory and injection | private executable memory, in-memory PE images, hollowing, process tree and masquerading | anonymous RWX, memfd and deleted binaries, LD_PRELOAD, hidden PIDs, kernel-thread masquerading |

## Signatures (`update`)

| Source | What | Needs |
|---|---|---|
| YARA Forge | curated YARA from about 50 public repos (`--ruleset core|extended|full`) | nothing |
| Signature-Base | hash, file name and C2 IOCs | nothing |
| Feodo Tracker | botnet C2 IPs | nothing |
| ThreatFox | recent hashes, C2 IPs and domains | free key: `--abusech-key` or `ABUSECH_KEY` |
| `--extra` | `elastic`, `reversinglabs`, `eset`, or any GitHub / zip / .yar URL | nothing |

You can also drop your own files into `signatures/yara` and `signatures/iocs`.

YARA matching needs an engine on the scanned host: `pip install yara-python`,
or a `yara` binary on PATH. Without one, Remnant still runs file name, hash and
C2 IOCs plus built-in webshell and reverse-shell content checks.

VirusTotal's free API does not offer YARA rule downloads. Use it to confirm hits:

    python3 remnant.py vt cases/<case> --vt-key <key>

## Scan modes

`python remnant.py scan` asks which mode to use. To skip the question, pass `--mode`.

| Mode | Files | Events | Time |
|---|---|---|---|
| quick | critical locations only (temp, web roots, user profiles, autostart folders) | last 7 days | minutes |
| full | all local drives | last 30 days | an hour or more |
| deep | all local drives, files up to 100 MB | all history since the server was installed | many hours |

Every mode also runs network inspection and YARA on process memory.

Deep mode shows a warning and asks you to confirm (`--yes` skips the question).
Network inspection covers listening ports, connections to public addresses, the
hosts file and, on Windows, the DNS cache, port forwarding rules and firewall state.

## Stopping and resuming

Remnant saves a checkpoint after each check and every few seconds during the
file scan. If a scan is stopped (Ctrl+C, a crash, a reboot, a closed window),
the next `python remnant.py scan` finds it and asks whether to resume from
where it stopped or start again. Without a terminal, pass `--resume` or `--fresh`.

## Recommendations

Every finding carries ordered next steps ("What to do" in the report, and the
`recommendation` field in `results.json`, `findings.jsonl` and the CSV export).

## Other scan options

    --paths /var/www /opt  scan only these folders
    --days 90              event log look-back
    --dump-memory          save suspicious memory regions into the case folder
    --hayabusa <path>      add Hayabusa Sigma detections (Windows)

## Case folder

    report.html      offline report, open in a browser
    results.json     everything, machine readable
    findings.jsonl   one finding per line, ready for Splunk

## Many hosts: fleet view

1. Scan each host (any mode). Every scan records who logged on to the host from
   where, and where the host connected to.
2. Bring all case folders into one folder on your primary Remnant host. Any of these works:
   - write straight to a share: `remnant scan --out \\primary\remnant-cases`
   - copy the case folders by hand or with your deployment tool (SCCM, Ansible, GPO script)
   - run `Custom.Remnant.Scan` as a Velociraptor hunt and download the results
3. On the primary host:

       python remnant.py fleet <folder with all the cases>

4. Open `<folder>/_fleet/fleet.html`.

The fleet view shows:

- a map of the hosts with the likely attack path drawn and numbered in order
- the likely first host (patient zero), with the reasons and a confidence level
- the story: what happened on the first host, then each move to the next host
- the kill chain stages seen on each host
- files, rules, commands and accounts that appear on more than one host
- machines that appear in the logon evidence but were never scanned (scope to expand)

Re-run the command whenever new case folders arrive; the picture updates.
The path is inferred from logon records and finding times. Logs can be missing
or altered, so treat it as the leading hypothesis and confirm each step.

## Velociraptor

Two ways, both in `velociraptor/`:

1. Run Remnant from Velociraptor (best for many hosts). Import
   `Custom.Remnant.Scan.yaml`, zip this folder as the `RemnantKit` tool, then
   collect or hunt. Findings come back as rows and the case files as uploads.

2. Push an existing case from the host. The host must run a Velociraptor client.

       # once, on the server
       velociraptor --config server.config.yaml config api_client \
           --name remnant --role investigator,api api.config.yaml

       # on the host
       python3 remnant.py velo-push cases/<case> --api-config api.config.yaml \
           --velociraptor-bin /path/to/velociraptor

   This installs `Custom.Remnant.Upload` on the server and schedules it on this
   client, which then uploads the case folder.

## Windows without Python

Servers do not need Python. Build the executable once on any Windows machine
that has Python (your laptop), then copy the result to the servers:

    python remnant.py update
    powershell -ExecutionPolicy Bypass -File build\build_windows.ps1

This creates `dist\remnant-win64\` with `remnant.exe` and the `signatures`
folder, and `dist\remnant-win64.zip`. On the server, from an Administrator prompt:

    remnant.exe scan

To refresh rules later, run `python remnant.py update` on the laptop and copy
only the `signatures` folder across. Build with Python 3.12 if any server runs
Windows Server 2012 R2; newer Python versions need Server 2016 or later.

## Reading the results

A finding is a lead, not a verdict. Scores come from heuristics, so confirm
against what is normal for the server. A clean scan does not prove a host is
clean: an intruder using valid credentials and built-in tools may leave nothing
this tool looks for.
