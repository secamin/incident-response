# Remnant for PowerShell

by Secamin

Checks one Windows host for leftovers of an intrusion. No Python, no install, no
executable. Read-only: it changes nothing on the host and writes one case folder.

## Run it

1. Copy the whole folder to the host, for example to `C:\Tools\Remnant`.
2. Open PowerShell with "Run as administrator".
3. Run:

       cd C:\Tools\Remnant
       Get-ChildItem -Recurse | Unblock-File
       powershell -ExecutionPolicy Bypass -File .\Remnant.ps1

4. Choose quick, full or deep.
5. Open `cases\<host>_<time>\report.html` in any browser. It works offline.

## Options

    -Mode quick|full|deep   skip the question
    -Out E:\cases           write the case folder somewhere else
    -Paths D:\web,E:\apps   scan only these folders for files
    -Days 90                event log look-back
    -Resume / -Fresh        continue, or ignore, a stopped scan without asking
    -Yes                    do not ask to confirm deep mode
    -Update                 download the latest IOC lists (needs internet)
    -YaraExe C:\yara64.exe  apply the YARA rules in signatures\yara

Exit code: 0 nothing strong, 10 high findings, 20 critical findings, 1 could not start.

## What it checks

- **Files:** names, hashes, webshell and reverse-shell patterns, unsigned programs in staging folders
- **Event logs:** cleared logs, logons and brute force, new services, tasks and accounts, PowerShell, Defender, RDP, Sysmon, WMI, BITS, IIS
- **Persistence:** Run keys, services, scheduled tasks, startup folders, WMI subscriptions, Winlogon, LSA, IFEO, logon-screen backdoors
- **Processes:** wrong parent or folder, imitated names, suspicious command lines, unsigned modules
- **Network:** listeners, public connections, C2 list, hosts file, DNS cache, port forwarding, firewall

## What it does not do

- It does not read raw process memory (injected code, hollowing). Use `remnant.exe` or the Python version for that.
- YARA runs only if you add `yara64.exe` and rule files.
- In quick and full mode, only programs, scripts, documents and archives are hashed. Deep mode hashes every file up to 100 MB.
- A clean result does not prove the host is clean.

## If it does not start

- **"rules.json is missing":** antivirus may have removed it, because it lists the names of attack tools. Restore it and add an exclusion for the folder.
- **"running scripts is disabled":** use the command above with `-ExecutionPolicy Bypass`. If your organization enforces the policy by Group Policy, sign the script first.
- **Few or no Security events:** the window was not opened as administrator.

## Combine several hosts

Copy the case folders of all hosts into one folder on a machine with Python and run
`python remnant.py fleet <folder>`.

## IOC lists

`signatures/iocs` holds hash, file name and C2 lists from
[Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) by Florian Roth and
contributors, under the [Detection Rule License 1.1](https://github.com/Neo23x0/signature-base/blob/master/LICENSE).
