# Running Remnant on Windows and Linux

There are two ways to run Remnant on a server:

| Way | Server needs | YARA rules applied | Best for |
|---|---|---|---|
| Standalone executable | nothing | yes | production servers, no installs allowed |
| Python script | Python 3.6+, plus `yara-python` for YARA | yes, once `yara-python` is installed | your own machines, testing, development |

Both ways need the `signatures` folder, which you fill once on a machine with
internet access (step 1). Servers never need internet.

Always run the scan as Administrator (Windows) or root (Linux). Without that,
the scan still runs, but memory, log and persistence checks are partial.

## Step 1: prepare on a connected machine (once)

Do this on your laptop or a build machine with Python and internet.

    python remnant.py update

This downloads the latest YARA rules and IOC lists into `signatures\`. Repeat it
whenever you want fresh rules, then copy only the `signatures` folder to the servers.

Optional sources that need a free key:

    python remnant.py update --abusech-key <key>      # adds ThreatFox IOCs

## Windows

### A. No Python on the server (standalone executable)

Build once on a Windows machine that has Python:

    powershell -ExecutionPolicy Bypass -File build\build_windows.ps1

Result: `dist\remnant-win64\` (and `dist\remnant-win64.zip`) containing
`remnant.exe` and `signatures\`.

On the server:

1. Copy the `remnant-win64` folder to the server, for example `C:\Tools\remnant-win64`.
2. Open PowerShell or Command Prompt with "Run as administrator".
3. Run:

       cd C:\Tools\remnant-win64
       .\remnant.exe scan

4. Choose a mode when asked (quick, full or deep), or pass it: `.\remnant.exe scan --mode quick`.
5. Open `cases\<hostname>_<time>\report.html` in a browser, on the server or after copying the case folder off it.

Notes:

- Antivirus or EDR may flag the exe or the `signatures` folder (the rules contain malware strings). Add an exclusion for the Remnant folder or sign the exe.
- An exe built with the newest Python needs Windows Server 2016 or later. For Server 2012 R2, build with Python 3.12.

### B. With Python installed

1. Install Python 3 and tick "Add python.exe to PATH" (or run `winget install Python.Python.3.13`). Open a new PowerShell afterwards.
2. Install the YARA engine:

       python -m pip install yara-python

3. From an Administrator PowerShell, in the Remnant folder:

       python remnant.py scan

If you skip step 2, the scan prints "YARA engine not found" and runs with file
name, hash and C2 indicators only. The downloaded YARA rules and the memory
YARA scan are not used.

## Linux

### A. Nothing to install

Option 1, standalone binary (full detection). Build once on a Linux machine
with Python and internet:

    sh build/build_linux.sh

Result: `dist/remnant-linux64/` (and `dist/remnant-linux64.tar.gz`) containing
`remnant` and `signatures/`. Build on the oldest distribution you need to
support: a binary built on a new system may not start on an older one.

On the server:

    tar xzf remnant-linux64.tar.gz -C /opt/remnant
    cd /opt/remnant
    sudo ./remnant scan

Option 2, the system Python that is already there (reduced detection). Most
Linux servers ship Python 3. Copy the Remnant folder and run:

    sudo python3 remnant.py scan

This needs no installs, but without a YARA engine it uses file name, hash and
C2 indicators only.

### B. With dependencies installed

1. Install the YARA engine for Python:

   - Debian and Ubuntu: `sudo apt install python3-yara`
   - Others: `sudo python3 -m pip install yara-python`
     (on newer systems that refuse system-wide pip, add `--break-system-packages` or use a virtual environment)

2. Run:

       sudo python3 remnant.py scan

For a server without internet, fetch the package on a connected machine with
the same OS and Python version, then install from the copied folder:

    python3 -m pip download yara-python -d wheels
    # copy the wheels folder to the server, then:
    sudo python3 -m pip install --no-index --find-links wheels yara-python

## Scan commands (same on both systems)

Replace `remnant` with `.\remnant.exe`, `./remnant`, `python remnant.py` or
`python3 remnant.py` to match how you run it.

    remnant scan                      asks for the mode
    remnant scan --mode quick         critical locations, last 7 days of events
    remnant scan --mode full          all local drives, last 30 days
    remnant scan --mode deep --yes    everything, all event history, no confirmation question
    remnant scan --paths D:\inetpub   scan only the folders you name
    remnant scan --resume             continue a scan that was stopped
    remnant scan --fresh              ignore a stopped scan and start again
    remnant scan --out E:\cases       write the case folder somewhere else

Every mode includes network inspection and YARA on process memory.

## After the scan

Each scan writes one case folder:

    report.html      open in any browser, works offline
    results.json     everything, machine readable
    findings.jsonl   one finding per line, ready for Splunk

Copy the case folder off the server to review it. To send it to a
Velociraptor server instead, see the Velociraptor section of `README.md`.

## Assessing many hosts

Run the scan on each host, then collect all case folders in one place and build
the combined view on your primary host:

    remnant scan --mode quick --out \\primary\remnant-cases     (on each Windows host)
    sudo ./remnant scan --mode quick --out /mnt/remnant-cases       (on each Linux host)

    python remnant.py fleet \\primary\remnant-cases                (on the primary host)

Open `_fleet\fleet.html` inside that folder. It shows the attack path across
hosts, the likely first host, and which machines to scan next. If the servers
cannot reach a share, copy the case folders across by any means; the `fleet`
command only needs them under one folder.

## Check that it is working

- The banner shows the version and "Rights admin/root".
- The line starting `signatures:` shows non-zero hashes, file name rules and C2 entries, and ends with `(yara-python)`. If it ends with "YARA engine not found", YARA is not installed (script) or was not packed in (executable build).
- The scan ends with a verdict and the path to `report.html`.
- Anything that could not run is listed under "Run details" in the report.
