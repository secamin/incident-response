"""Persistence analysis for Windows and Unix.

Every autostart entry is inventoried (so the analyst can review the full list in
the web view) and scored by heuristics; scored entries become findings.
"""
import glob
import json
import os
import re
import stat
import time

from ..core import IS_WINDOWS, run_cmd, read_text, file_meta, hash_file, ts_to_iso

MOD = "persistence"

# ---------------------------------------------------------------- heuristics
SUSP_CMD = [
    (r"(?i)(powershell|pwsh).{0,300}\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}", 80, "encoded PowerShell"),
    (r"(?i)(iex|invoke-expression)\b.{0,80}(downloadstring|downloaddata|webclient|invoke-webrequest|iwr|net\.webclient)", 85, "PowerShell download cradle"),
    (r"(?i)frombase64string", 60, "base64 decode in command"),
    (r"(?i)\b(mshta|wscript|cscript)(\.exe)?\b.{0,40}(https?:|javascript:|vbscript:|\.hta|\\\\)", 75, "script host remote/inline exec"),
    (r"(?i)regsvr32(\.exe)?.{0,40}/i:\s*https?:", 85, "regsvr32 squiblydoo"),
    (r"(?i)rundll32(\.exe)?.{0,40}(javascript:|\\\\[0-9a-z.]+\\|,\s*#?\d+\s*$|\\(temp|appdata|programdata|users\\public)\\)", 70, "suspicious rundll32"),
    (r"(?i)certutil(\.exe)?.{0,40}(-urlcache|-decode|-split)", 80, "certutil download/decode"),
    (r"(?i)bitsadmin(\.exe)?.{0,40}/transfer", 70, "bitsadmin transfer"),
    (r"(?i)\\(windows\\temp|users\\public|perflogs|\$recycle\.bin)\\", 60, "runs from staging folder"),
    (r"(?i)\\appdata\\(local\\temp|roaming)\\[^\\]+\.(exe|dll|bat|cmd|vbs|js|ps1|hta)", 55, "runs from user AppData"),
    (r"(?i)\\programdata\\[^\\]+\.(exe|dll|bat|cmd|vbs|ps1)", 55, "binary in ProgramData root"),
    (r"(?i)\b(curl|wget|fetch)\b[^|;]{0,200}\|\s*(ba|da|z)?sh\b", 85, "download piped to shell"),
    (r"(?i)/dev/tcp/|/dev/udp/", 85, "bash /dev/tcp socket"),
    (r"(?i)\bn(c|cat|etcat)\b.{0,40}\s-[a-z]*e\s", 85, "netcat exec"),
    (r"(?i)\bsocat\b.{0,80}exec:", 80, "socat exec"),
    (r"(?i)\bmkfifo\b.{0,80}\b(nc|sh|bash)\b", 80, "fifo reverse shell"),
    (r"(?i)python[0-9.]*\s+-c\s+.{0,40}(socket|pty\.spawn|subprocess)", 80, "python one-liner shell"),
    (r"(?i)perl\s+-e\s+.{0,40}socket", 80, "perl reverse shell"),
    (r"(?i)base64\s+(-d|--decode)", 60, "base64 decode"),
    (r"(?i)(^|[\s'\"=])(/tmp|/var/tmp|/dev/shm)/(?!\.(X11|ICE|font|XIM)-unix)", 60, "runs from temp dir"),
    (r"(?i)xmrig|stratum\+tcp|minerd|kdevtmpfsi|kinsing", 90, "coin miner"),
    (r"(?i)chmod\s+(\+x|[0-7]*7[0-7]{2})\s+.{0,60}(/tmp|/dev/shm|/var/tmp)", 70, "chmod +x in temp"),
    (r"(?i)\b(nohup|setsid)\b.{0,100}&\s*$", 30, "detached background process"),
]
SUSP_CMD = [(re.compile(a), b, c) for a, b, c in SUSP_CMD]


def score_cmd(cmd, skip=()):
    hits = [(sc, why) for rx, sc, why in SUSP_CMD if why not in skip and rx.search(cmd or "")]
    if not hits:
        return 0, []
    return max(h[0] for h in hits), [h[1] for h in hits]


def sev(score):
    return "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"


class Inv(object):
    """Collects persistence inventory rows + raises findings for suspicious ones."""

    def __init__(self, ctx, recent_days):
        self.ctx = ctx
        self.rows = []
        self.recent = time.time() - recent_days * 86400

    def add(self, mechanism, location, name, command, mitre, extra_score=0, extra_why=None,
            mtime=None):
        sc, why = score_cmd(command)
        if extra_score:
            sc = max(sc, extra_score)
            why = why + ([extra_why] if extra_why else [])
        recent = bool(mtime and mtime > self.recent)
        if recent and sc:
            sc = min(100, sc + 10)
            why.append("recently modified")
        self.rows.append([mechanism, location, name, (command or "")[:600], sc,
                          ", ".join(why), ts_to_iso(mtime) if mtime else ""])
        if sc >= 30:
            self.ctx.finding(MOD, sev(sc), "%s: %s" % (mechanism, name or location),
                             "Flagged because: %s. Entry: %s" % (", ".join(why), (command or "")[:400]),
                             {"mechanism": mechanism, "location": location, "name": name,
                              "command": command, "modified": ts_to_iso(mtime) if mtime else ""},
                             mitre, location)


# ================================================================= WINDOWS
def _reg_values(winreg, hive, path):
    out = []
    try:
        k = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0))
    except Exception:
        return out
    i = 0
    while True:
        try:
            n, v, t = winreg.EnumValue(k, i)
            out.append((n, v))
            i += 1
        except OSError:
            break
    return out


def _reg_subkeys(winreg, hive, path):
    out = []
    try:
        k = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0))
    except Exception:
        return out
    i = 0
    while True:
        try:
            out.append(winreg.EnumKey(k, i))
            i += 1
        except OSError:
            break
    return out


def _reg_get(winreg, hive, path, name):
    for n, v in _reg_values(winreg, hive, path):
        if n.lower() == name.lower():
            return v
    return None


def _windows(ctx, inv):
    import winreg
    ctx.progress.update(0.02, "registry autostart keys")
    HKLM, HKU = winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_USERS
    run_keys = [r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
                r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
                r"Software\Microsoft\Windows\CurrentVersion\RunServices"]
    hives = [("HKLM", HKLM)] + [("HKU\\" + s, None) for s in _reg_subkeys(winreg, HKU, "")
                                if s.startswith("S-1-5-21") and not s.endswith("_Classes")]
    for hname, h in hives:
        hive = h if h else HKU
        prefix = "" if h else hname[4:] + "\\"
        for rk in run_keys:
            for n, v in _reg_values(winreg, hive, prefix + rk):
                inv.add("Registry Run key", "%s\\%s" % (hname, rk), n, str(v), ["T1547.001"])

    wl = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for name, expect in (("Shell", "explorer.exe"), ("Userinit", "c:\\windows\\system32\\userinit.exe,")):
        v = _reg_get(winreg, HKLM, wl, name)
        if v is not None:
            bad = str(v).strip().lower().rstrip(",") not in (expect.rstrip(","), expect.rstrip(",").split("\\")[-1])
            inv.add("Winlogon " + name, "HKLM\\" + wl, name, str(v), ["T1547.004"],
                    80 if bad else 0, "non-default Winlogon value" if bad else None)

    for path, val, mitre in ((r"Software\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", "T1546.010"),
                             (r"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", "T1546.010")):
        v = _reg_get(winreg, HKLM, path, val)
        if v:
            inv.add("AppInit_DLLs", "HKLM\\" + path, val, str(v), [mitre], 75, "AppInit_DLLs set")

    lsa = r"SYSTEM\CurrentControlSet\Control\Lsa"
    default_pk = set(["msv1_0", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap",
                      "negoexts", "livessp", "scecli", "rassfm", ""])
    for val in ("Authentication Packages", "Security Packages", "Notification Packages"):
        v = _reg_get(winreg, HKLM, lsa, val)
        if v:
            items = v if isinstance(v, list) else [v]
            odd = [i for i in items if i.strip('"').lower() not in default_pk]
            inv.add("LSA " + val, "HKLM\\" + lsa, val, " ".join(items), ["T1547.002", "T1547.005"],
                    70 if odd else 0, ("non-default LSA package: %s" % ",".join(odd)) if odd else None)
    v = _reg_get(winreg, HKLM, r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")
    if v == 1:
        ctx.finding(MOD, "high", "WDigest cleartext credential caching enabled",
                    "UseLogonCredential=1 makes LSASS keep cleartext passwords. Often set by attackers before running Mimikatz.",
                    {"value": v}, ["T1112", "T1003.001"], r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest")
    v = _reg_get(winreg, HKLM, lsa, "DisableRestrictedAdmin")
    if v == 0:
        inv.add("RDP RestrictedAdmin", "HKLM\\" + lsa, "DisableRestrictedAdmin", "0", ["T1112"], 40, "pass-the-hash RDP enabled")

    ifeo = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    for sk in _reg_subkeys(winreg, HKLM, ifeo):
        d = _reg_get(winreg, HKLM, ifeo + "\\" + sk, "Debugger")
        if d:
            inv.add("IFEO Debugger", "HKLM\\" + ifeo + "\\" + sk, sk, str(d), ["T1546.012"], 75, "IFEO debugger hijack")
    spe = r"Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
    for sk in _reg_subkeys(winreg, HKLM, spe):
        m = _reg_get(winreg, HKLM, spe + "\\" + sk, "MonitorProcess")
        if m:
            inv.add("SilentProcessExit", "HKLM\\" + spe + "\\" + sk, sk, str(m), ["T1546.012"], 70, "SilentProcessExit monitor")

    ctx.progress.update(0.25, "services")
    # Services
    svc_root = r"SYSTEM\CurrentControlSet\Services"
    for sk in _reg_subkeys(winreg, HKLM, svc_root):
        p = svc_root + "\\" + sk
        img = _reg_get(winreg, HKLM, p, "ImagePath")
        if not img:
            continue
        start = _reg_get(winreg, HKLM, p, "Start")
        dll = _reg_get(winreg, HKLM, p + "\\Parameters", "ServiceDll") or ""
        img = str(img)
        extra, why = 0, None
        low = img.lower()
        if re.search(r"(?i)(cmd(\.exe)?\s+/c|powershell|%comspec%)", img):
            extra, why = 75, "service launches shell"
        elif re.search(r"(?i)\\(users|temp|programdata|perflogs)\\", re.sub(
                r"(?i)\\programdata\\microsoft\\windows defender\\", "", img + " " + dll)):
            extra, why = 65, "service binary in user/temp path"
        elif re.match(r"^[A-Za-z0-9]{8}$", sk) and "\\temp\\" not in low and sk.lower() not in low:
            extra, why = 35, "random-looking service name"
        if start in (0, 1, 2) or extra:
            inv.add("Service" + (" (auto)" if start == 2 else ""), "HKLM\\" + p, sk,
                    img + ((" | ServiceDll=" + str(dll)) if dll else ""), ["T1543.003"], extra, why)

    ctx.progress.update(0.5, "scheduled tasks")
    # Scheduled tasks (XML on disk catches tasks hidden from schtasks via SD removal)
    tdir = os.path.expandvars(r"%SystemRoot%\System32\Tasks")
    for root, _, files in os.walk(tdir):
        for fn in files:
            fp = os.path.join(root, fn)
            raw = open(fp, "rb").read() if os.path.isfile(fp) else b""
            try:
                txt = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
            except Exception:
                txt = raw.decode("utf-8", "replace")
            cmds = re.findall(r"<Command>(.*?)</Command>\s*(?:<Arguments>(.*?)</Arguments>)?", txt, re.S)
            author = (re.findall(r"<Author>(.*?)</Author>", txt) or [""])[0]
            hidden = "<Hidden>true</Hidden>" in txt
            for c, a in cmds or [("", "")]:
                full = (c + " " + (a or "")).strip()
                full = full.replace("&quot;", '"').replace("&amp;", "&")
                extra, why = 0, None
                if not author.startswith(("Microsoft", "$(@%SystemRoot%")) and re.search(
                        r"(?i)(powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32)", full):
                    extra, why = 45, "non-Microsoft task running script host"
                if hidden and extra:
                    extra, why = extra + 15, why + " (hidden)"
                st = os.stat(fp)
                inv.add("Scheduled task", fp, fp[len(tdir):], full, ["T1053.005"], extra, why, st.st_mtime)

    ctx.progress.update(0.7, "startup folders")
    # Startup folders
    for sf in [os.path.expandvars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp")] + \
            glob.glob(r"C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"):
        for fn in (os.listdir(sf) if os.path.isdir(sf) else []):
            if fn.lower() == "desktop.ini":
                continue
            fp = os.path.join(sf, fn)
            extra = 50 if fn.lower().endswith((".bat", ".cmd", ".vbs", ".js", ".ps1", ".hta", ".exe", ".scr")) else 20
            inv.add("Startup folder", sf, fn, fp, ["T1547.001"], extra, "file in Startup folder",
                    os.stat(fp).st_mtime)

    ctx.progress.update(0.75, "WMI subscriptions")
    # WMI event subscriptions
    ps = ("$o=@();foreach($c in 'CommandLineEventConsumer','ActiveScriptEventConsumer'){"
          "$o+=Get-CimInstance -Namespace root/subscription -ClassName $c -EA SilentlyContinue|"
          "Select @{n='Class';e={$c}},Name,CommandLineTemplate,ScriptText,ScriptFileName};"
          "$o|ConvertTo-Json -Compress")
    rc, out = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=90)
    try:
        data = json.loads(out) if out.strip() else []
        data = [data] if isinstance(data, dict) else data
        for d in data:
            cmd = d.get("CommandLineTemplate") or d.get("ScriptFileName") or (d.get("ScriptText") or "")[:400]
            if d.get("Name") == "SCM Event Log Consumer":
                continue
            inv.add("WMI " + d.get("Class", ""), "root/subscription", d.get("Name", ""), cmd,
                    ["T1546.003"], 80, "WMI event consumer persistence")
    except Exception as e:
        ctx.error(MOD, "WMI query: %s" % e)

    ctx.progress.update(0.9, "accessibility binaries")
    # Accessibility binaries replaced by cmd/powershell (sticky keys backdoor)
    s32 = os.path.expandvars(r"%SystemRoot%\System32")
    shells = {}
    for b in ("cmd.exe", "powershell.exe", "WindowsPowerShell\\v1.0\\powershell.exe", "explorer.exe"):
        h = hash_file(os.path.join(s32, b))
        if h:
            shells[h["sha256"]] = b
    for b in ("sethc.exe", "utilman.exe", "osk.exe", "Magnify.exe", "Narrator.exe", "DisplaySwitch.exe", "AtBroker.exe"):
        h = hash_file(os.path.join(s32, b))
        if h and h["sha256"] in shells:
            ctx.finding(MOD, "critical", "Accessibility backdoor: %s replaced by %s" % (b, shells[h["sha256"]]),
                        "Logon-screen accessibility binary is a copy of a shell - gives SYSTEM shell at login screen.",
                        {"sha256": h["sha256"]}, ["T1546.008"], os.path.join(s32, b))


# ================================================================= UNIX
def _homes():
    homes = []
    for ln in read_text("/etc/passwd").splitlines():
        p = ln.split(":")
        if len(p) >= 7 and p[5] and os.path.isdir(p[5]):
            homes.append((p[0], p[5]))
    return homes


def _mt(p):
    try:
        return os.stat(p).st_mtime
    except Exception:
        return None


def _scan_file_lines(inv, mech, path, mitre, comment="#", skip_rx=None):
    txt = read_text(path, 2 * 1024 * 1024)
    mt = _mt(path)
    for i, ln in enumerate(txt.splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith(comment) or (skip_rx and skip_rx.match(s)):
            continue
        sc, _ = score_cmd(s)
        if sc or mech.startswith("Cron"):
            inv.add(mech, "%s:%d" % (path, i), os.path.basename(path), s, mitre, mtime=mt)


def _unix(ctx, inv):
    homes = _homes()
    env_rx = re.compile(r"^(SHELL|PATH|MAILTO|HOME|LOGNAME|CRON_TZ|RANDOM_DELAY|START_HOURS_RANGE)=")

    ctx.progress.update(0.05, "cron and at jobs")
    # cron / at
    cron_files = ["/etc/crontab", "/etc/anacrontab"] + glob.glob("/etc/cron.d/*") + \
        glob.glob("/var/spool/cron/*") + glob.glob("/var/spool/cron/crontabs/*")
    for f in cron_files:
        if os.path.isfile(f):
            _scan_file_lines(inv, "Cron", f, ["T1053.003"], skip_rx=env_rx)
    for d in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"):
        for f in glob.glob(d + "/*"):
            body = read_text(f, 200000)
            inv.add("Cron script", f, os.path.basename(f), body[:300].replace("\n", " | "), ["T1053.003"],
                    score_cmd(body)[0], ", ".join(score_cmd(body)[1]) or None, _mt(f))
    for f in glob.glob("/var/spool/at/*") + glob.glob("/var/spool/cron/atjobs/*"):
        if os.path.isfile(f):
            body = read_text(f, 200000)
            inv.add("at job", f, os.path.basename(f), body[-300:].replace("\n", " | "), ["T1053.002"],
                    max(30, score_cmd(body)[0]), "pending at job", _mt(f))

    ctx.progress.update(0.2, "systemd units")
    # systemd services/timers
    unit_dirs = ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
                 "/run/systemd/system", "/usr/local/lib/systemd/system", "/etc/systemd/user"] + \
        [h + "/.config/systemd/user" for _, h in homes]
    seen = set()
    for d in unit_dirs:
        for f in glob.glob(d + "/*.service") + glob.glob(d + "/*/*.service") + glob.glob(d + "/*.timer"):
            real = os.path.realpath(f)
            if real in seen or not os.path.isfile(real):
                continue
            seen.add(real)
            txt = read_text(real, 200000)
            execs = re.findall(r"(?m)^\s*(Exec(?:Start|StartPre|StartPost|Stop|Reload))\s*=\s*(.+)$", txt)
            custom = real.startswith(("/etc/systemd", "/run/systemd", "/usr/local")) or "/.config/" in real
            for k, v in execs or [("", "")]:
                extra, why = 0, None
                if custom and re.search(r"(?i)(/tmp/|/dev/shm|/var/tmp|/home/|bash -c|sh -c|python|perl|nc )", v):
                    extra, why = 55, "custom unit runs script/interpreter or user path"
                if custom or score_cmd(v)[0] or extra:
                    inv.add("systemd " + ("unit" if f.endswith(".service") else "timer"), real,
                            os.path.basename(real), ("%s=%s" % (k, v)) if k else "", ["T1543.002"],
                            extra, why, _mt(real))

    ctx.progress.update(0.4, "init and autostart scripts")
    # init scripts / rc.local / motd / xdg autostart / udev
    for f in ["/etc/rc.local", "/etc/rc.d/rc.local"] + glob.glob("/etc/init.d/*") + \
            glob.glob("/etc/update-motd.d/*") + glob.glob("/etc/xdg/autostart/*") + \
            [h + "/.config/autostart/" + x for _, h in homes for x in
             (os.listdir(h + "/.config/autostart") if os.path.isdir(h + "/.config/autostart") else [])]:
        if os.path.isfile(f):
            body = read_text(f, 300000)
            noisy = ("runs from temp dir", "detached background process")  # normal in packaged init scripts
            sc, why = score_cmd(body, skip=noisy)
            is_rc = f.endswith("rc.local")
            if is_rc:
                lines = [l for l in body.splitlines() if l.strip() and not l.strip().startswith("#")
                         and l.strip() != "exit 0"]
                if lines:
                    inv.add("rc.local", f, "rc.local", " | ".join(lines)[:500], ["T1037.004"],
                            max(sc, 40), "rc.local has commands", _mt(f))
                continue
            if sc:
                bad = [l.strip() for l in body.splitlines() if score_cmd(l, skip=noisy)[0]]
                inv.add("Init/autostart script", f, os.path.basename(f), " | ".join(bad)[:500],
                        ["T1037"], sc, ", ".join(why), _mt(f))
    for f in glob.glob("/etc/udev/rules.d/*.rules"):
        for ln in read_text(f).splitlines():
            if "RUN" in ln and not ln.strip().startswith("#"):
                inv.add("udev rule", f, os.path.basename(f), ln.strip(), ["T1546"],
                        60 if re.search(r"(/tmp|/dev/shm|/home|bash|sh -c|nc )", ln) else 0,
                        "udev RUN executes script", _mt(f))

    ctx.progress.update(0.5, "shell profiles")
    # shell profiles
    prof = ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zshrc", "/etc/environment"] + \
        glob.glob("/etc/profile.d/*")
    for _, h in homes:
        prof += [h + "/" + x for x in (".bashrc", ".bash_profile", ".profile", ".bash_login",
                                       ".bash_logout", ".zshrc", ".zprofile", ".cshrc", ".tcshrc")]
    for f in prof:
        if os.path.isfile(f):
            for i, ln in enumerate(read_text(f).splitlines(), 1):
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                sc, why = score_cmd(s)
                if "LD_PRELOAD" in s or re.match(r"^alias\s+(sudo|ssh|su|passwd)=", s):
                    sc, why = max(sc, 70), why + ["LD_PRELOAD / command alias hijack"]
                if re.search(r"PROMPT_COMMAND\s*=", s):
                    sc, why = max(sc, 50), why + ["PROMPT_COMMAND hook"]
                if sc:
                    inv.add("Shell profile", "%s:%d" % (f, i), os.path.basename(f), s, ["T1546.004"],
                            sc, None, _mt(f))

    # ld.so.preload
    pre = read_text("/etc/ld.so.preload").strip()
    if pre:
        inv.add("ld.so.preload", "/etc/ld.so.preload", "ld.so.preload", pre, ["T1574.006"], 90,
                "global library preload (userland rootkit technique)", _mt("/etc/ld.so.preload"))

    ctx.progress.update(0.6, "SSH keys and config")
    # SSH
    sshd = read_text("/etc/ssh/sshd_config")
    for ln in sshd.splitlines():
        s = ln.strip()
        if re.match(r"(?i)^AuthorizedKeysFile\s+", s) and not re.search(r"\.ssh/authorized_keys", s):
            inv.add("sshd_config", "/etc/ssh/sshd_config", "AuthorizedKeysFile", s, ["T1098.004"], 70,
                    "non-standard AuthorizedKeysFile")
        if re.match(r"(?i)^(AuthorizedKeysCommand|ForceCommand)\s+", s):
            inv.add("sshd_config", "/etc/ssh/sshd_config", s.split()[0], s, ["T1098.004"], 50, "sshd command hook")
        if re.match(r"(?i)^PermitRootLogin\s+yes", s):
            inv.add("sshd_config", "/etc/ssh/sshd_config", "PermitRootLogin", s, ["T1021.004"], 30, "root SSH login allowed")
    key_rows = []
    for user, h in homes:
        for kf in (h + "/.ssh/authorized_keys", h + "/.ssh/authorized_keys2"):
            if not os.path.isfile(kf):
                continue
            mt = _mt(kf)
            for ln in read_text(kf).splitlines():
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split()
                comment = parts[-1] if len(parts) >= 3 else ""
                opts = s.split(" ssh-")[0] if not s.startswith(("ssh-", "ecdsa-", "sk-")) else ""
                key_rows.append([user, kf, comment, opts[:120], ts_to_iso(mt) if mt else ""])
                extra, why = 0, None
                if "command=" in opts:
                    extra, why = 50, "forced command on key"
                if user == "root":
                    extra, why = max(extra, 35), (why + "; " if why else "") + "root authorized key"
                inv.add("SSH authorized_key", kf, "%s (%s)" % (user, comment), s[:60] + "...", ["T1098.004"],
                        extra, why, mt)
    ctx.table(MOD, "SSH authorized keys", ["user", "file", "comment", "options", "modified"], key_rows)

    ctx.progress.update(0.7, "sudoers and PAM")
    # sudoers
    for f in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"):
        for ln in read_text(f).splitlines():
            s = ln.strip()
            if s and not s.startswith(("#", "Defaults")) and re.search(r"NOPASSWD\s*:\s*ALL", s):
                inv.add("sudoers", f, s.split()[0], s, ["T1548.003"], 45, "NOPASSWD ALL", _mt(f))

    # PAM backdoors
    for f in glob.glob("/etc/pam.d/*"):
        for ln in read_text(f).splitlines():
            s = ln.strip()
            if s.startswith("#"):
                continue
            if "pam_exec.so" in s or re.search(r"\s/(tmp|dev/shm|var/tmp|home)/\S+\.so", s):
                inv.add("PAM module", f, os.path.basename(f), s, ["T1556.003"], 70, "pam_exec / PAM module from odd path", _mt(f))
    for pd in ("/lib/security", "/lib64/security", "/usr/lib/x86_64-linux-gnu/security", "/usr/lib64/security"):
        p = pd + "/pam_unix.so"
        if os.path.isfile(p) and _mt(p) and _mt(p) > inv.recent:
            inv.add("PAM module", p, "pam_unix.so", "recently modified", ["T1556.003"], 70,
                    "pam_unix.so modified recently (backdoored PAM?)", _mt(p))

    ctx.progress.update(0.8, "kernel modules and SUID files")
    # kernel modules (inventory) + SUID in odd places
    mods = [l.split()[:3] for l in read_text("/proc/modules").splitlines()]
    ctx.table(MOD, "Loaded kernel modules", ["module", "size", "refs"], mods)
    tainted = read_text("/proc/sys/kernel/tainted").strip()
    if tainted and tainted != "0":
        t = int(tainted)
        if t & (1 << 12) or t & (1 << 13):  # OOT / unsigned module
            ctx.finding(MOD, "medium", "Kernel tainted by out-of-tree/unsigned module",
                        "kernel.tainted=%s. Validate loaded modules (LKM rootkit check)." % tainted,
                        {"tainted": tainted}, ["T1547.006"], "/proc/sys/kernel/tainted")
    suid_rows = []
    for d in ("/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/opt", "/srv", "/var/www"):
        for root, dirs, files in os.walk(d, onerror=lambda e: None):
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    st = os.lstat(p)
                except Exception:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    suid_rows.append([p, oct(st.st_mode & 0o7777), st.st_uid, ts_to_iso(st.st_mtime)])
                    ctx.finding(MOD, "high", "SUID/SGID binary in unusual location",
                                "%s is set-uid/gid (mode %s, owner uid %s)." % (p, oct(st.st_mode & 0o7777), st.st_uid),
                                file_meta(p), ["T1548.001"], p)
    ctx.table(MOD, "SUID/SGID in unusual paths", ["path", "mode", "uid", "modified"], suid_rows)


def run(ctx):
    ctx.log("Persistence analysis")
    inv = Inv(ctx, ctx.args.recent_days)
    try:
        if IS_WINDOWS:
            _windows(ctx, inv)
        else:
            _unix(ctx, inv)
    except Exception as e:
        import traceback
        ctx.error(MOD, traceback.format_exc())
    inv.rows.sort(key=lambda r: -r[4])
    ctx.table(MOD, "Autostart inventory",
              ["mechanism", "location", "name", "command", "score", "reasons", "modified"], inv.rows,
              "Every autostart entry found. Score >= 30 is raised as a finding.")
    ctx.module_stats[MOD] = {"entries": len(inv.rows),
                             "suspicious": len([r for r in inv.rows if r[4] >= 30])}
