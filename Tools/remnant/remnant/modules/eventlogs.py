"""Event log analysis: Windows (wevtutil, no dependencies) and Unix (auth/secure/journal,
wtmp/btmp, shell histories) plus web server access logs on both.

Optional: if a Hayabusa binary is supplied with --hayabusa, its Sigma timeline is
merged in (thousands of community Sigma rules on EVTX).
"""
import collections
import csv
import glob
import gzip
import io
import os
import re
import time
import xml.etree.ElementTree as ET

from ..core import IS_WINDOWS, run_cmd, read_text, ts_to_iso
from .persistence import score_cmd, sev

MOD = "eventlogs"
MAX_ROWS = 5000

# --------------------------------------------------------------------------- Windows
WIN_QUERIES = [
    # log, event ids
    ("Security", [1102, 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4699, 4702, 4720, 4722, 4724,
                  4728, 4732, 4738, 4756, 4769, 4794, 5145]),
    ("System", [104, 7045, 7040, 7036]),
    ("Microsoft-Windows-PowerShell/Operational", [4103, 4104]),
    ("Windows PowerShell", [400, 600, 800]),
    ("Microsoft-Windows-Windows Defender/Operational", [1006, 1007, 1008, 1015, 1116, 1117, 5001, 5007, 5010, 5012]),
    ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", [1149]),
    ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", [21, 22, 24, 25]),
    ("Microsoft-Windows-TerminalServices-RDPClient/Operational", [1024, 1102]),
    ("Microsoft-Windows-Sysmon/Operational", [1, 3, 6, 7, 8, 10, 11, 12, 13, 22, 25]),
    ("Microsoft-Windows-TaskScheduler/Operational", [106, 140, 141]),
    ("Microsoft-Windows-WMI-Activity/Operational", [5857, 5860, 5861]),
    ("Microsoft-Windows-Bits-Client/Operational", [59]),
]
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
ADMIN_GROUPS = re.compile(r"(?i)(administrators|domain admins|enterprise admins|schema admins|"
                          r"remote desktop users|backup operators|account operators|dnsadmins)")
SUSP_PS = re.compile(r"(?i)(invoke-mimikatz|sekurlsa|invoke-shellcode|invoke-reflectivepeinjection|"
                     r"downloadstring|downloadfile|net\.webclient|frombase64string|invoke-expression|\biex\b|"
                     r"-encodedcommand|bypass|amsiutils|amsiinitfailed|virtualalloc|add-mppreference.+exclusion|"
                     r"set-mppreference.+disable|invoke-kerberoast|get-gpppassword|powerview|sharphound|"
                     r"rubeus|out-minidump|comsvcs.+minidump|reflection\.assembly.+load)")


def _ev_parse(xml_text):
    """Yield dicts from wevtutil /f:xml output (no root element - wrap it)."""
    try:
        root = ET.fromstring("<Events>" + xml_text + "</Events>")
    except ET.ParseError:
        # strip junk lines (e.g. errors) and retry per event
        root = ET.Element("Events")
        for m in re.finditer(r"<Event .*?</Event>", xml_text, re.S):
            try:
                root.append(ET.fromstring(m.group(0)))
            except Exception:
                pass
    for ev in root:
        sysn = ev.find(NS + "System")
        if sysn is None:
            continue
        d = {"EventID": int((sysn.findtext(NS + "EventID") or "0").strip() or 0),
             "Time": (sysn.find(NS + "TimeCreated").get("SystemTime") if sysn.find(NS + "TimeCreated") is not None else "")[:19],
             "Computer": sysn.findtext(NS + "Computer") or "",
             "Channel": sysn.findtext(NS + "Channel") or ""}
        ed = ev.find(NS + "EventData")
        if ed is None:
            ed = ev.find(NS + "UserData")
        if ed is not None:
            i = 0
            for x in ed.iter():
                if x is ed:
                    continue
                name = x.get("Name") or x.tag.replace(NS, "").split("}")[-1]
                if x.text and x.text.strip():
                    if name == "Data":
                        name = "Data%d" % i
                        i += 1
                    d[name] = x.text.strip()
        yield d


def _windows(ctx):
    days = ctx.args.days
    ms = days * 86400 * 1000
    rows, logons, fails = [], collections.Counter(), collections.Counter()
    rdp = collections.Counter()
    for qi, (log, ids) in enumerate(WIN_QUERIES):
        ctx.progress.update(0.8 * qi / len(WIN_QUERIES), "log %d of %d" % (qi + 1, len(WIN_QUERIES)), log)
        idq = " or ".join("EventID=%d" % i for i in ids)
        q = "*[System[(%s) and TimeCreated[timediff(@SystemTime) <= %d]]]" % (idq, ms)
        rc, out = run_cmd(["wevtutil", "qe", log, "/q:" + q, "/f:xml", "/rd:true", "/c:%d" % ctx.args.max_events],
                          timeout=600)
        if rc != 0:
            ctx.debug("%s: %s" % (log, out[:200]))
            continue
        n = 0
        for e in _ev_parse(out):
            n += 1
            eid, t = e["EventID"], e["Time"]
            summ, s, title, mitre = "", None, None, []
            ch = e["Channel"]
            if ch == "Security":
                if eid == 1102:
                    s, title, mitre = "critical", "Security log cleared", ["T1070.001"]
                    summ = "by %s" % e.get("SubjectUserName", "?")
                elif eid == 4624:
                    lt = e.get("LogonType", "")
                    ip = e.get("IpAddress", "-")
                    user = "%s\\%s" % (e.get("TargetDomainName", ""), e.get("TargetUserName", ""))
                    if lt in ("3", "10") and ip not in ("-", "::1", "127.0.0.1", ""):
                        logons[(user, ip, lt)] += 1
                        if not e.get("TargetUserName", "").endswith("$"):
                            ctx.lat("inbound", ip, user, "rdp" if lt == "10" else "network logon", t)
                    if lt == "9":
                        s, title, mitre = "medium", "Logon type 9 (NewCredentials / runas /netonly, pass-the-hash pattern)", ["T1550.002"]
                    summ = "type %s %s from %s" % (lt, user, ip)
                    if not s:
                        continue  # aggregated in logon table
                elif eid == 4648:
                    tgt = e.get("TargetServerName", "")
                    if tgt and tgt.lower() not in ("localhost", e["Computer"].lower(), e["Computer"].split(".")[0].lower()):
                        ctx.lat("outbound", tgt, "%s\\%s" % (e.get("TargetDomainName", ""), e.get("TargetUserName", "")),
                                "explicit credentials", t)
                    continue
                elif eid == 4625:
                    fails[(e.get("IpAddress", "-"), e.get("TargetUserName", ""))] += 1
                    continue
                elif eid in (4720, 4722, 4724, 4738):
                    s = "medium"
                    title = {4720: "User account created", 4722: "User account enabled",
                             4724: "Password reset attempt", 4738: "User account changed"}[eid]
                    mitre = ["T1136.001"] if eid == 4720 else ["T1098"]
                    summ = "%s by %s" % (e.get("TargetUserName", ""), e.get("SubjectUserName", ""))
                elif eid in (4728, 4732, 4756):
                    grp = e.get("TargetUserName", "")
                    summ = "%s added to %s by %s" % (e.get("MemberName", e.get("MemberSid", "")), grp,
                                                     e.get("SubjectUserName", ""))
                    if ADMIN_GROUPS.search(grp):
                        s, title, mitre = "high", "Member added to privileged group", ["T1098"]
                elif eid in (4697, 4698, 4702):
                    cmd = e.get("ServiceFileName", "") or e.get("TaskContent", "")
                    sc, why = score_cmd(cmd)
                    title = "Service installed" if eid == 4697 else "Scheduled task created/updated"
                    s = sev(sc) if sc else "low"
                    mitre = ["T1543.003"] if eid == 4697 else ["T1053.005"]
                    summ = "%s %s %s" % (e.get("ServiceName", e.get("TaskName", "")), cmd[:200], ",".join(why))
                elif eid == 4688:
                    cmd = e.get("CommandLine", "") or e.get("NewProcessName", "")
                    sc, why = score_cmd(cmd)
                    if not sc:
                        continue
                    s, title, mitre = sev(sc), "Suspicious process creation", ["T1059"]
                    summ = "%s (%s)" % (cmd[:300], ",".join(why))
                elif eid == 4769:
                    if e.get("TicketEncryptionType") == "0x17" and not e.get("ServiceName", "").endswith("$"):
                        s, title, mitre = "low", "RC4 Kerberos service ticket (Kerberoasting indicator)", ["T1558.003"]
                        summ = "%s requested %s" % (e.get("TargetUserName", ""), e.get("ServiceName", ""))
                    else:
                        continue
                elif eid == 4794:
                    s, title, mitre = "high", "DSRM administrator password set attempt", ["T1098"]
                else:
                    summ = " ".join("%s=%s" % (k, v) for k, v in list(e.items())[4:9])
            elif eid == 104 and "System" in ch:
                s, title, mitre = "critical", "Event log cleared (System 104)", ["T1070.001"]
                summ = e.get("Channel", "") + " " + e.get("SubjectUserName", "")
            elif eid == 7045:
                cmd = e.get("ImagePath", "")
                sc, why = score_cmd(cmd)
                if re.search(r"(?i)(PSEXESVC|\\ADMIN\$|%COMSPEC%|cmd\.exe /c|powershell)", cmd + e.get("ServiceName", "")):
                    sc, why = max(sc, 70), why + ["remote-exec style service"]
                s = sev(sc) if sc else "low"
                title, mitre = "Service installed (7045)", ["T1543.003", "T1569.002"]
                summ = "%s -> %s %s" % (e.get("ServiceName", ""), cmd[:250], ",".join(why))
            elif eid in (7040, 7036):
                if eid == 7036 and not re.search(r"(?i)(defender|windefend|sense|eventlog|mpssvc)", str(e.get("param1", ""))):
                    continue
                if eid == 7036 and "stopped" not in str(e.get("param2", "")).lower():
                    continue
                s = "medium"
                title = "Security service stopped / start type changed"
                mitre = ["T1562.001"]
                summ = "%s %s %s" % (e.get("param1", ""), e.get("param2", ""), e.get("param3", ""))
            elif "PowerShell" in ch:
                txt = e.get("ScriptBlockText", "") or " ".join(v for k, v in e.items() if k.startswith("Data"))
                m = SUSP_PS.findall(txt)
                if not m:
                    continue
                s, title, mitre = "high", "Suspicious PowerShell", ["T1059.001"]
                summ = "keywords: %s | %s" % (",".join(sorted(set(x if isinstance(x, str) else x[0] for x in m)))[:150],
                                               txt[:300].replace("\n", " "))
            elif "Defender" in ch:
                if eid in (1006, 1007, 1008, 1015, 1116, 1117):
                    s, title = "high", "Defender detection"
                    mitre = []
                    summ = "%s | %s | %s" % (e.get("Threat Name", ""), e.get("Path", ""), e.get("Action Name", ""))
                    if re.search(r"(?i)(mimikatz|cobalt|beacon|meterpreter|sliver|webshell|backdoor|hacktool)",
                                 summ):
                        s = "critical"
                else:
                    s, title, mitre = "high", "Defender protection changed/disabled", ["T1562.001"]
                    summ = " ".join("%s=%s" % (k, v) for k, v in list(e.items())[4:10])
            elif "RDPClient" in ch:
                ctx.lat("outbound", e.get("Value", e.get("Data1", "")), "", "rdp", t)
                continue
            elif "RemoteConnectionManager" in ch:
                rdp[(e.get("Param1", e.get("Data0", "")), e.get("Param3", e.get("Data2", "")))] += 1
                ctx.lat("inbound", e.get("Param3", e.get("Data2", "")), e.get("Param1", e.get("Data0", "")), "rdp", t)
                continue
            elif "LocalSessionManager" in ch:
                summ = "%s from %s" % (e.get("User", ""), e.get("Address", ""))
            elif "Sysmon" in ch:
                if eid == 8:
                    s, title, mitre = "high", "Sysmon: CreateRemoteThread (injection)", ["T1055"]
                    summ = "%s -> %s" % (e.get("SourceImage", ""), e.get("TargetImage", ""))
                elif eid == 10 and "lsass.exe" in e.get("TargetImage", "").lower() and \
                        not re.search(r"(?i)\\(MsMpEng|wininit|csrss|svchost|lsm|wmiprvse|taskmgr)\.exe$", e.get("SourceImage", "")):
                    s, title, mitre = "critical", "Sysmon: LSASS memory access", ["T1003.001"]
                    summ = "%s access %s" % (e.get("SourceImage", ""), e.get("GrantedAccess", ""))
                elif eid == 25:
                    s, title, mitre = "high", "Sysmon: process tampering", ["T1055.012"]
                    summ = e.get("Image", "")
                elif eid == 1:
                    sc, why = score_cmd(e.get("CommandLine", ""))
                    if not sc:
                        continue
                    s, title, mitre = sev(sc), "Sysmon: suspicious process", ["T1059"]
                    summ = "%s (%s) parent=%s" % (e.get("CommandLine", "")[:300], ",".join(why), e.get("ParentImage", ""))
                else:
                    continue
            elif "TaskScheduler" in ch:
                summ = "%s %s" % (e.get("TaskName", ""), e.get("UserContext", e.get("UserName", "")))
            elif "WMI" in ch:
                s, title, mitre = "medium", "WMI permanent event activity", ["T1546.003"]
                summ = " ".join(v for k, v in e.items() if k not in ("EventID", "Time", "Computer", "Channel"))[:300]
            elif "Bits" in ch:
                url = e.get("url", "")
                if re.search(r"(?i)(microsoft|windowsupdate|msedge|office)\.", url):
                    continue
                s, title, mitre = "low", "BITS transfer to non-Microsoft URL", ["T1197"]
                summ = url
            rows.append([t, ch, eid, s or "info", title or "", summ[:400]])
            if s and s != "info" and title:
                ctx.finding(MOD, s, title, "%s (EventID %d, %s)" % (summ[:400], eid, t),
                            {"channel": ch, "event_id": eid, "time": t, "data": dict(list(e.items())[:25])}, mitre)
        ctx.debug("%s: %d events" % (log, n))

    lr = [[u, ip, lt, c] for (u, ip, lt), c in logons.most_common(500)]
    ctx.table(MOD, "Remote logons (4624 type 3/10)", ["account", "source_ip", "logon_type", "count"], lr)
    fr = [[ip, u, c] for (ip, u), c in fails.most_common(500)]
    ctx.table(MOD, "Failed logons (4625)", ["source_ip", "account", "count"], fr)
    ctx.table(MOD, "RDP auth success (1149)", ["user", "source_ip", "count"],
              [[u, ip, c] for (u, ip), c in rdp.most_common(300)])
    by_ip = collections.Counter()
    for (ip, u), c in fails.items():
        by_ip[ip] += c
    for ip, c in by_ip.items():
        if c >= 30 and ip not in ("-", ""):
            ok = [x for x in lr if x[1] == ip]
            ctx.finding(MOD, "high" if ok else "medium",
                        "Brute force from %s%s" % (ip, " followed by successful logon" if ok else ""),
                        "%d failed logons from %s; successful: %s" % (c, ip, ok[:3]), {"ip": ip, "failed": c},
                        ["T1110"])
    return rows


# --------------------------------------------------------------------------- Unix
_MONTHS = dict((m, i + 1) for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()))


def _log_time(ln):
    """UTC ISO time of a syslog line (classic or ISO prefix), or ''. Log times are local."""
    try:
        m = re.match(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)", ln)
        if m:
            tt = tuple(int(x) for x in m.groups()) + (0, 0, -1)
        else:
            m = re.match(r"^([A-Z][a-z]{2})\s+(\d+)\s(\d\d):(\d\d):(\d\d)", ln)
            if not m:
                return ""
            now = time.localtime()
            mon = _MONTHS.get(m.group(1), 1)
            year = now.tm_year - 1 if mon > now.tm_mon else now.tm_year
            tt = (year, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), 0, 0, -1)
        return ts_to_iso(time.mktime(tt))[:19]
    except Exception:
        return ""


def _ssh_target(cmd):
    """(user, host) from an ssh/scp command line in shell history, or None."""
    toks = cmd.split()
    for i, t in enumerate(toks):
        if t in ("ssh", "scp", "sftp") or t.endswith(("/ssh", "/scp")):
            j = i + 1
            while j < len(toks):
                if toks[j].startswith("-"):
                    j += 2 if toks[j] in ("-p", "-P", "-i", "-l", "-o", "-J", "-L", "-R", "-D", "-F") else 1
                    continue
                tgt = toks[j].split(":")[0]
                user, _, host = tgt.rpartition("@")
                if re.match(r"^[\w.-]+$", host) and ("." in host or t == "ssh" or user):
                    return user, host
                break
    return None


def _open_log(p):
    try:
        if p.endswith(".gz"):
            return gzip.open(p, "rt", errors="replace").read()
        return read_text(p, 300 * 1024 * 1024)
    except Exception:
        return ""


def _unix(ctx):
    rows = []
    days = ctx.args.days
    files = []
    for base in ("/var/log/auth.log", "/var/log/secure", "/var/log/messages", "/var/log/syslog"):
        files += sorted(glob.glob(base + "*"))
    ctx.progress.update(0.05, "reading auth and system logs")
    text_sources = [(f, _open_log(f)) for f in files if os.path.isfile(f)]
    if not any(f.endswith(("auth.log", "secure")) for f, _ in text_sources):
        rc, out = run_cmd(["journalctl", "-q", "--no-pager", "-o", "short-iso", "--since", "-%dd" % days,
                           "_COMM=sshd", "+", "_COMM=sudo", "+", "_COMM=su", "+", "_COMM=useradd",
                           "+", "_COMM=usermod", "+", "_COMM=passwd", "+", "_COMM=groupadd"], timeout=300)
        if rc == 0:
            text_sources.append(("journalctl", out))

    acc = collections.Counter()
    fail = collections.Counter()
    rx_acc = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port")
    rx_fail = re.compile(r"(?:Failed password|Invalid user|authentication failure).*?(?:for (?:invalid user )?(\S+) )?from (\S+)")
    rx_sudo = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*?COMMAND=(.*)$")
    rx_user = re.compile(r"(useradd|usermod|groupadd|userdel|passwd|chpasswd|gpasswd)(?:\[\d+\])?: (.*)$")
    for si, (src, txt) in enumerate(text_sources):
        ctx.progress.update(0.1 + 0.4 * si / max(1, len(text_sources)), "log %d of %d" % (si + 1, len(text_sources)), src)
        for ln in txt.splitlines():
            ts = ln[:25].strip()
            m = rx_acc.search(ln)
            if m:
                acc[(m.group(2), m.group(3), m.group(1))] += 1
                ctx.lat("inbound", m.group(3), m.group(2), "ssh (%s)" % m.group(1), _log_time(ln))
                continue
            m = rx_fail.search(ln)
            if m and "sshd" in ln:
                fail[(m.group(2), m.group(1) or "")] += 1
                continue
            m = rx_sudo.search(ln)
            if m:
                sc, why = score_cmd(m.group(2))
                rows.append([ts, src, "sudo", sev(sc) if sc else "info", "sudo by " + m.group(1), m.group(2)[:300]])
                if sc >= 40:
                    ctx.finding(MOD, sev(sc), "Suspicious sudo command by " + m.group(1),
                                "%s (%s)" % (m.group(2)[:300], ",".join(why)), {"line": ln[:500]}, ["T1548.003"], src)
                continue
            m = rx_user.search(ln)
            if m:
                s = "medium" if m.group(1) in ("useradd", "groupadd") or "add" in m.group(2) else "low"
                rows.append([ts, src, m.group(1), s, "account change", m.group(2)[:300]])
                if m.group(1) in ("useradd",) or re.search(r"(sudo|wheel|root|adm)\b", m.group(2)):
                    ctx.finding(MOD, s, "Account change: %s" % m.group(1), m.group(2)[:300],
                                {"line": ln[:500]}, ["T1136.001", "T1098"], src)
                continue
            if re.search(r"(?i)(segfault at|audit: backlog limit|Deleted.*journal|Time has been changed)", ln):
                rows.append([ts, src, "system", "low", "system anomaly", ln[:300]])

    ctx.table(MOD, "SSH successful logins", ["user", "source_ip", "method", "count"],
              [[u, ip, mt, c] for (u, ip, mt), c in acc.most_common(500)])
    ctx.table(MOD, "SSH failed logins", ["source_ip", "user", "count"],
              [[ip, u, c] for (ip, u), c in fail.most_common(500)])
    by_ip = collections.Counter()
    for (ip, u), c in fail.items():
        by_ip[ip] += c
    ok_ips = set(ip for (u, ip, m) in acc)
    for ip, c in by_ip.items():
        if c >= 30:
            ctx.finding(MOD, "high" if ip in ok_ips else "medium",
                        "SSH brute force from %s%s" % (ip, " followed by successful login" if ip in ok_ips else ""),
                        "%d failed attempts" % c, {"ip": ip, "failed": c}, ["T1110"])
    for (u, ip, m), c in acc.items():
        if u == "root" and m == "password":
            ctx.finding(MOD, "medium", "Root SSH login with password from %s" % ip, "%d logins" % c,
                        {"ip": ip}, ["T1078.003"])

    ctx.progress.update(0.55, "login history")
    # wtmp / btmp
    rc, out = run_cmd(["last", "-Fiw", "-n", "2000"], timeout=60)
    if rc == 0:
        ctx.table(MOD, "Login history (wtmp: last)", ["line"], [[l] for l in out.splitlines() if l.strip()][:2000])
    for f in ("/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/auth.log", "/var/log/secure"):
        if os.path.exists(f) and os.path.getsize(f) == 0 and os.path.getmtime(f) > 0:
            ctx.finding(MOD, "medium" if f.endswith(("wtmp", "auth.log", "secure")) else "low", "Empty log file: " + f,
                        "Log exists but is empty - may be normal after rotation, or log wiping.",
                        {"mtime": ts_to_iso(os.path.getmtime(f))}, ["T1070.002"], f)

    ctx.progress.update(0.65, "shell histories")
    # shell histories
    hist_rows = []
    for ln in read_text("/etc/passwd").splitlines():
        p = ln.split(":")
        if len(p) < 7 or not os.path.isdir(p[5]):
            continue
        user, home = p[0], p[5]
        for hf in (".bash_history", ".zsh_history", ".sh_history", ".ash_history", ".python_history",
                   ".mysql_history", ".psql_history"):
            fp = os.path.join(home, hf)
            if os.path.islink(fp) and os.path.realpath(fp) == "/dev/null":
                ctx.finding(MOD, "high", "Shell history redirected to /dev/null (%s)" % user,
                            "%s is a symlink to /dev/null - anti-forensics." % fp, {}, ["T1070.003"], fp)
                continue
            if not os.path.isfile(fp):
                continue
            for i, c in enumerate(read_text(fp, 20 * 1024 * 1024).splitlines(), 1):
                c = c.split(";", 1)[-1] if c.startswith(":") else c  # zsh extended
                tgt = _ssh_target(c)
                if tgt:
                    ctx.lat("outbound", tgt[1], tgt[0] or user, "ssh (shell history)")
                sc, why = score_cmd(c)
                if re.search(r"(?i)(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|shred .*log|"
                             r"rm -rf /var/log|> ?/var/log/|echo .*> ?~?/?\.bash_history)", c):
                    sc, why = max(sc, 70), why + ["anti-forensics"]
                if re.search(r"(?i)\b(wget|curl)\s+\S*https?://", c):
                    sc, why = max(sc, 30), why + ["download"]
                if re.search(r"(?i)\b(whoami|id|uname -a|cat /etc/(passwd|shadow)|sudo -l|find / -perm)", c):
                    sc, why = max(sc, 20), why + ["recon"]
                if sc:
                    hist_rows.append([user, hf, i, sc, ", ".join(why), c[:300]])
                    if sc >= 60:
                        ctx.finding(MOD, sev(sc), "Suspicious shell history (%s)" % user,
                                    "%s line %d: %s (%s)" % (hf, i, c[:300], ",".join(why)), {"command": c[:500]},
                                    ["T1059.004"], fp)
    ctx.table(MOD, "Suspicious shell history", ["user", "file", "line", "score", "reasons", "command"], hist_rows[:MAX_ROWS])
    return rows


# --------------------------------------------------------------------------- Web logs
WEB_ATTACK = re.compile(
    r"(?i)(cmd=|exec=|command=|\bwhoami\b|%2fetc%2fpasswd|/etc/passwd|\.\./\.\./|union(\s|%20|\+)+select|"
    r"<\?php|eval\(|base64_decode|/bin/(ba)?sh|powershell|cmd\.exe|\$\{jndi:|wget(\s|%20|\+)http|"
    r"/autodiscover/autodiscover\.json.*powershell|/owa/auth/.*\.aspx|/aspnet_client/.*\.aspx|"
    r"/ecp/.*\.js|/(uploads|images|tmp|aspnet_client)/[^ ?]+\.(php|aspx?|jsp)\b)")


def _weblogs(ctx):
    files = []
    if IS_WINDOWS:
        files = glob.glob(r"C:\inetpub\logs\LogFiles\*\*.log")
    else:
        for pat in ("/var/log/nginx/*access*", "/var/log/apache2/*access*", "/var/log/httpd/*access*",
                    "/var/log/tomcat*/*access*", "/opt/*/logs/*access*"):
            files += glob.glob(pat)
    files = sorted(files, key=lambda f: os.path.getmtime(f), reverse=True)[:40]
    hits = collections.Counter()
    samples = {}
    for f in files:
        for ln in _open_log(f).splitlines():
            if WEB_ATTACK.search(ln):
                ipm = re.match(r"^(\S+)", ln)
                url = re.search(r"\"?(GET|POST|PUT|HEAD)\s+(\S+)", ln)
                status = re.search(r"\"\s(\d{3})\s|\s(\d{3})\s\d+\s\d+\s\d+\s*$", ln)
                key = (ipm.group(1) if ipm else "", (url.group(2) if url else ln[:120])[:200])
                hits[key] += 1
                samples.setdefault(key, (f, ln[:400], status.group(1) or status.group(2) if status else ""))
    rows = []
    for (ip, url), c in hits.most_common(1000):
        f, ln, st = samples[(ip, url)]
        rows.append([ip, url, st, c, f])
    ctx.table(MOD, "Web access log attack patterns", ["client", "url", "status", "count", "log"], rows,
              "%d access logs checked" % len(files))
    succ = [r for r in rows if r[2] and r[2].startswith("2") and re.search(r"(?i)\.(php|aspx?|jsp)", r[1])
            and re.search(r"(?i)(cmd=|exec=|command=|whoami|powershell|cmd\.exe|/bin/sh)", r[1])]
    for r in succ[:20]:
        ctx.finding(MOD, "high", "Possible webshell command executed (HTTP %s)" % r[2],
                    "%s requested %s (%d times)" % (r[0], r[1], r[3]), {"log": r[4]}, ["T1505.003"], r[4])
    if len(rows) > 20 and not succ:
        ctx.finding(MOD, "low", "Web attack attempts in access logs",
                    "%d distinct attack-pattern requests (see Event logs > Web access)." % len(rows), {}, ["T1190"])


def _hayabusa(ctx):
    hb = ctx.args.hayabusa
    if not hb or not os.path.exists(hb):
        return
    ctx.log("  running Hayabusa Sigma timeline")
    out = os.path.join(ctx.out_dir, "hayabusa-timeline.csv")
    rc, txt = run_cmd([hb, "csv-timeline", "-l", "-o", out, "-m", "medium", "-q", "-w", "-C"], timeout=3600)
    if not os.path.exists(out):
        ctx.error(MOD, "hayabusa failed: %s" % txt[-300:])
        return
    rows = []
    with io.open(out, encoding="utf-8", errors="replace") as fh:
        for r in csv.DictReader(fh):
            rows.append([r.get("Timestamp", ""), r.get("Channel", ""), r.get("EventID", ""), r.get("Level", ""),
                         r.get("RuleTitle", ""), r.get("Details", "")[:300]])
            lvl = (r.get("Level", "") or "").lower()
            m = {"crit": "critical", "critical": "critical", "high": "high"}
            if lvl in m:
                ctx.finding(MOD, m[lvl], "Sigma: " + r.get("RuleTitle", ""), r.get("Details", "")[:400],
                            {"timestamp": r.get("Timestamp", ""), "channel": r.get("Channel", ""),
                             "event_id": r.get("EventID", "")}, [])
    ctx.table(MOD, "Hayabusa Sigma detections", ["time", "channel", "event_id", "level", "rule", "details"],
              rows[:MAX_ROWS])


def run(ctx):
    ctx.log("Event log analysis (%s)" % ("all available history" if ctx.args.days >= 36500
                                           else "last %d days" % ctx.args.days))
    rows = []
    try:
        rows = _windows(ctx) if IS_WINDOWS else _unix(ctx)
    except Exception:
        import traceback
        ctx.error(MOD, traceback.format_exc())
    ctx.progress.update(0.82, "web access logs")
    try:
        _weblogs(ctx)
    except Exception as e:
        ctx.error(MOD, "weblogs: %s" % e)
    if IS_WINDOWS and ctx.args.hayabusa:
        ctx.progress.update(0.9, "Hayabusa Sigma timeline")
        _hayabusa(ctx)
    for direction, name, col in (("inbound", "Inbound remote access", "source"),
                                 ("outbound", "Outbound remote access", "destination")):
        ctx.table(MOD, name, [col, "account", "method", "first_seen_utc", "last_seen_utc", "count"],
                  [[d["peer"], d["account"], d["method"], d["first"], d["last"], d["count"]]
                   for d in sorted(ctx.lateral[direction].values(), key=lambda x: x["first"] or "9")],
                  "Used by the fleet view to link hosts.")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: (order.get(r[3], 5), r[0]), reverse=False)
    ctx.table(MOD, "Notable events", ["time", "source", "event", "severity", "title", "details"], rows[:MAX_ROWS],
              "%d notable events (capped at %d)" % (len(rows), MAX_ROWS))
    ctx.module_stats[MOD] = {"notable_events": len(rows)}
