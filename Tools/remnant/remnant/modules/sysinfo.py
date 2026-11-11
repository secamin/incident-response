"""System inventory shared by other modules: processes, network connections, users.

Results are cached on the context (ctx.procs, ctx.conns) so IOC and memory
modules can reuse them without re-enumerating.
"""
import csv
import io
import json
import os
import re
import socket
import struct

from ..core import IS_WINDOWS, IS_LINUX, run_cmd, read_text, ts_to_iso

MOD = "system"


# ---------------------------------------------------------------- processes
def _procs_linux():
    procs = []
    try:
        boot = float(read_text("/proc/stat").split("btime")[1].split()[0])
    except Exception:
        boot = 0
    hz = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        base = "/proc/" + pid
        p = {"pid": int(pid), "name": "", "ppid": 0, "exe": "", "cmdline": "",
             "user": "", "start": "", "exe_deleted": False}
        st = read_text(base + "/stat")
        if st:
            try:
                p["name"] = st[st.index("(") + 1:st.rindex(")")]
                rest = st[st.rindex(")") + 2:].split()
                p["ppid"] = int(rest[1])
                if boot:
                    p["start"] = ts_to_iso(boot + int(rest[19]) / float(hz))
            except Exception:
                pass
        try:
            exe = os.readlink(base + "/exe")
            p["exe_deleted"] = exe.endswith(" (deleted)")
            p["exe"] = exe
        except Exception:
            pass
        p["cmdline"] = read_text(base + "/cmdline").replace("\x00", " ").strip()
        try:
            uid = os.stat(base).st_uid
            p["uid"] = uid
            try:
                import pwd
                p["user"] = pwd.getpwuid(uid).pw_name
            except Exception:
                p["user"] = str(uid)
        except Exception:
            pass
        procs.append(p)
    return procs


def _procs_windows(ctx):
    ps = ("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,"
          "ExecutablePath,CommandLine,@{n='Start';e={$_.CreationDate}} | "
          "ConvertTo-Json -Compress")
    rc, out = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=180)
    procs = []
    try:
        data = json.loads(out)
        if isinstance(data, dict):
            data = [data]
        owners = _win_owners()
        for d in data:
            pid = d.get("ProcessId") or 0
            procs.append({
                "pid": pid, "ppid": d.get("ParentProcessId") or 0,
                "name": d.get("Name") or "", "exe": d.get("ExecutablePath") or "",
                "cmdline": d.get("CommandLine") or "", "user": owners.get(pid, ""),
                "start": str(d.get("Start") or ""), "exe_deleted": False})
        return procs
    except Exception as e:
        ctx.error(MOD, "CIM process query failed (%s), falling back to tasklist" % e)
    rc, out = run_cmd(["tasklist", "/v", "/fo", "csv"], timeout=120)
    for row in csv.DictReader(io.StringIO(out)):
        try:
            procs.append({"pid": int(row.get("PID", 0)), "ppid": 0,
                          "name": row.get("Image Name", ""), "exe": "", "cmdline": "",
                          "user": row.get("User Name", ""), "start": "", "exe_deleted": False})
        except Exception:
            pass
    return procs


def _win_owners():
    rc, out = run_cmd(["tasklist", "/v", "/fo", "csv"], timeout=120)
    res = {}
    try:
        for row in csv.DictReader(io.StringIO(out)):
            res[int(row.get("PID", 0))] = row.get("User Name", "")
    except Exception:
        pass
    return res


# ---------------------------------------------------------------- network
TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
              "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
              "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def _hex_ip(h):
    if len(h) == 8:
        return socket.inet_ntoa(struct.pack("<I", int(h, 16)))
    try:
        b = bytes.fromhex(h)
        b = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
        ip = socket.inet_ntop(socket.AF_INET6, b)
        return ip[7:] if ip.startswith("::ffff:") else ip
    except Exception:
        return h


def _conns_linux(procs):
    inode_pid = {}
    for p in procs:
        fd_dir = "/proc/%d/fd" % p["pid"]
        try:
            for fd in os.listdir(fd_dir):
                try:
                    l = os.readlink(fd_dir + "/" + fd)
                    if l.startswith("socket:["):
                        inode_pid[l[8:-1]] = p["pid"]
                except Exception:
                    pass
        except Exception:
            pass
    names = dict((p["pid"], p["name"]) for p in procs)
    conns = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        lines = read_text("/proc/net/" + proto).splitlines()[1:]
        for ln in lines:
            parts = ln.split()
            if len(parts) < 10:
                continue
            la, lp = parts[1].split(":")
            ra, rp = parts[2].split(":")
            pid = inode_pid.get(parts[9], "")
            conns.append({"proto": proto, "local": _hex_ip(la), "lport": int(lp, 16),
                          "remote": _hex_ip(ra), "rport": int(rp, 16),
                          "state": TCP_STATES.get(parts[3], parts[3]) if proto.startswith("tcp") else "",
                          "pid": pid, "process": names.get(pid, "")})
    return conns


def _conns_windows(procs):
    names = dict((p["pid"], p["name"]) for p in procs)
    rc, out = run_cmd(["netstat", "-ano"], timeout=60)
    conns = []
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) < 4 or parts[0] not in ("TCP", "UDP"):
            continue
        try:
            local, remote = parts[1], parts[2]
            state = parts[3] if parts[0] == "TCP" else ""
            pid = int(parts[-1])
            la, lp = local.rsplit(":", 1)
            ra, rp = remote.rsplit(":", 1)
            conns.append({"proto": parts[0].lower(), "local": la.strip("[]"), "lport": int(lp),
                          "remote": ra.strip("[]"), "rport": int(rp) if rp.isdigit() else 0,
                          "state": state, "pid": pid, "process": names.get(pid, "")})
        except Exception:
            pass
    return conns


# ---------------------------------------------------------------- users
def _users_linux(ctx):
    rows = []
    for ln in read_text("/etc/passwd").splitlines():
        p = ln.split(":")
        if len(p) < 7:
            continue
        rows.append([p[0], p[2], p[3], p[5], p[6]])
        if p[2] == "0" and p[0] != "root":
            ctx.finding("persistence", "critical", "Non-root account with UID 0",
                        "Account '%s' has UID 0 (root privileges). Classic backdoor account." % p[0],
                        {"passwd_line": ln}, ["T1136.001", "T1078.003"], "/etc/passwd")
    shadow = read_text("/etc/shadow")
    for ln in shadow.splitlines():
        p = ln.split(":")
        if len(p) > 1 and p[1] == "":
            ctx.finding("persistence", "high", "Account with empty password",
                        "Account '%s' has an empty password hash in /etc/shadow." % p[0],
                        {"user": p[0]}, ["T1098"], "/etc/shadow")
    return ["user", "uid", "gid", "home", "shell"], rows


def _users_windows(ctx):
    def body(text):
        lines, started = [], False
        for ln in text.splitlines():
            if ln.startswith("---"):
                started = True
                continue
            if started and ln.strip() and not ln.startswith("The command"):
                lines.append(ln)
        return lines

    rc, out = run_cmd(["net", "user"], timeout=30)
    rows = [[u] for ln in body(out) for u in ln.split()]
    rc2, admins = run_cmd(["net", "localgroup", "administrators"], timeout=30)
    members = [ln.strip() for ln in body(admins)]
    ctx.table("system", "Local Administrators group", ["member"], [[m] for m in members])
    return ["user"], rows


# ---------------------------------------------------------------- entry
def run(ctx):
    ctx.log("System inventory: processes, network, users")
    procs = _procs_windows(ctx) if IS_WINDOWS else _procs_linux()
    ctx.procs = procs
    conns = _conns_windows(procs) if IS_WINDOWS else (_conns_linux(procs) if IS_LINUX else [])
    ctx.conns = conns
    rc, out = run_cmd(["ipconfig"] if IS_WINDOWS else ["hostname", "-I"], timeout=20)
    if rc == 0:
        found = re.findall(r"IPv4[^:]*:\s*([\d.]+)", out) if IS_WINDOWS else out.split()
        ctx.host["ips"] = sorted(set(ctx.host.get("ips") or []) | set(found))
    ctx.add_ips(conns)

    ctx.table("system", "Processes", ["pid", "ppid", "name", "user", "exe", "cmdline", "start"],
              [[p["pid"], p["ppid"], p["name"], p.get("user", ""), p["exe"], p["cmdline"][:500],
                p["start"]] for p in sorted(procs, key=lambda x: x["pid"])])
    ctx.table("system", "Network connections",
              ["proto", "local", "lport", "remote", "rport", "state", "pid", "process"],
              [[c["proto"], c["local"], c["lport"], c["remote"], c["rport"], c["state"],
                c["pid"], c["process"]] for c in conns])
    try:
        cols, rows = _users_windows(ctx) if IS_WINDOWS else _users_linux(ctx)
        ctx.table("system", "Local accounts", cols, rows)
    except Exception as e:
        ctx.error(MOD, e)

    # listeners on unusual high ports owned by shells/interpreters -> bind shell hint
    shells = re.compile(r"^(sh|bash|dash|zsh|nc|ncat|netcat|socat|python[0-9.]*|perl|php|ruby|"
                        r"powershell\.exe|cmd\.exe|pwsh\.exe|nc\.exe|ncat\.exe)$", re.I)
    for c in conns:
        if shells.match(c["process"] or "") and c["state"] in ("LISTEN", "LISTENING", "ESTABLISHED"):
            ctx.finding("memory", "high", "Shell/interpreter holding a network socket",
                        "%s (pid %s) has a %s socket %s:%s -> %s:%s. Typical of bind/reverse shells."
                        % (c["process"], c["pid"], c["state"], c["local"], c["lport"],
                           c["remote"], c["rport"]), c, ["T1059", "T1571"])
    ctx.module_stats[MOD] = {"processes": len(procs), "connections": len(conns)}
