"""Remnant core: context, findings model, shared helpers.

Pure standard library, Python 3.6+ compatible, so it runs on old servers
(RHEL 7, Windows Server 2012 with an embedded/portable Python, or as a
PyInstaller-built single binary).
"""
import datetime
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time

VERSION = "1.2.0"
AUTHOR = "Secamin"
PROFILE_URL = "https://github.com/secamin"
REPO_URL = ""  # set once the project repository is published

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_SCORE = {"critical": 100, "high": 60, "medium": 25, "low": 5, "info": 0}

IS_WINDOWS = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"


def now_iso():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def ts_to_iso(ts):
    try:
        return datetime.datetime.utcfromtimestamp(ts).replace(microsecond=0).isoformat() + "Z"
    except Exception:
        return ""


def is_admin():
    if IS_WINDOWS:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run_cmd(cmd, timeout=120, shell=False):
    """Run a command, return (rc, stdout_text). Never raises."""
    try:
        kw = {}
        if IS_WINDOWS:
            kw["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             shell=shell, **kw)
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        try:
            p.kill()
        except Exception:
            pass
        return -1, "timeout"
    except Exception as e:  # command missing, permission, etc.
        return -1, str(e)


def hash_file(path, max_bytes=100 * 1024 * 1024):
    """Return dict of md5/sha1/sha256, or None if unreadable / too large."""
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                for x in h.values():
                    x.update(chunk)
        return {k: v.hexdigest() for k, v in h.items()}
    except Exception:
        return None


def read_text(path, limit=5 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except Exception:
        return ""


def file_meta(path):
    try:
        st = os.stat(path)
        return {"size": st.st_size, "mtime": ts_to_iso(st.st_mtime),
                "ctime": ts_to_iso(st.st_ctime)}
    except Exception:
        return {}


def install_time():
    """Best guess of when this OS was installed (epoch seconds), or None."""
    try:
        if IS_WINDOWS:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", 0,
                               winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0))
            return int(winreg.QueryValueEx(k, "InstallDate")[0]) or None
        cands = []
        rc, out = run_cmd(["stat", "-c", "%W", "/"], timeout=10)
        if rc == 0 and out.strip().isdigit() and int(out.strip()) > 0:
            cands.append(int(out.strip()))
        for p in ("/lost+found", "/var/log/installer", "/etc/machine-id", "/etc/ssh/ssh_host_rsa_key.pub"):
            if os.path.exists(p):
                cands.append(int(os.stat(p).st_mtime))
        return min(cands) if cands else None
    except Exception:
        return None


class Progress(object):
    """Live status line: overall percent, current step, finding counts, elapsed time.

    On a terminal it redraws one line in place; when output is piped or logged it
    prints a plain line at every 10% instead.
    """
    BAR = 24

    def __init__(self, ctx):
        self.ctx = ctx
        self.tty = sys.stdout.isatty()
        self.lo = self.hi = self.pct = 0.0
        self.name = self.detail = self.tail = ""
        self.t0 = time.time()
        self._last = 0
        self._printed = -1
        self._shown = False
        self.active = False

    def stage(self, name, lo, hi):
        self.name, self.lo, self.hi, self.active = name, lo, hi, True
        self.update(0, force=True)

    def update(self, frac, detail="", tail="", force=False):
        frac = max(0.0, min(1.0, frac))
        self.pct = max(self.pct, self.lo + (self.hi - self.lo) * frac) if not force else self.lo + (self.hi - self.lo) * frac
        self.detail, self.tail = detail, tail
        now = time.time()
        if self.tty:
            if force or now - self._last >= 0.1:
                self._last = now
                self.draw()
        else:
            step = int(self.pct) // 10
            if step > self._printed:
                self._printed = step
                print("[%s] %3d%%  %s  %s" % (time.strftime("%H:%M:%S"), int(self.pct), self.name, detail))
                sys.stdout.flush()

    def _width(self):
        return max(40, shutil.get_terminal_size((100, 20)).columns - 1)

    def draw(self):
        if not (self.tty and self.active):
            return
        w = self._width()
        fill = int(self.BAR * self.pct / 100.0)
        el = int(time.time() - self.t0)
        c = self.ctx.sev_counts
        line = "[%s%s] %3d%%  %s | critical %d  high %d | %02d:%02d" % (
            "#" * fill, "-" * (self.BAR - fill), int(self.pct), self.name,
            c["critical"], c["high"], el // 60, el % 60)
        if self.detail:
            line += " | " + self.detail
        room = w - len(line) - 3
        if self.tail and room > 12:
            t = self.tail if len(self.tail) <= room else "..." + self.tail[-(room - 3):]
            line += " | " + t
        line = line[:w]
        try:
            sys.stdout.write("\r" + line + " " * (w - len(line)))
            sys.stdout.flush()
        except Exception:
            pass
        self._shown = True

    def clear(self):
        if self.tty and self._shown:
            sys.stdout.write("\r" + " " * self._width() + "\r")
            self._shown = False

    def done(self):
        self.clear()
        self.active = False


class Context(object):
    """Holds everything a scan produces. Modules write findings and tables here."""

    def __init__(self, out_dir, args):
        self.out_dir = out_dir
        self.args = args
        self.findings = []
        self.tables = {}      # section -> list of {name, columns, rows}
        self.errors = []
        self.module_stats = {}
        self.started = now_iso()
        self.host = {
            "hostname": socket.gethostname(),
            "os": platform.system(),
            "os_release": platform.release(),
            "os_version": platform.version(),
            "platform": platform.platform(),
            "arch": platform.machine(),
            "python": platform.python_version(),
            "is_admin": is_admin(),
            "fqdn": socket.getfqdn(),
        }
        try:
            self.host["ips"] = sorted(set(
                i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None)))
        except Exception:
            self.host["ips"] = []
        self.verbose = getattr(args, "verbose", False)
        self.sev_counts = dict((s, 0) for s in SEVERITIES)
        self.done_modules = []
        self.lateral = {"inbound": {}, "outbound": {}}
        self.saved_args = {}
        self.resume_ioc = None
        self._ioc_state = None
        it = install_time()
        self.host["installed"] = ts_to_iso(it) if it else "unknown"
        self.progress = Progress(self)

    # ---- output helpers -------------------------------------------------
    def log(self, msg):
        line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
        self.progress.clear()
        try:
            print(line)
        except UnicodeEncodeError:  # legacy Windows code pages
            print(line.encode("ascii", "replace").decode("ascii"))
        sys.stdout.flush()
        self.progress.draw()

    def debug(self, msg):
        if self.verbose:
            self.log("  . " + msg)

    def finding(self, module, severity, title, description="", evidence=None,
                mitre=None, path=None):
        sev = severity if severity in SEVERITIES else "info"
        f = {
            "id": len(self.findings) + 1,
            "module": module,
            "severity": sev,
            "title": title,
            "description": description,
            "path": path or "",
            "mitre": mitre or [],
            "evidence": evidence or {},
            "time": now_iso(),
        }
        from .recommend import recommend
        f["recommendation"] = recommend(module, title, description, mitre, path)
        self.findings.append(f)
        self.sev_counts[sev] += 1
        if sev in ("critical", "high"):
            self.log("  [%s] %s %s" % (sev.upper(), title, ("- " + path) if path else ""))
        return f

    def table(self, section, name, columns, rows, note=""):
        self.tables.setdefault(section, []).append(
            {"name": name, "columns": columns, "rows": rows, "note": note})

    def error(self, module, msg):
        self.errors.append({"module": module, "error": str(msg)})
        self.debug("error in %s: %s" % (module, msg))

    # ---- remote access evidence, used to link hosts in the fleet view --
    def lat(self, direction, peer, account, method, when=""):
        """Record remote access seen on this host: inbound (peer -> here) or outbound (here -> peer)."""
        peer = (peer or "").strip().lower()
        if peer.startswith("::ffff:"):
            peer = peer[7:]
        if not peer or peer in ("-", "::1", "127.0.0.1", "localhost", "local", "0.0.0.0", "::"):
            return
        when = (when or "")[:19]
        k = "|".join([peer, account or "", method])
        d = self.lateral[direction].get(k)
        if not d:
            d = self.lateral[direction][k] = {"peer": peer, "account": account or "", "method": method,
                                              "first": when, "last": when, "count": 0}
        d["count"] += 1
        if when:
            if not d["first"] or when < d["first"]:
                d["first"] = when
            if when > d["last"]:
                d["last"] = when

    def add_ips(self, conns):
        ips = set(self.host.get("ips") or [])
        for c in conns or []:
            ips.add(str(c.get("local", "")))
        self.host["ips"] = sorted(i for i in ips if i and not i.startswith(("127.", "fe80", "169.254."))
                                  and i not in ("::1", "0.0.0.0", "::", "*"))

    # ---- checkpoint / resume ------------------------------------------
    def state_path(self):
        return os.path.join(self.out_dir, "state.json")

    def save_state(self, status="running", ioc=False):
        """Write a checkpoint. Called between checks and every few seconds in the file scan."""
        if ioc is not False:
            self._ioc_state = ioc
        st = {"status": status, "version": VERSION, "hostname": self.host["hostname"],
              "started": self.started, "saved": now_iso(), "percent": int(self.progress.pct),
              "stage": self.progress.name, "args": self.saved_args, "done": self.done_modules,
              "ioc": self._ioc_state, "findings": self.findings, "tables": self.tables,
              "errors": self.errors, "module_stats": self.module_stats, "lateral": self.lateral,
              "procs": getattr(self, "procs", []), "conns": getattr(self, "conns", [])}
        try:
            tmp = self.state_path() + ".tmp"
            with open(tmp, "w") as f:
                json.dump(st, f, default=str)
            os.replace(tmp, self.state_path())
        except Exception as e:
            self.debug("checkpoint not written: %s" % e)

    def mark_state(self, status):
        """Change only the status of the last checkpoint (its data stays consistent)."""
        try:
            with open(self.state_path()) as f:
                st = json.load(f)
            st["status"] = status
            st["percent"] = int(self.progress.pct)
            tmp = self.state_path() + ".tmp"
            with open(tmp, "w") as f:
                json.dump(st, f, default=str)
            os.replace(tmp, self.state_path())
        except Exception:
            pass

    def restore(self, st):
        self.started = st.get("started", self.started)
        self.findings = st.get("findings", [])
        self.tables = st.get("tables", {})
        self.errors = st.get("errors", [])
        self.module_stats = st.get("module_stats", {})
        self.done_modules = st.get("done", [])
        self.procs = st.get("procs", [])
        self.conns = st.get("conns", [])
        self.resume_ioc = st.get("ioc")
        self.lateral = st.get("lateral") or self.lateral
        self.add_ips(self.conns)
        self._ioc_state = st.get("ioc")
        for f in self.findings:
            self.sev_counts[f.get("severity", "info")] += 1

    # ---- scoring --------------------------------------------------------
    def verdict(self):
        counts = dict((s, 0) for s in SEVERITIES)
        for f in self.findings:
            counts[f["severity"]] += 1
        score = min(100, sum(SEV_SCORE[f["severity"]] for f in self.findings) // 3 + 0)
        if counts["critical"]:
            v = "Suspected compromise - critical indicators found, confirm before acting"
        elif counts["high"] >= 2:
            v = "Possible compromise - multiple high indicators to investigate"
        elif counts["high"]:
            v = "Suspicious - investigate the high finding"
        elif counts["medium"]:
            v = "Review needed - medium findings to validate"
        else:
            v = "No strong indicators found"
        return {"verdict": v, "score": score, "counts": counts}

    def to_dict(self):
        return {
            "tool": "Remnant Compromise Assessment",
            "author": AUTHOR,
            "repo": REPO_URL,
            "version": VERSION,
            "mode": getattr(self.args, "mode", ""),
            "started": self.started,
            "finished": now_iso(),
            "host": self.host,
            "summary": self.verdict(),
            "module_stats": self.module_stats,
            "findings": self.findings,
            "tables": self.tables,
            "errors": self.errors,
            "artifacts": getattr(self, "artifacts", []),
            "lateral": {"inbound": list(self.lateral["inbound"].values()),
                        "outbound": list(self.lateral["outbound"].values())},
        }

    def save_json(self, path):
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=1, default=str)
