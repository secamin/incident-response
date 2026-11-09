"""Memory / injection / process anomaly analysis.

Windows: VirtualQueryEx walk (ctypes, no deps) for private executable memory and
         in-memory PE images (reflective DLL / shellcode), main-image vs disk header
         comparison (process hollowing), process tree / masquerading heuristics.
Linux:   /proc/<pid>/maps anonymous RWX, memfd / deleted / temp-backed executable
         mappings, LD_PRELOAD in environ, kernel-thread masquerading, hidden PID
         brute force (userland rootkit), process tree heuristics.
Both:    optional YARA scan of process memory (--yara-memory, needs admin/root) and
         dumping suspicious regions to the case folder (--dump-memory).
"""
import os
import re
import struct

from ..core import IS_WINDOWS, IS_LINUX, read_text
from .persistence import score_cmd, sev

MOD = "memory"

JIT_PROCS = re.compile(r"(?i)^(java|javaw|node|chrome|msedge|firefox|brave|opera|electron|code|slack|teams|"
                       r"ms-teams|msteams|dotnet|w3wp|powershell|pwsh|powershell_ise|mono|qemu.*|v8|"
                       r"onedrive|outlook|winword|excel|searchapp|searchhost|msmpeng|mssense|sensecncproxy|"
                       r"csfalconservice|cbdefense|sentinelagent|elastic-agent|osqueryd|teams\.exe)(\.exe)?$")
WEB_PARENTS = re.compile(r"(?i)^(w3wp|httpd|apache2?|nginx|php-fpm.*|php-cgi|tomcat.*|java|sqlservr|"
                         r"umworkerprocess|msexchange.*|node|lighttpd|caddy|iisexpress)(\.exe)?$")
OFFICE = re.compile(r"(?i)^(winword|excel|powerpnt|outlook|msaccess|mspub|onenote|visio)\.exe$")
SHELLS = re.compile(r"(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|"
                    r"sh|bash|dash|zsh|ksh|python[0-9.]*|perl|nc|ncat|socat|curl|wget|whoami|net|net1|"
                    r"nltest|systeminfo|tasklist|ipconfig)(\.exe)?$")
CRITICAL_WIN = {"lsass.exe": r"c:\windows\system32\lsass.exe", "services.exe": r"c:\windows\system32\services.exe",
                "svchost.exe": r"c:\windows\system32\svchost.exe", "csrss.exe": r"c:\windows\system32\csrss.exe",
                "winlogon.exe": r"c:\windows\system32\winlogon.exe", "smss.exe": r"c:\windows\system32\smss.exe",
                "explorer.exe": r"c:\windows\explorer.exe", "taskhostw.exe": r"c:\windows\system32\taskhostw.exe",
                "spoolsv.exe": r"c:\windows\system32\spoolsv.exe", "wininit.exe": r"c:\windows\system32\wininit.exe"}
TYPO = re.compile(r"(?i)^(scvhost|svch0st|svchosts|svhost|lsas|lssas|lsasss|isass|crss|csrsss|"
                  r"expl0rer|explore|winlogin|services32|smsss|spoolsvc|taskhost32|rundl32|rundll|"
                  r"conhost32|dllhst|svchost32|wininet)\.exe$")


def _dump(ctx, pid, addr, data):
    if not ctx.args.dump_memory or not data:
        return ""
    d = os.path.join(ctx.out_dir, "artifacts", "memory")
    if not os.path.isdir(d):
        os.makedirs(d)
    p = os.path.join(d, "pid%s_0x%x.bin" % (pid, addr))
    with open(p, "wb") as f:
        f.write(data)
    return p


# ------------------------------------------------------------ process tree heuristics (both)
def _tree(ctx, procs):
    by_pid = dict((p["pid"], p) for p in procs)
    rows = []
    counts = {}
    for p in procs:
        name = (p["name"] or "").lower()
        counts[name] = counts.get(name, 0) + 1
        parent = by_pid.get(p["ppid"], {})
        pname = (parent.get("name") or "").lower()
        exe = (p.get("exe") or "").lower()
        cmd = p.get("cmdline") or ""
        reasons, score, mitre = [], 0, []
        if SHELLS.match(name) and WEB_PARENTS.match(pname):
            reasons.append("shell spawned by web/db server %s (webshell)" % pname)
            score, mitre = max(score, 90), mitre + ["T1505.003"]
        if IS_WINDOWS and SHELLS.match(name) and OFFICE.match(pname):
            reasons.append("Office app spawned %s" % name)
            score, mitre = max(score, 80), mitre + ["T1204.002"]
        # a temp path as an argument is normal; the image path is checked separately below
        sc, why = score_cmd(cmd, skip=("runs from temp dir", "detached background process", "base64 decode"))
        if sc:
            reasons += why
            score, mitre = max(score, sc), mitre + ["T1059"]
        if IS_WINDOWS:
            if TYPO.match(name):
                reasons.append("masquerading system process name")
                score, mitre = max(score, 85), mitre + ["T1036.005"]
            if name in CRITICAL_WIN and exe and exe != CRITICAL_WIN[name] and \
                    not (name == "svchost.exe" and exe == r"c:\windows\syswow64\svchost.exe"):
                reasons.append("system binary running from wrong path")
                score, mitre = max(score, 90), mitre + ["T1036.005"]
            if name == "svchost.exe" and pname and pname not in ("services.exe", "msmpeng.exe"):
                reasons.append("svchost with unexpected parent %s" % pname)
                score = max(score, 70)
            if name == "lsass.exe" and pname and pname != "wininit.exe":
                reasons.append("lsass with unexpected parent %s" % pname)
                score = max(score, 85)
            if exe and re.search(r"(?i)\\(windows\\temp|users\\public|perflogs|\$recycle\.bin|appdata\\local\\temp)\\", exe):
                reasons.append("process image in staging folder")
                score, mitre = max(score, 60), mitre + ["T1036"]
        else:
            if exe and re.match(r"^(/tmp|/var/tmp|/dev/shm)/", exe):
                reasons.append("binary running from temp dir")
                score = max(score, 75)
            if exe.startswith("/memfd:") or "memfd:" in exe:
                reasons.append("fileless binary (memfd)")
                score, mitre = max(score, 90), mitre + ["T1620"]
            if p.get("exe_deleted"):
                if re.match(r"^(/tmp|/var/tmp|/dev/shm|/home|/root|/run)", exe):
                    reasons.append("running binary deleted from disk (%s)" % exe)
                    score = max(score, 85)
                else:
                    reasons.append("binary deleted/replaced on disk (often a package upgrade)")
                    score = max(score, 30)
                mitre.append("T1070.004")
            if cmd.startswith("[") and cmd.endswith("]") and p.get("exe"):
                reasons.append("user process masquerading as kernel thread")
                score, mitre = max(score, 95), mitre + ["T1036.004"]
            if p.get("name") and cmd and p.get("exe") and not p.get("exe_deleted"):
                base = os.path.basename(exe)
                if base and name[:15] != base[:15] and not re.match(r"^(python|perl|ruby|java|node|bash|sh|php)", base) \
                        and base not in ("busybox",) and name not in base and base not in name:
                    if re.match(r"^(kworker|kthreadd|ksoftirqd|migration|rcu_|watchdog|systemd|sshd|cron|"
                                r"rsyslogd|dbus|udevd|kswapd|jbd2|ext4)", name):
                        reasons.append("process name '%s' does not match binary %s" % (name, base))
                        score, mitre = max(score, 80), mitre + ["T1036.004"]
        if score:
            rows.append([p["pid"], p["name"], pname, exe, cmd[:300], score, "; ".join(reasons)])
            if score >= 40:
                ctx.finding(MOD, sev(score), "Suspicious process: %s (pid %s)" % (p["name"], p["pid"]),
                            "; ".join(reasons), {"pid": p["pid"], "ppid": p["ppid"], "parent": pname,
                                                 "exe": p.get("exe"), "cmdline": cmd[:800], "user": p.get("user")},
                            sorted(set(mitre)), p.get("exe"))
    if IS_WINDOWS and counts.get("lsass.exe", 0) > 1:
        ctx.finding(MOD, "critical", "Multiple lsass.exe processes",
                    "%d lsass.exe processes running - only one should exist." % counts["lsass.exe"], {}, ["T1036.005"])
    return rows


# ------------------------------------------------------------ Windows memory
def _win_memory(ctx, procs):
    import ctypes
    from ctypes import wintypes as W
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    class MBI(ctypes.Structure):
        _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", W.DWORD), ("PartitionId", W.WORD), ("RegionSize", ctypes.c_size_t),
                    ("State", W.DWORD), ("Protect", W.DWORD), ("Type", W.DWORD)]

    # enable SeDebugPrivilege (best effort)
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        tok = W.HANDLE()
        adv.OpenProcessToken(k32.GetCurrentProcess(), 0x20 | 0x8, ctypes.byref(tok))
        luid = ctypes.c_longlong()
        adv.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid))
        tp = struct.pack("<Iqi", 1, luid.value, 2)
        buf = ctypes.create_string_buffer(tp)
        adv.AdjustTokenPrivileges(tok, False, buf, 0, None, None)
    except Exception:
        pass

    k32.OpenProcess.restype = W.HANDLE
    k32.VirtualQueryEx.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.POINTER(ctypes.c_size_t)]
    psapi.GetMappedFileNameW.argtypes = [W.HANDLE, ctypes.c_void_p, W.LPWSTR, W.DWORD]
    psapi.EnumProcessModules.argtypes = [W.HANDLE, ctypes.POINTER(W.HMODULE), W.DWORD, ctypes.POINTER(W.DWORD)]
    psapi.GetModuleFileNameExW.argtypes = [W.HANDLE, W.HMODULE, W.LPWSTR, W.DWORD]

    EXEC = {0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WCX"}
    MEM_COMMIT, MEM_PRIVATE, MEM_IMAGE, MEM_MAPPED = 0x1000, 0x20000, 0x1000000, 0x40000
    rows = []
    me = os.getpid()

    def rpm(h, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t(0)
        if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
            return buf.raw[:got.value]
        return b""

    def pe_fields(b):
        try:
            if b[:2] != b"MZ":
                return None
            e = struct.unpack_from("<I", b, 0x3C)[0]
            if b[e:e + 4] != b"PE\0\0":
                return None
            opt = e + 24
            return {"entry": struct.unpack_from("<I", b, opt + 16)[0],
                    "size": struct.unpack_from("<I", b, opt + 56)[0],
                    "ts": struct.unpack_from("<I", b, e + 8)[0]}
        except Exception:
            return None

    for pi, p in enumerate(procs):
        pid = p["pid"]
        ctx.progress.update(pi / float(max(1, len(procs))), "process %d of %d" % (pi + 1, len(procs)),
                            "%s (pid %s)" % (p["name"], pid))
        if pid in (0, 4, me):
            continue
        h = k32.OpenProcess(0x0400 | 0x0010, False, pid)  # QUERY_INFORMATION | VM_READ
        if not h:
            continue
        try:
            jit = bool(JIT_PROCS.match(p["name"] or ""))
            addr, mbi = 0, MBI()
            priv_exec = 0
            while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
                base = mbi.BaseAddress or 0
                size = mbi.RegionSize
                prot = mbi.Protect & 0xFF
                if mbi.State == MEM_COMMIT and prot in EXEC and mbi.Type in (MEM_PRIVATE, MEM_MAPPED):
                    priv_exec += 1
                    head = rpm(h, base, min(size, 0x1000))
                    mz = head[:2] == b"MZ" and b"PE\0\0" in head[:0x400]
                    stomped = head[:2] != b"MZ" and b"This program cannot be run in DOS mode" in head
                    score, why = 0, []
                    if mz or stomped:
                        score, why = 90, ["PE image in private memory (reflective DLL / manual map)" if mz
                                          else "PE with erased MZ header in private memory"]
                    elif EXEC[prot] == "RWX" and not jit:
                        score, why = 50, ["private RWX memory (shellcode staging)"]
                    elif not jit and size >= 0x10000 and head[:1] in (b"\xfc", b"\xe8", b"\x4d") and \
                            re.search(rb"\xfc\x48\x83\xe4\xf0|\xfc\xe8\x82\x00\x00\x00|\xfc\xe8\x89\x00", head[:64]):
                        score, why = 90, ["Metasploit/Cobalt Strike shellcode prologue"]
                    if score:
                        dump = _dump(ctx, pid, base, rpm(h, base, min(size, 64 * 1024 * 1024))) if score >= 50 else ""
                        rows.append([pid, p["name"], "0x%x" % base, size, EXEC[prot],
                                     "private" if mbi.Type == MEM_PRIVATE else "mapped", score, "; ".join(why), dump])
                        if score >= 50:
                            ctx.finding(MOD, sev(score), "Injected code in %s (pid %d)" % (p["name"], pid),
                                        "%s at 0x%x size %d prot %s" % ("; ".join(why), base, size, EXEC[prot]),
                                        {"pid": pid, "address": "0x%x" % base, "size": size, "protect": EXEC[prot],
                                         "dump": dump, "head_hex": head[:64].hex()}, ["T1055", "T1620"], p.get("exe"))
                nxt = base + size
                if nxt <= addr or nxt > 0x7FFFFFFFFFFF:
                    break
                addr = nxt
            # hollowing: compare main image header in memory vs on disk
            mods = (W.HMODULE * 1)()
            needed = W.DWORD()
            if psapi.EnumProcessModules(h, mods, ctypes.sizeof(mods), ctypes.byref(needed)) and mods[0]:
                fn = ctypes.create_unicode_buffer(1024)
                psapi.GetModuleFileNameExW(h, mods[0], fn, 1024)
                mem_pe = pe_fields(rpm(h, mods[0], 0x1000))
                disk = b""
                try:
                    with open(fn.value, "rb") as f:
                        disk = f.read(0x1000)
                except Exception:
                    pass
                disk_pe = pe_fields(disk) if disk else None
                if disk_pe and mem_pe is None:
                    ctx.finding(MOD, "high", "Main image header missing in memory: %s (pid %d)" % (p["name"], pid),
                                "In-memory image base has no valid PE header (hollowing / header wipe).",
                                {"pid": pid, "image": fn.value}, ["T1055.012"], fn.value)
                elif disk_pe and mem_pe and (disk_pe["entry"] != mem_pe["entry"] or disk_pe["size"] != mem_pe["size"]):
                    ctx.finding(MOD, "critical", "Process hollowing: %s (pid %d)" % (p["name"], pid),
                                "In-memory PE header differs from file on disk (entry %x vs %x, size %x vs %x)."
                                % (mem_pe["entry"], disk_pe["entry"], mem_pe["size"], disk_pe["size"]),
                                {"pid": pid, "image": fn.value}, ["T1055.012"], fn.value)
        except Exception as e:
            ctx.debug("mem pid %s: %s" % (pid, e))
        finally:
            k32.CloseHandle(h)
    return rows


# ------------------------------------------------------------ Linux memory
def _linux_memory(ctx, procs):
    rows = []
    me = os.getpid()
    for pi, p in enumerate(procs):
        pid = p["pid"]
        ctx.progress.update(0.8 * pi / float(max(1, len(procs))), "process %d of %d" % (pi + 1, len(procs)),
                            "%s (pid %s)" % (p["name"], pid))
        if pid == me:
            continue
        maps = read_text("/proc/%d/maps" % pid, 20 * 1024 * 1024)
        if not maps:
            continue
        jit = bool(JIT_PROCS.match(p["name"] or "")) or bool(re.search(r"(java|node|chrome|electron|qemu)", p.get("exe", "")))
        for ln in maps.splitlines():
            parts = ln.split(None, 5)
            if len(parts) < 5:
                continue
            rng, perms = parts[0], parts[1]
            path = parts[5].strip() if len(parts) > 5 else ""
            if "x" not in perms:
                continue
            start, end = [int(x, 16) for x in rng.split("-")]
            score, why = 0, []
            if path.startswith("/memfd:") or "(deleted)" in path and re.match(r"^/(tmp|dev/shm|var/tmp|home|root|run)", path):
                score, why = 90, ["executable mapping from %s" % path]
            elif "(deleted)" in path and not path.startswith(("/usr", "/lib", "/opt", "/snap", "/var/lib")):
                score, why = 70, ["executable mapping of deleted file %s" % path]
            elif re.match(r"^/(tmp|dev/shm|var/tmp)/", path):
                score, why = 80, ["library/binary mapped from temp dir %s" % path]
            elif path in ("", "[heap]", "[stack]") and "w" in perms and not jit:
                score, why = 55, ["anonymous RWX memory%s" % (" on " + path if path else "")]
            if not score:
                continue
            dump = ""
            if score >= 55 and ctx.args.dump_memory:
                try:
                    with open("/proc/%d/mem" % pid, "rb") as m:
                        m.seek(start)
                        dump = _dump(ctx, pid, start, m.read(min(end - start, 64 * 1024 * 1024)))
                except Exception:
                    pass
            rows.append([pid, p["name"], rng, end - start, perms, path or "anon", score, "; ".join(why), dump])
            if score >= 55:
                ctx.finding(MOD, sev(score), "Suspicious memory in %s (pid %d)" % (p["name"], pid), "; ".join(why),
                            {"pid": pid, "range": rng, "perms": perms, "mapping": path, "dump": dump,
                             "cmdline": p.get("cmdline", "")[:300]}, ["T1055", "T1620"], p.get("exe"))
        env = read_text("/proc/%d/environ" % pid, 1024 * 1024)
        m = re.search(r"(?:^|\x00)LD_PRELOAD=([^\x00]+)", env)
        if m and not re.search(r"(libjemalloc|libtcmalloc|libasan|libfaketime|vglfaker|libgtk3-nocsd|"
                               r"libeatmydata|snoopy|libsnoopy|/usr/lib.*/libmimalloc)", m.group(1)):
            ctx.finding(MOD, "high", "LD_PRELOAD in %s (pid %d)" % (p["name"], pid),
                        "Process runs with LD_PRELOAD=%s (library injection / rootkit)." % m.group(1)[:200],
                        {"pid": pid, "ld_preload": m.group(1)}, ["T1574.006"], p.get("exe"))
            rows.append([pid, p["name"], "", 0, "", "LD_PRELOAD=" + m.group(1)[:200], 70, "LD_PRELOAD", ""])

    # hidden PIDs: stat /proc/<pid> directly vs directory listing
    listed = set(p["pid"] for p in procs)
    try:
        pid_max = int(read_text("/proc/sys/kernel/pid_max").strip() or 32768)
    except Exception:
        pid_max = 32768
    limit = min(pid_max, max(65536, (max(listed) if listed else 0) + 5000))
    hidden = []
    for pid in range(1, limit):
        if pid % 4000 == 0:
            ctx.progress.update(0.8 + 0.2 * pid / float(limit), "hidden process check")
        if pid in listed:
            continue
        try:
            st = read_text("/proc/%d/status" % pid, 4096)
        except Exception:
            st = ""
        if st:
            tgid = re.search(r"Tgid:\s+(\d+)", st)
            if tgid and int(tgid.group(1)) == pid:  # a process, not a thread
                name = (re.search(r"Name:\s+(\S+)", st) or [None, "?"])[1]
                hidden.append([pid, name])
    # re-check against a fresh listing: drops processes that simply started during the scan
    fresh = set(int(x) for x in os.listdir("/proc") if x.isdigit())
    hidden = [h for h in hidden if h[0] not in fresh and os.path.exists("/proc/%d/status" % h[0])]
    for pid, name in hidden:
        ctx.finding(MOD, "critical", "Hidden process pid %d (%s)" % (pid, name),
                    "PID exists in /proc but is hidden from directory listing - userland rootkit (e.g. libprocesshider).",
                    {"pid": pid, "name": name}, ["T1014", "T1564.001"])
    ctx.table(MOD, "Hidden process check", ["pid", "name"], hidden,
              "Brute-forced PIDs 1..%d against /proc listing" % limit)
    return rows


def _yara_memory(ctx, procs):
    if not ctx.args.yara_memory:
        return []
    try:
        import yara
    except Exception:
        ctx.error(MOD, "--yara-memory needs yara-python")
        return []
    sig = ctx.args.signatures
    files = {}
    for root, _, fs in os.walk(os.path.join(sig, "yara")):
        for f in fs:
            if f.endswith((".yar", ".yara")):
                files["n%d" % len(files)] = os.path.join(root, f)
    ext = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
    good = {}
    for k, f in files.items():
        try:
            yara.compile(filepath=f, externals=ext)
            good[k] = f
        except Exception:
            pass
    if not good:
        return []
    rules = yara.compile(filepaths=good, externals=ext)
    ctx.log("  YARA memory scan of %d processes" % len(procs))
    rows = []
    me = os.getpid()
    for pi, p in enumerate(procs):
        ctx.progress.update(1, "YARA memory scan: process %d of %d" % (pi + 1, len(procs)), p["name"])
        if p["pid"] in (0, 4, me):
            continue
        try:
            ms = rules.match(pid=p["pid"], timeout=60)
        except Exception:
            continue
        for m in ms:
            rows.append([p["pid"], p["name"], m.rule, (m.meta or {}).get("description", "")])
            ctx.finding(MOD, "critical" if int((m.meta or {}).get("score", 80) or 80) >= 80 else "high",
                        "YARA in memory: %s in %s (pid %d)" % (m.rule, p["name"], p["pid"]),
                        (m.meta or {}).get("description", ""), {"pid": p["pid"], "rule": m.rule},
                        ["T1055"], p.get("exe"))
    return rows


def run(ctx):
    ctx.log("Memory / injection / process analysis")
    procs = getattr(ctx, "procs", [])
    tree = _tree(ctx, procs)
    ctx.table(MOD, "Suspicious processes", ["pid", "name", "parent", "exe", "cmdline", "score", "reasons"],
              sorted(tree, key=lambda r: -r[5]))
    regions = []
    try:
        if IS_WINDOWS:
            regions = _win_memory(ctx, procs)
        elif IS_LINUX:
            regions = _linux_memory(ctx, procs)
    except Exception:
        import traceback
        ctx.error(MOD, traceback.format_exc())
    ctx.table(MOD, "Suspicious memory regions",
              ["pid", "process", "address", "size", "protect", "type/mapping", "score", "reasons", "dump"],
              sorted(regions, key=lambda r: -r[6]),
              "JIT runtimes (browsers, Java, .NET, Node) are excluded from the RWX check to reduce noise.")
    ym = _yara_memory(ctx, procs)
    if ym:
        ctx.table(MOD, "YARA memory matches", ["pid", "process", "rule", "description"], ym)
    ctx.module_stats[MOD] = {"processes": len(procs), "suspicious_processes": len(tree),
                             "suspicious_regions": len(regions)}
