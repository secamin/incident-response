"""IOC + YARA scanning of the file system, plus C2 matching against live connections.

Signature folder layout is compatible with Neo23x0/signature-base, so you can
drop that repo in place of ./signatures:

  signatures/iocs/hash-iocs.txt      <md5|sha1|sha256>;<description>
  signatures/iocs/filename-iocs.txt  <regex>;<score 0-100>
  signatures/iocs/c2-iocs.txt        <ip|domain>;<description>
  signatures/yara/*.yar|*.yara       YARA rules (needs yara-python or yara binary)
"""
import glob
import os
import re
import stat
import time

from ..core import IS_WINDOWS, run_cmd, hash_file, file_meta, read_text

MOD = "ioc"

# ------------------------------------------------------------- scan scope
# Quick mode: only the places intruders most often stage tools, drop webshells or persist.
WIN_QUICK = [r"C:\Windows\Temp", r"C:\Users\Public", r"C:\Users\*\AppData\Local\Temp",
             r"C:\Users\*\AppData\Roaming", r"C:\Users\*\Downloads", r"C:\Users\*\Desktop",
             r"C:\ProgramData", r"C:\PerfLogs",
             r"C:\inetpub", r"C:\Windows\Tasks", r"C:\Windows\System32\Tasks",
             r"C:\Windows\debug", r"C:\$Recycle.Bin",
             r"C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy",
             r"C:\Program Files\Microsoft\Exchange Server\V15\ClientAccess"]
UNIX_QUICK = ["/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/var/www", "/srv", "/usr/share/nginx",
              "/root", "/home", "/etc/cron*", "/var/spool/cron", "/etc/systemd/system", "/etc/init.d",
              "/etc/profile.d", "/usr/local/bin", "/usr/local/sbin", "/opt"]
UNIX_EXCLUDE = ("/proc", "/sys", "/dev/pts", "/run/user", "/snap", "/var/lib/docker/overlay2",
                "/var/lib/containerd")

SCAN_EXT_SKIP = set(".iso .vhd .vhdx .vmdk .ova .mp4 .mkv .avi .mov .mp3 .wav .jpg .jpeg "
                    ".png .gif .bmp .ico .woff .woff2 .ttf".split())

# Built-in high-value filename IOCs (merged with signature files)
BUILTIN_FILENAME_IOCS = [
    (r"(?i)[\\/](mimikatz|mimilib|mimidrv|kiwi|pypykatz|lazagne|sharpdump|safetykatz)[^\\/]*$", 90),
    (r"(?i)[\\/](procdump|procdump64|nanodump|dumpert|outflank-dumpert)\.exe$", 70),
    (r"(?i)[\\/](psexe(c|svc)|paexec|remcom|csexec)[^\\/]*\.exe$", 60),
    (r"(?i)[\\/](rubeus|kerberoast|sharphound|bloodhound|seatbelt|sharpup|certify|whisker)[^\\/]*\.(exe|ps1|zip)$", 90),
    (r"(?i)[\\/](chisel|ligolo|frpc|frps|ngrok|plink|revsocks|gost|iox|npc)(\.exe)?$", 75),
    (r"(?i)[\\/](cobaltstrike|beacon|artifact|sliver|havoc|brc4|badger)[^\\/]*\.(exe|dll|bin)$", 85),
    (r"(?i)[\\/](nc|nc64|ncat|netcat|socat)\.exe$", 65),
    (r"(?i)[\\/](lsass|ntds|sam|system|security)\.(dmp|dump|bak|save|hiv)$", 90),
    (r"(?i)[\\/]ntds\.dit$", 50),
    (r"(?i)[\\/](invoke-mimikatz|invoke-kerberoast|powerup|powerview|invoke-obfuscation)[^\\/]*\.ps1$", 85),
    (r"(?i)[\\/](linpeas|linenum|les|pspy|pspy64|unix-privesc-check|lse)(\.sh)?$", 75),
    (r"(?i)[\\/](winpeas|winpeasany|winpeasx64|jaws-enum|privesccheck)[^\\/]*$", 75),
    (r"(?i)[\\/](xmrig|xmr-stak|kinsing|kdevtmpfsi|minerd|cpuminer)[^\\/]*$", 85),
    (r"(?i)[\\/](wso|c99|r57|b374k|alfa|weevely|chopper|godzilla|behinder)[^\\/]*\.(php|aspx?|jsp|jspx)$", 85),
    (r"(?i)^/(tmp|var/tmp|dev/shm)/\.[^/]+/", 40),  # hidden dirs in temp
    (r"(?i)[\\/]\.\.\.[\\/]?", 50),                  # '...' directory trick
]

WEB_EXT = (".php", ".php5", ".phtml", ".asp", ".aspx", ".ashx", ".asmx", ".jsp", ".jspx",
           ".cfm", ".shtml")
EXE_MAGIC = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

# Fallback content heuristics used when YARA is not available (web shells mostly)
FALLBACK_CONTENT = [
    (re.compile(rb"(?i)eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\("), "PHP eval of decoded payload", 80),
    (re.compile(rb"(?i)(assert|eval|system|passthru|shell_exec|exec|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)"), "PHP exec from request input", 90),
    (re.compile(rb"(?i)preg_replace\s*\(\s*['\"].{1,20}/e['\"]"), "PHP preg_replace /e code execution", 70),
    (re.compile(rb"(?i)Request\.(Form|QueryString|Item)\s*\[.{1,40}\].{0,40}(Eval|Execute)\s*\("), "ASP eval from request", 85),
    (re.compile(rb"(?i)eval\s*\(\s*Request(\.Item)?\s*\["), "ASPX China Chopper style", 90),
    (re.compile(rb"(?i)System\.Diagnostics\.Process.{0,200}Request\.(Form|QueryString)"), "ASPX process exec from request", 80),
    (re.compile(rb"(?i)Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter"), "JSP exec from request", 90),
    (re.compile(rb"(?i)(bash|sh)\s+-i\s+>&\s*/dev/tcp/"), "Bash reverse shell", 85),
    (re.compile(rb"(?i)socket\.socket.{0,200}subprocess.{0,100}(/bin/sh|/bin/bash|cmd\.exe)"), "Python reverse shell", 80),
    (re.compile(rb"(?i)New-Object\s+System\.Net\.Sockets\.TCPClient.{0,300}(Invoke-Expression|iex)"), "PowerShell reverse shell", 85),
    (re.compile(rb"(?i)sekurlsa::|lsadump::|kerberos::golden"), "Mimikatz command strings", 90),
]


def _score_to_sev(score):
    return "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low"


class Signatures(object):
    def __init__(self, ctx, sig_dir):
        self.hashes = {}
        self.filenames = []
        self.c2 = {}
        self.yara_rules = None
        self.yara_bin = None
        self.yara_files = []
        self._load(ctx, sig_dir)

    def add_filename(self, rx, score, src, fp=None):
        try:
            c = re.compile(rx)
            f = re.compile(fp) if fp else None
        except Exception:
            return
        self.filenames.append((c, score, src, f, rx))

    def _build_chunks(self):
        """Combine plain regexes into big alternations (fast pre-filter)."""
        self.chunks, self.solo = [], []
        plain = [x for x in self.filenames if not x[4].startswith("(?")]
        self.solo = [x for x in self.filenames if x[4].startswith("(?")]
        for i in range(0, len(plain), 300):
            grp = plain[i:i + 300]
            try:
                big = re.compile("|".join("(?:%s)" % x[4] for x in grp))
                self.chunks.append((big, grp))
            except Exception:
                self.solo.extend(grp)

    def match_filename(self, path):
        cands = list(self.solo)
        for big, grp in self.chunks:
            if big.search(path):
                cands.extend(grp)
        best = None
        for c, sc, src, fp, raw in cands:
            if c.search(path) and not (fp and fp.search(path)):
                if not best or sc > best[1]:
                    best = (raw, sc, src)
        return best

    def _lines(self, path):
        for ln in read_text(path, 200 * 1024 * 1024).splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                yield ln

    def _load(self, ctx, sig_dir):
        ioc_dir = os.path.join(sig_dir, "iocs")
        if os.path.isdir(ioc_dir):
            for fn in sorted(os.listdir(ioc_dir)):
                p = os.path.join(ioc_dir, fn)
                low = fn.lower()
                if "hash" in low:
                    for ln in self._lines(p):
                        h, _, d = ln.partition(";")
                        h = h.strip().lower()
                        if re.match(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$", h):
                            self.hashes[h] = d.strip() or fn
                elif "filename" in low:
                    for ln in self._lines(p):
                        parts = ln.split(";")
                        rx = parts[0]
                        try:
                            sc = int(parts[1]) if len(parts) > 1 and parts[1].strip() else 60
                        except ValueError:
                            rx, sc = ln, 60
                        fp = parts[2] if len(parts) > 2 and parts[2].strip() else None
                        self.add_filename(rx, sc, fn, fp)
                elif "c2" in low:
                    for ln in self._lines(p):
                        v, _, d = ln.partition(";")
                        self.c2[v.strip().lower()] = d.strip() or fn
        for rx, sc in BUILTIN_FILENAME_IOCS:
            self.add_filename(rx, sc, "builtin")
        self._build_chunks()

        ydir = os.path.join(sig_dir, "yara")
        if os.path.isdir(ydir):
            for root, _, files in os.walk(ydir):
                for fn in files:
                    if fn.lower().endswith((".yar", ".yara")):
                        self.yara_files.append(os.path.join(root, fn))
        self._compile_yara(ctx)
        ctx.log("  signatures: %d hashes, %d filename regex, %d C2, %d YARA files (%s)"
                % (len(self.hashes), len(self.filenames), len(self.c2), len(self.yara_files),
                   "yara-python" if self.yara_rules else ("yara binary" if self.yara_bin else
                                                          "YARA engine not found - using built-in content heuristics")))

    def _compile_yara(self, ctx):
        if not self.yara_files:
            return
        try:
            import yara
        except Exception:
            yara = None
        if yara:
            ext = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
            good = {}
            for i, f in enumerate(self.yara_files):
                try:  # compile individually so one bad rule file doesn't kill the set
                    yara.compile(filepath=f, externals=ext)
                    good["n%d" % i] = f
                except Exception as e:
                    ctx.error(MOD, "YARA compile skipped %s: %s" % (os.path.basename(f), e))
            if good:
                self.yara_rules = yara.compile(filepaths=good, externals=ext)
            return
        for cand in ("yara", "yara64.exe", "yara32.exe", "yara.exe"):
            rc, out = run_cmd([cand, "--version"], timeout=10)
            if rc == 0:
                self.yara_bin = cand
                return

    def yara_match(self, path):
        if self.yara_rules:
            try:
                base = os.path.basename(path)
                ext = os.path.splitext(base)[1].lstrip(".").lower()
                ms = self.yara_rules.match(path, timeout=30, externals={
                    "filename": base, "filepath": path, "extension": ext,
                    "filetype": ext.upper(), "owner": ""})
                return [(m.rule, (m.meta or {}).get("score"), (m.meta or {}).get("description", ""))
                        for m in ms]
            except Exception:
                return []
        return []

    def yara_bin_scan(self, ctx, root):
        """Bulk scan with yara CLI when yara-python is not importable."""
        res = []
        for rf in self.yara_files:
            rc, out = run_cmd([self.yara_bin, "-r", "-w", "-m", rf, root], timeout=3600)
            for ln in out.splitlines():
                m = re.match(r"^(\S+)\s+\[(.*?)\]\s+(.+)$", ln)
                if m:
                    res.append((m.group(3), m.group(1), m.group(2)))
        return res


def _walk(roots, max_depth, exclude):
    exclude = [os.path.normcase(e) for e in exclude]
    for root in roots:
        if not os.path.exists(root):
            continue
        base_depth = root.rstrip("\\/").count(os.sep)
        for dirpath, dirs, files in os.walk(root, topdown=True, onerror=lambda e: None):
            dirs.sort()  # stable order, so an interrupted scan can resume at the same place
            files.sort()
            dp = os.path.normcase(dirpath)
            if any(dp == e or dp.startswith(e + os.sep) for e in exclude):
                dirs[:] = []
                continue
            if dirpath.count(os.sep) - base_depth >= max_depth:
                dirs[:] = []
            for fn in files:
                yield os.path.join(dirpath, fn)


def _head(path, n=4096):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except Exception:
        return b""


def _content(path, n=2 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except Exception:
        return b""


def run(ctx):
    args = ctx.args
    sig_dir = args.signatures
    ctx.log("IOC / YARA scan (signatures: %s)" % sig_dir)
    sigs = Signatures(ctx, sig_dir)

    if args.paths:
        roots = args.paths
    elif args.mode in ("full", "deep"):
        if IS_WINDOWS:
            roots = ["%s:\\" % d for d in "CDEFGH" if os.path.exists("%s:\\" % d)]
        else:
            roots = ["/"]
    else:
        roots = []
        for pat in (WIN_QUICK if IS_WINDOWS else UNIX_QUICK):
            roots += sorted(glob.glob(pat)) if "*" in pat else [pat]
        if IS_WINDOWS:
            roots = roots + [os.path.expandvars(r"%SystemRoot%\System32\inetsrv")]
    # never scan Remnant's own rules, code or output: signatures match themselves
    own = [os.path.abspath(sig_dir), os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
           os.path.abspath(ctx.out_dir)]
    exclude = tuple(own) + (() if IS_WINDOWS else UNIX_EXCLUDE)
    max_size = args.max_size * 1024 * 1024
    t0 = time.time()
    scanned = hits = 0
    hit_rows = []
    susp_exec_dirs = re.compile(
        r"(?i)^(/tmp|/var/tmp|/dev/shm)/|\\(windows\\temp|users\\public|perflogs|\$recycle\.bin|"
        r"programdata\\[^\\]+$|appdata\\local\\temp)\\|\\programdata\\[^\\]+\.(exe|dll)$")

    total = 0
    for _ in _walk(roots, args.depth, exclude):
        total += 1
        if total % 2000 == 0:
            ctx.progress.update(0, "counting files: {:,}".format(total))
    total = max(total, 1)
    seen = 0
    skip = 0
    if ctx.resume_ioc:
        skip = int(ctx.resume_ioc.get("seen", 0))
        scanned, hits = ctx.resume_ioc.get("scanned", 0), ctx.resume_ioc.get("hits", 0)
        hit_rows = ctx.resume_ioc.get("hit_rows", [])
        ctx.log("  resuming file scan after {:,} of {:,} files".format(skip, total))
        ctx.resume_ioc = None
    last_save = time.time()
    for path in _walk(roots, args.depth, exclude):
        seen += 1
        if seen <= skip:
            continue
        if seen % 25 == 0:
            ctx.progress.update(seen / float(total), "{:,} of {:,} files".format(seen, total), path)
            if time.time() - last_save >= 5:
                last_save = time.time()
                ctx.save_state(ioc={"seen": seen - 1, "scanned": scanned, "hits": hits, "hit_rows": hit_rows})
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                continue
        except Exception:
            continue
        scanned += 1
        low = path.lower()
        ext = os.path.splitext(low)[1]
        reasons = []

        # 1. filename IOCs (full path regex)
        fm = sigs.match_filename(path)
        if fm:
            reasons.append(("filename", fm[1], "filename IOC (%s): %s" % (fm[2], fm[0][:80])))

        if st.st_size > max_size or ext in SCAN_EXT_SKIP:
            if reasons:
                pass
            else:
                continue

        head = _head(path, 64)
        is_exe = head.startswith(EXE_MAGIC)

        # 2. executables / scripts dropped in staging dirs
        if is_exe and susp_exec_dirs.search(path):
            reasons.append(("location", 45, "executable binary in staging/temp location"))

        # 3. hash IOCs
        if sigs.hashes and st.st_size <= max_size:
            h = hash_file(path, max_size)
            if h:
                for k in ("md5", "sha1", "sha256"):
                    if h[k] in sigs.hashes:
                        reasons.append(("hash", 100, "hash IOC: %s" % sigs.hashes[h[k]]))
                        break

        # 4. YARA (python) or fallback content heuristics
        if st.st_size <= max_size:
            if sigs.yara_rules:
                for rule, score, desc in sigs.yara_match(path):
                    try:
                        sc = int(score) if score is not None else 75
                    except Exception:
                        sc = 75
                    reasons.append(("yara", sc, "YARA %s %s" % (rule, ("- " + desc) if desc else "")))
            elif not sigs.yara_bin and (ext in WEB_EXT or ext in (".ps1", ".sh", ".py", ".pl", ".vbs", ".js", ".bat", ".cmd") or is_exe):
                data = _content(path)
                for rx, title, sc in FALLBACK_CONTENT:
                    if rx.search(data):
                        reasons.append(("content", sc, title))

        if not reasons:
            continue
        hits += 1
        top = max(r[1] for r in reasons)
        meta = file_meta(path)
        h = hash_file(path) or {}
        ev = dict(meta, **h)
        ev["matches"] = [r[2] for r in reasons]
        title = reasons[0][2] if len(reasons) == 1 else "%d IOC matches" % len(reasons)
        kinds = set(r[0] for r in reasons)
        mitre = []
        if ext in WEB_EXT:
            mitre.append("T1505.003")
        if "location" in kinds:
            mitre.append("T1074.001")
        ctx.finding(MOD, _score_to_sev(top), "Suspicious file: " + os.path.basename(path),
                    "; ".join(r[2] for r in reasons), ev, mitre, path)
        hit_rows.append([path, top, ", ".join(sorted(kinds)), "; ".join(r[2] for r in reasons)[:300],
                         meta.get("mtime", ""), h.get("sha256", "")])

    # YARA via CLI (bulk), when python module missing
    if sigs.yara_bin:
        ctx.log("  running yara CLI over scan roots")
        ctx.progress.update(1, "yara CLI pass (no file count available)")
        for root in roots:
            if os.path.exists(root):
                for path, rule, meta in sigs.yara_bin_scan(ctx, root):
                    ctx.finding(MOD, "high", "YARA %s: %s" % (rule, os.path.basename(path)),
                                meta, file_meta(path), [], path)
                    hit_rows.append([path, 75, "yara", rule, "", ""])

    # 5. C2 IOCs vs live connections and DNS cache / hosts file
    c2_rows = []
    if sigs.c2:
        for c in getattr(ctx, "conns", []):
            for ip in (c["remote"], c["local"]):
                if ip.lower() in sigs.c2:
                    ctx.finding(MOD, "critical", "Connection to known C2 " + ip,
                                sigs.c2[ip.lower()], c, ["T1071"])
                    c2_rows.append([ip, c["rport"], c["process"], c["pid"], sigs.c2[ip.lower()]])
        dns_text = ""
        if IS_WINDOWS:
            rc, dns_text = run_cmd(["ipconfig", "/displaydns"], timeout=60)
            dns_text += read_text(r"C:\Windows\System32\drivers\etc\hosts")
        else:
            dns_text = read_text("/etc/hosts") + read_text("/etc/resolv.conf")
        low_dns = dns_text.lower()
        for ind, desc in sigs.c2.items():
            if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ind) and len(ind) > 4 and ind in low_dns:
                ctx.finding(MOD, "high", "Known C2 domain in DNS cache / hosts: " + ind, desc,
                            {"indicator": ind}, ["T1071.004"])
                c2_rows.append([ind, "", "dns-cache/hosts", "", desc])

    dur = round(time.time() - t0, 1)
    ctx.table("ioc", "File IOC / YARA hits",
              ["path", "score", "type", "matches", "modified", "sha256"], hit_rows,
              "Scanned %d files under %d roots in %ss" % (scanned, len(roots), dur))
    ctx.table("ioc", "C2 indicator hits", ["indicator", "port", "process", "pid", "description"], c2_rows)
    ctx.table("ioc", "Scan scope", ["root"], [[r] for r in roots if os.path.exists(r)])
    ctx.module_stats[MOD] = {"files_scanned": scanned, "hits": hits, "seconds": dur,
                             "yara_engine": "python" if sigs.yara_rules else ("cli" if sigs.yara_bin else "none")}
