"""Signature updater + VirusTotal enrichment.

Run on an internet-connected machine, then copy the ./signatures folder to the
offline servers (or run directly if the server has egress / a proxy - urllib
honours HTTPS_PROXY / HTTP_PROXY).

Sources
  yara-forge      YARA Forge curated packages (core | extended | full). Aggregates ~50
                  public repos incl. signature-base, ditekSHen, Elastic, ESET,
                  ReversingLabs, Malpedia... (same set yararules.org mirrors)
  signature-base  Neo23x0 hash / filename / C2 IOCs (LOKI/THOR format)
  threatfox       abuse.ch ThreatFox last N days: hashes, C2 IP:port, domains
                  (free Auth-Key from https://auth.abuse.ch)
  feodo           abuse.ch Feodo Tracker botnet C2 IP blocklist
  repo URLs       any GitHub repo / zip / .yar URL via --extra
"""
import io
import json
import os
import re
import shutil
import ssl
import sys
import time
import zipfile

try:
    from urllib.request import Request, urlopen
    from urllib.error import HTTPError
except ImportError:  # pragma: no cover
    print("Python 3 required")
    sys.exit(1)

from .core import now_iso

UA = {"User-Agent": "Remnant-CA-Updater/1.0"}

YARA_FORGE = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-%s.zip"
SIGBASE = "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip"
SIGBASE_RAW = "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
VT_FILE = "https://www.virustotal.com/api/v3/files/%s"

PRESET_EXTRA = {
    # opt-in extra YARA repos (already mostly inside yara-forge 'full'; listed for direct pulls)
    "elastic": "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.zip",
    "reversinglabs": "https://github.com/reversinglabs/reversinglabs-yara-rules/archive/refs/heads/develop.zip",
    "eset": "https://github.com/eset/malware-ioc/archive/refs/heads/master.zip",
}


def _ctx(insecure):
    if insecure:
        c = ssl.create_default_context()
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        return c
    return None


def fetch(url, data=None, headers=None, timeout=120, insecure=False):
    h = dict(UA)
    h.update(headers or {})
    req = Request(url, data=data, headers=h)
    r = urlopen(req, timeout=timeout, context=_ctx(insecure))
    return r.read()


def _try_compile(path):
    try:
        import yara
    except Exception:
        return "not checked (yara-python not installed)"
    ext = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
    try:
        r = yara.compile(filepath=path, externals=ext)
        return "OK (%d rules)" % sum(1 for _ in r)
    except Exception as e:
        return "COMPILE ERROR: %s" % e


def _count_rules(path):
    try:
        with open(path, "rb") as f:
            return len(re.findall(rb"(?m)^\s*(private\s+|global\s+)*rule\s+\w+", f.read()))
    except Exception:
        return 0


def update(args):
    sig = args.signatures
    ydir = os.path.join(sig, "yara")
    idir = os.path.join(sig, "iocs")
    for d in (ydir, idir):
        if not os.path.isdir(d):
            os.makedirs(d)
    sources = [s.strip().lower() for s in args.sources.split(",") if s.strip()]
    manifest_path = os.path.join(sig, "sources.json")
    try:
        manifest = json.load(open(manifest_path))
    except Exception:
        manifest = {}
    ok = True

    def log(m):
        print("[update] " + m)
        sys.stdout.flush()

    # ---------------------------------------------------------- YARA Forge
    if "yara-forge" in sources:
        rs = args.ruleset
        url = YARA_FORGE % rs
        log("YARA Forge '%s' <- %s" % (rs, url))
        try:
            z = zipfile.ZipFile(io.BytesIO(fetch(url, timeout=300, insecure=args.insecure)))
            for old in os.listdir(ydir):  # one forge package at a time
                if old.startswith("yara-forge-"):
                    os.remove(os.path.join(ydir, old))
            for n in z.namelist():
                if n.endswith(".yar"):
                    out = os.path.join(ydir, "yara-forge-%s.yar" % rs)
                    with open(out, "wb") as f:
                        f.write(z.read(n))
                    status = _try_compile(out)
                    log("  %d rules -> %s  [%s]" % (_count_rules(out), out, status))
                    manifest["yara-forge"] = {"ruleset": rs, "updated": now_iso(), "file": out,
                                              "rules": _count_rules(out), "compile": status}
        except Exception as e:
            ok = False
            log("  FAILED: %s" % e)

    # ---------------------------------------------------------- signature-base
    if "signature-base" in sources:
        log("Signature-Base IOCs <- %s" % SIGBASE_RAW)
        counts = {}
        try:
            for base in ("hash-iocs.txt", "filename-iocs.txt", "c2-iocs.txt"):
                data = fetch(SIGBASE_RAW + base, timeout=300, insecure=args.insecure)
                with open(os.path.join(idir, "sigbase-" + base), "wb") as f:
                    f.write(data)
                counts[base] = sum(1 for l in data.splitlines() if l.strip() and not l.startswith(b"#"))
            if args.sigbase_yara:
                z = zipfile.ZipFile(io.BytesIO(fetch(SIGBASE, timeout=300, insecure=args.insecure)))
                sbdir = os.path.join(ydir, "signature-base")
                if not os.path.isdir(sbdir):
                    os.makedirs(sbdir)
                for n in z.namelist():
                    if "/yara/" in n and n.endswith(".yar"):
                        with open(os.path.join(sbdir, os.path.basename(n)), "wb") as f:
                            f.write(z.read(n))
                        counts["yara_files"] = counts.get("yara_files", 0) + 1
            log("  %s" % counts)
            manifest["signature-base"] = {"updated": now_iso(), "counts": counts}
        except Exception as e:
            ok = False
            log("  FAILED: %s" % e)

    # ---------------------------------------------------------- ThreatFox
    if "threatfox" in sources:
        key = args.abusech_key or os.environ.get("ABUSECH_KEY", "")
        if not key:
            log("ThreatFox skipped: needs a free abuse.ch Auth-Key (--abusech-key or ABUSECH_KEY env). "
                "Get one at https://auth.abuse.ch/")
        else:
            log("ThreatFox last %d days" % args.days)
            try:
                body = json.dumps({"query": "get_iocs", "days": min(7, args.days)}).encode()
                res = json.loads(fetch(THREATFOX_API, data=body, insecure=args.insecure,
                                       headers={"Auth-Key": key, "Content-Type": "application/json"}))
                rows = res.get("data") or []
                if not isinstance(rows, list):
                    raise Exception("API said: %s" % res.get("query_status"))
                hashes, c2 = [], []
                for r in rows:
                    ioc, t = r.get("ioc", ""), r.get("ioc_type", "")
                    desc = "ThreatFox %s %s" % (r.get("malware_printable", ""), r.get("threat_type", ""))
                    desc = desc.replace(";", ",").strip()
                    if t in ("md5_hash", "sha256_hash", "sha1_hash"):
                        hashes.append("%s;%s" % (ioc.lower(), desc))
                    elif t == "ip:port":
                        c2.append("%s;%s (port %s)" % (ioc.rsplit(":", 1)[0], desc, ioc.rsplit(":", 1)[-1]))
                    elif t == "domain":
                        c2.append("%s;%s" % (ioc.lower(), desc))
                    elif t == "url":
                        m = re.match(r"^[a-z]+://([^/:]+)", ioc, re.I)
                        if m:
                            c2.append("%s;%s (url)" % (m.group(1).lower(), desc))
                hdr = "# ThreatFox export via Remnant updater %s\n" % now_iso()
                with open(os.path.join(idir, "threatfox-hash-iocs.txt"), "w") as f:
                    f.write(hdr + "\n".join(sorted(set(hashes))) + "\n")
                with open(os.path.join(idir, "threatfox-c2-iocs.txt"), "w") as f:
                    f.write(hdr + "\n".join(sorted(set(c2))) + "\n")
                log("  %d hashes, %d C2 indicators" % (len(set(hashes)), len(set(c2))))
                manifest["threatfox"] = {"updated": now_iso(), "days": args.days,
                                         "hashes": len(set(hashes)), "c2": len(set(c2))}
            except Exception as e:
                ok = False
                log("  FAILED: %s" % e)

    # ---------------------------------------------------------- Feodo
    if "feodo" in sources:
        log("Feodo Tracker C2 IP blocklist")
        try:
            txt = fetch(FEODO, insecure=args.insecure).decode("utf-8", "replace")
            ips = [l.strip() for l in txt.splitlines() if l.strip() and not l.startswith("#")]
            with open(os.path.join(idir, "feodo-c2-iocs.txt"), "w") as f:
                f.write("# Feodo Tracker %s\n" % now_iso())
                f.write("\n".join("%s;Feodo Tracker botnet C2" % i for i in ips) + "\n")
            log("  %d IPs" % len(ips))
            manifest["feodo"] = {"updated": now_iso(), "ips": len(ips)}
        except Exception as e:
            ok = False
            log("  FAILED: %s" % e)

    # ---------------------------------------------------------- extra repos / URLs
    for extra in (args.extra or []):
        url = PRESET_EXTRA.get(extra.lower(), extra)
        name = re.sub(r"[^a-zA-Z0-9]+", "-", extra if extra in PRESET_EXTRA else
                      url.split("github.com/")[-1].split("/archive")[0])[:60].strip("-")
        if "github.com" in url and "/archive/" not in url and not url.endswith((".zip", ".yar", ".yara")):
            url = url.rstrip("/") + "/archive/HEAD.zip"
        log("Extra source '%s' <- %s" % (name, url))
        try:
            data = fetch(url, timeout=300, insecure=args.insecure)
            outdir = os.path.join(ydir, "extra-" + name)
            if os.path.isdir(outdir):
                shutil.rmtree(outdir)
            os.makedirs(outdir)
            n = 0
            if url.endswith((".yar", ".yara")):
                with open(os.path.join(outdir, os.path.basename(url)), "wb") as f:
                    f.write(data)
                n = 1
            else:
                z = zipfile.ZipFile(io.BytesIO(data))
                for zn in z.namelist():
                    if zn.lower().endswith((".yar", ".yara")) and "/test" not in zn.lower():
                        flat = zn.replace("/", "_")[-150:]
                        with open(os.path.join(outdir, flat), "wb") as f:
                            f.write(z.read(zn))
                        n += 1
            log("  %d YARA files -> %s (bad files are skipped at scan time)" % (n, outdir))
            manifest["extra-" + name] = {"url": url, "updated": now_iso(), "files": n}
        except Exception as e:
            ok = False
            log("  FAILED: %s" % e)

    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=1)
    log("manifest -> %s" % manifest_path)
    return 0 if ok else 2


# ---------------------------------------------------------------- VirusTotal
def vt_enrich(args):
    """Look up SHA256 of every file finding in a results.json on VirusTotal (free API key).

    VirusTotal's free API does not let you download YARA rules (Livehunt/Retrohunt are
    premium), but it is ideal to confirm hits: free tier = 4 lookups/min, 500/day.
    """
    key = args.vt_key or os.environ.get("VT_API_KEY", "")
    if not key:
        print("VirusTotal key needed: --vt-key or VT_API_KEY env (free at virustotal.com)")
        return 1
    case = args.case
    rpath = os.path.join(case, "results.json") if os.path.isdir(case) else case
    data = json.load(open(rpath))
    targets = {}
    for f in data.get("findings", []):
        sha = (f.get("evidence") or {}).get("sha256")
        if sha:
            targets.setdefault(sha, []).append(f)
    print("[vt] %d unique hashes to look up (free tier: ~15s between requests)" % len(targets))
    rows = []
    for i, (sha, fs) in enumerate(targets.items()):
        if i:
            time.sleep(args.vt_delay)
        try:
            j = json.loads(fetch(VT_FILE % sha, headers={"x-apikey": key}, insecure=args.insecure))
            a = j["data"]["attributes"]
            st = a.get("last_analysis_stats", {})
            mal = st.get("malicious", 0)
            label = (a.get("popular_threat_classification") or {}).get("suggested_threat_label", "")
            vt = {"malicious": mal, "suspicious": st.get("suspicious", 0),
                  "undetected": st.get("undetected", 0), "label": label,
                  "names": a.get("names", [])[:5],
                  "link": "https://www.virustotal.com/gui/file/" + sha}
        except HTTPError as e:
            vt = {"malicious": None, "label": "not found on VT" if e.code == 404 else "HTTP %s" % e.code,
                  "link": "https://www.virustotal.com/gui/file/" + sha}
        except Exception as e:
            vt = {"malicious": None, "label": "error: %s" % e}
        print("[vt] %s %s/%s %s" % (sha[:16], vt.get("malicious"), "?", vt.get("label")))
        for f in fs:
            f["evidence"]["virustotal"] = vt
            if vt.get("malicious") and vt["malicious"] >= 5 and f["severity"] not in ("critical",):
                f["severity"] = "critical"
                f["description"] += " | VirusTotal: %d engines malicious (%s)" % (vt["malicious"], vt["label"])
        rows.append([fs[0].get("path", ""), sha, vt.get("malicious"), vt.get("label"), vt.get("link", "")])
    data.setdefault("tables", {}).setdefault("ioc", []).append(
        {"name": "VirusTotal enrichment", "columns": ["path", "sha256", "malicious", "label", "link"],
         "rows": rows, "note": "Looked up %s" % now_iso()})
    json.dump(data, open(rpath, "w"), indent=1, default=str)
    from .report import write_report
    write_report(data, os.path.dirname(os.path.abspath(rpath)))
    print("[vt] results.json and report.html updated")
    return 0
