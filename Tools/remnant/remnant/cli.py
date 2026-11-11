"""Remnant command line."""
import argparse
import json
import os
import socket
import sys
import time

from . import core
from .core import Context, hash_file
from .report import write_report

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# As a built executable, the signatures folder sits next to the exe so it can be updated on its own.
BASE = os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else HERE
DEFAULT_SIG = os.path.join(BASE, "signatures")
MODULES = ["ioc", "eventlogs", "persistence", "memory"]
LABELS = {"system": "System inventory", "ioc": "IOC and YARA scan", "eventlogs": "Event logs",
          "persistence": "Persistence", "memory": "Memory and injection", "network": "Network inspection"}
WEIGHTS = {"system": 3, "ioc": 55, "eventlogs": 17, "persistence": 8, "memory": 15, "network": 3, "report": 2}

# What each scan mode sets. Every mode includes network inspection and YARA on process memory.
MODES = {
    "quick": {"depth": 6, "max_size": 20, "days": 7, "max_events": 5000, "yara_memory": True, "network": True},
    "full": {"depth": 16, "max_size": 30, "days": 30, "max_events": 20000, "yara_memory": True, "network": True},
    "deep": {"depth": 64, "max_size": 100, "days": 36500, "max_events": 200000, "yara_memory": True, "network": True},
}
MODE_HELP = [
    ("quick", "critical locations only, last 7 days of events. Minutes."),
    ("full", "all local drives, last 30 days of events. Can take an hour or more."),
    ("deep", "all local drives, larger files, all event history since the server was\n"
             "              installed. Can take many hours."),
]

COMMANDS = [
    ("scan", "check this host and write a case folder with report.html"),
    ("update", "download the latest public YARA rules and IOC feeds"),
    ("vt <case>", "check flagged file hashes on VirusTotal"),
    ("report <case>", "rebuild report.html from results.json"),
    ("velo-push <case>", "send a case folder to a Velociraptor server"),
    ("fleet <folder>", "combine many hosts' case folders: attack path, patient zero, scope"),
]


def banner():
    print("")
    print("  Remnant %s  by %s" % (core.VERSION, core.AUTHOR))
    print("  Compromise assessment for Windows and Unix servers. Checks a host for")
    print("  leftovers of an intrusion: IOC and YARA matches, suspicious events,")
    print("  persistence, and injected or hidden code. Writes an offline HTML report.")
    print("")
    print("  Developed by  %s  (%s)" % (core.AUTHOR, core.PROFILE_URL))
    if core.REPO_URL:
        print("  Project       %s" % core.REPO_URL)
    print("")
    print("  Commands      python remnant.py <command>   (add -h for options)")
    for c, d in COMMANDS:
        print("    %-17s %s" % (c, d))
    print("")


def _ask(prompt, default):
    """Ask on a terminal; return the default when there is nobody to answer."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return default
    try:
        a = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("")
        return default
    return a or default


def _signature_rows(sig_dir):
    rows = []
    try:
        m = json.load(open(os.path.join(sig_dir, "sources.json")))
        for k, v in sorted(m.items()):
            rows.append([k, json.dumps(v)])
    except Exception:
        rows.append(["built-in", "No downloaded signatures. Run 'remnant.py update' on a connected machine."])
    return rows


def _find_unfinished(args):
    """Newest case folder for this host whose scan did not finish, or None."""
    host = socket.gethostname()
    cands = []
    if args.no_subdir:
        cands = [args.out]
    elif os.path.isdir(args.out):
        cands = [os.path.join(args.out, d) for d in sorted(os.listdir(args.out), reverse=True)
                 if d.startswith(host + "_")]
    for d in cands:
        try:
            with open(os.path.join(d, "state.json")) as f:
                st = json.load(f)
            if st.get("status") in ("running", "interrupted") and st.get("hostname") == host:
                return d, st
        except Exception:
            continue
    return None, None


def _choose_mode(args):
    if args.mode:
        return
    if args.full:
        args.mode = "full"
        return
    if args.paths:
        args.mode = "quick"
        return
    print("  Choose a scan mode (all modes include network inspection and YARA on process memory)")
    for i, (m, d) in enumerate(MODE_HELP, 1):
        print("    %d  %-6s %s" % (i, m, d))
    a = _ask("  Mode [1]: ", "1")
    args.mode = {"1": "quick", "2": "full", "3": "deep", "quick": "quick", "full": "full", "deep": "deep"}.get(a, "quick")
    print("")


def _apply_mode(args):
    for k, v in MODES[args.mode].items():
        if getattr(args, k, None) in (None, False):
            setattr(args, k, v)


def cmd_scan(args):
    banner()
    resume_state = None
    out = None
    if not args.fresh:
        d, st = _find_unfinished(args)
        if d:
            print("  An unfinished scan was found")
            print("    Folder   %s" % os.path.abspath(d))
            print("    Started  %s, mode %s" % (st.get("started", "?"), (st.get("args") or {}).get("mode", "?")))
            print("    Stopped  at %s%% during %s" % (st.get("percent", 0), st.get("stage") or "start-up"))
            if args.resume:
                a = "r"
            else:
                print("    R  resume from where it stopped")
                print("    S  start again from the beginning")
                a = _ask("  Choice [R]: ", "r" if sys.stdin.isatty() else "s")
                if not sys.stdin.isatty():
                    print("  No terminal to ask on: starting again. Pass --resume to continue the unfinished scan.")
            print("")
            if a.startswith("r"):
                resume_state, out = st, d

    if resume_state:
        saved = resume_state.get("args") or {}
        for k, v in saved.items():
            if k not in ("out", "no_subdir", "resume", "fresh", "cmd"):
                setattr(args, k, v)
    else:
        _choose_mode(args)
        _apply_mode(args)
        if args.mode == "deep":
            print("  WARNING: deep mode reads every local drive and every event log back to installation.")
            print("  It can take many hours and will load disk and CPU.")
            print("  Run it in a maintenance window on busy servers.")
            if not args.yes and _ask("  Continue with deep mode? [y/N]: ", "y" if not sys.stdin.isatty() else "n") not in ("y", "yes"):
                print("  Cancelled. Use --mode quick or --mode full instead.")
                return 1
            print("")
        name = "%s_%s" % (socket.gethostname(), time.strftime("%Y%m%d-%H%M%S"))
        out = args.out if args.no_subdir else os.path.join(args.out, name)
    if not os.path.isdir(out):
        os.makedirs(out)

    ctx = Context(out, args)
    ctx.saved_args = dict((k, v) for k, v in vars(args).items()
                          if isinstance(v, (str, int, float, bool, list, type(None))))
    if resume_state:
        ctx.restore(resume_state)
    wanted = [m.strip() for m in args.modules.split(",") if m.strip()]
    order = ["system"] + [m for m in MODULES if m in wanted] + (["network"] if args.network else [])

    print("  This scan%s" % ("  (resumed)" if resume_state else ""))
    print("  Host     %s (%s)" % (ctx.host["hostname"], ctx.host["platform"]))
    print("  Installed %s" % ctx.host["installed"])
    print("  Rights   %s" % ("admin/root" if ctx.host["is_admin"] else
                               "NOT admin/root: memory, log and persistence checks will be partial"))
    print("  Mode     %s" % args.mode)
    print("  Checks   %s" % ", ".join(LABELS[m] for m in order if m != "system"))
    if ctx.done_modules:
        print("  Already done  %s" % ", ".join(LABELS[m] for m in ctx.done_modules))
    print("  Output   %s" % os.path.abspath(out))
    print("  Press Ctrl+C to stop. You can resume later, and a report is written from what was found.")
    print("")

    from .modules import sysinfo, ioc, eventlogs, persistence, memory, network
    mods = {"system": sysinfo, "ioc": ioc, "eventlogs": eventlogs, "persistence": persistence,
            "memory": memory, "network": network}
    total_w = float(sum(WEIGHTS[l] for l in order) + WEIGHTS["report"])
    pos = 0.0
    interrupted = False
    t0 = time.time()
    if not resume_state:
        ctx.save_state()
    for label in order:
        hi = pos + 100.0 * WEIGHTS[label] / total_w
        if label in ctx.done_modules:
            pos = hi
            continue
        ctx.progress.stage(LABELS[label], pos, hi)
        try:
            mods[label].run(ctx)
        except KeyboardInterrupt:
            interrupted = True
            ctx.log("Stopped by Ctrl+C during %s. Writing a report from what was found so far." % LABELS[label])
            ctx.error(label, "Scan stopped by the user during this check; results are incomplete.")
            break
        except Exception:
            import traceback
            ctx.error(label, traceback.format_exc())
            ctx.log("  %s failed, continuing (see Run details in the report)" % LABELS[label])
        pos = hi
        ctx.done_modules.append(label)
        ctx.progress.update(1)
        ctx.save_state(ioc=None)
    if interrupted:
        ctx.mark_state("interrupted")
    ctx.progress.stage("Writing report", pos if interrupted else 100.0 - 100.0 * WEIGHTS["report"] / total_w, 100.0)
    data = ctx.to_dict()
    data["interrupted"] = interrupted
    data["signatures"] = _signature_rows(args.signatures)
    with open(os.path.join(out, "findings.jsonl"), "w") as f:  # one event per line, ready for Splunk
        for fd in ctx.findings:
            row = dict(fd, host=ctx.host["hostname"], scan_started=ctx.started, tool="remnant")
            f.write(json.dumps(row, default=str) + "\n")
    if not interrupted:
        try:
            os.remove(ctx.state_path())  # finished: nothing left to resume
        except OSError:
            pass
    arts = []
    for root, _, files in os.walk(out):
        for fn in sorted(files):
            if fn in ("state.json", "state.json.tmp"):
                continue
            p = os.path.join(root, fn)
            arts.append([os.path.relpath(p, out), os.path.getsize(p), (hash_file(p) or {}).get("sha256", "")])
    data["artifacts"] = arts
    with open(os.path.join(out, "results.json"), "w") as f:
        json.dump(data, f, indent=1, default=str)
    rep = write_report(data, out)
    ctx.progress.update(1, force=True)
    ctx.progress.done()
    v = data["summary"]
    c = v["counts"]
    el = int(time.time() - t0)
    print("")
    print("  " + "=" * 66)
    print("  %s%s" % (v["verdict"], "  (scan stopped early, incomplete)" if interrupted else ""))
    print("  " + "=" * 66)
    print("  Findings   " + "   ".join("%s %d" % (s, c[s]) for s in core.SEVERITIES))
    top = [f for f in ctx.findings if f["severity"] in ("critical", "high")][:8]
    if top:
        print("  Look at first")
        for f in top:
            line = "    [%s] %s" % (f["severity"], f["title"])
            print(line[:110].encode("ascii", "replace").decode("ascii"))
    if ctx.errors:
        print("  %d check(s) could not run fully; see Run details in the report." % len(ctx.errors))
    print("  Time       %02d:%02d%s" % (el // 60, el % 60, " (this session)" if resume_state else ""))
    print("  Report     %s" % os.path.abspath(rep))
    if interrupted:
        print("  To continue this scan, run the same command again and choose resume (or add --resume).")
    print("")
    return 20 if c["critical"] else 10 if c["high"] else 0


def cmd_report(args):
    rpath = os.path.join(args.case, "results.json")
    print("Report: %s" % write_report(json.load(open(rpath)), args.case))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="remnant", description="Remnant compromise assessment for Windows and Unix")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan this host and write a case folder with report.html",
                       formatter_class=argparse.RawTextHelpFormatter)
    s.add_argument("--mode", choices=["quick", "full", "deep"],
                   help="\n".join("%-6s %s" % (m, d) for m, d in MODE_HELP) + "\nAsked at start if not given.")
    s.add_argument("--yes", action="store_true", help="do not ask to confirm deep mode")
    s.add_argument("--resume", action="store_true", help="continue an unfinished scan without asking")
    s.add_argument("--fresh", action="store_true", help="ignore any unfinished scan and start again")
    s.add_argument("--out", default="cases", help="output folder (default ./cases)")
    s.add_argument("--no-subdir", action="store_true", help="write straight into --out")
    s.add_argument("--modules", default=",".join(MODULES), help="comma list: " + ",".join(MODULES))
    s.add_argument("--signatures", default=DEFAULT_SIG)
    s.add_argument("--paths", nargs="*", help="scan only these folders for IOC/YARA")
    s.add_argument("--full", action="store_true", help="same as --mode full")
    s.add_argument("--network", action="store_true", help="network inspection (on in every mode)")
    s.add_argument("--depth", type=int, help="max folder depth")
    s.add_argument("--max-size", type=int, help="max file size to hash/YARA, MB")
    s.add_argument("--days", type=int, help="event log look-back, days")
    s.add_argument("--max-events", type=int, help="max events read per Windows log")
    s.add_argument("--recent-days", type=int, default=30, help="autostart entries changed within N days score higher")
    s.add_argument("--hayabusa", help="path to a Hayabusa binary to add Sigma detections (Windows)")
    s.add_argument("--yara-memory", action="store_true", help="YARA on process memory (on in every mode)")
    s.add_argument("--dump-memory", action="store_true", help="save suspicious memory regions into the case folder")
    s.add_argument("-v", "--verbose", action="store_true")

    u = sub.add_parser("update", help="download the latest public YARA rules and IOC feeds")
    u.add_argument("--signatures", default=DEFAULT_SIG)
    u.add_argument("--sources", default="yara-forge,signature-base,feodo,threatfox")
    u.add_argument("--ruleset", default="core", choices=["core", "extended", "full"], help="YARA Forge package")
    u.add_argument("--sigbase-yara", action="store_true", help="also take signature-base YARA files (already in YARA Forge)")
    u.add_argument("--abusech-key", help="free abuse.ch Auth-Key for ThreatFox (or ABUSECH_KEY env)")
    u.add_argument("--days", type=int, default=7, help="ThreatFox look-back (max 7)")
    u.add_argument("--extra", nargs="*", help="extra YARA sources: elastic, reversinglabs, eset, or any GitHub/zip/.yar URL")
    u.add_argument("--insecure", action="store_true", help="skip TLS verification (inspecting proxy)")

    v = sub.add_parser("vt", help="check hashes of flagged files on VirusTotal and refresh the report")
    v.add_argument("case", help="case folder")
    v.add_argument("--vt-key", help="VirusTotal API key (or VT_API_KEY env)")
    v.add_argument("--vt-delay", type=float, default=15.5, help="seconds between lookups (free tier: 4/min)")
    v.add_argument("--insecure", action="store_true")

    r = sub.add_parser("report", help="rebuild report.html from results.json")
    r.add_argument("case")

    vp = sub.add_parser("velo-push", help="send a case folder to a Velociraptor server")
    vp.add_argument("case", help="case folder on this host")
    vp.add_argument("--api-config", required=True, help="Velociraptor api.config.yaml")
    vp.add_argument("--velociraptor-bin", default="velociraptor", help="path to the velociraptor binary")
    vp.add_argument("--client-id", help="client id (default: looked up by this hostname)")
    vp.add_argument("--hostname", help="hostname to look up (default: this host)")
    vp.add_argument("--org", help="org id, for multi-tenant servers")
    vp.add_argument("--wait", type=int, default=120, help="seconds to wait for the upload to finish")

    fl = sub.add_parser("fleet", aliases=["correlate"],
                        help="combine the case folders of many hosts into one attack-path view")
    fl.add_argument("cases", help="folder that holds the case folders of all hosts (searched recursively)")
    fl.add_argument("--out", help="where to write fleet.html and fleet.json (default <folder>/_fleet)")

    args = p.parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "update":
        from .updater import update
        return update(args)
    if args.cmd == "vt":
        from .updater import vt_enrich
        return vt_enrich(args)
    if args.cmd == "report":
        return cmd_report(args)
    if args.cmd in ("fleet", "correlate"):
        from .fleet import run as fleet_run
        return fleet_run(args)
    if args.cmd == "velo-push":
        from .velo import push
        return push(args)
    banner()
    return 1
