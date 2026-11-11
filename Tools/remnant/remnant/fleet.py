"""Fleet view: combine the case folders of many hosts into one picture.

Reads every results.json under a folder, links hosts through the remote-access
evidence each scan recorded (who logged on from where, and where this host
connected to), and works out:

  - which hosts look like part of the same compromise
  - the most likely first host (patient zero) and the order of movement
  - the kill chain stages seen on each host
  - indicators shared between hosts
  - machines that appear in the evidence but were never assessed (scope to expand)

Everything here is inference from evidence. It ranks and explains; it does not prove.
"""
import io
import json
import os
import re

from .core import VERSION, AUTHOR, now_iso

TACTICS = ["Initial access", "Execution", "Persistence", "Privilege escalation", "Defense evasion",
           "Credential access", "Lateral movement", "Collection", "Command and control", "Impact"]
TECH_TACTIC = [
    (r"^T1190|^T1078|^T1133", "Initial access"),
    (r"^T1059|^T1204|^T1569|^T1047", "Execution"),
    (r"^T1053|^T1543|^T1547|^T1546|^T1037|^T1136|^T1098|^T1505|^T1574|^T1197", "Persistence"),
    (r"^T1548|^T1068", "Privilege escalation"),
    (r"^T1055|^T1620|^T1036|^T1070|^T1562|^T1112|^T1014|^T1564|^T1218", "Defense evasion"),
    (r"^T1003|^T1558|^T1110|^T1556|^T1552", "Credential access"),
    (r"^T1021|^T1550|^T1570", "Lateral movement"),
    (r"^T1074|^T1005|^T1560", "Collection"),
    (r"^T1071|^T1571|^T1090|^T1105|^T1572", "Command and control"),
    (r"^T1565|^T1486|^T1490", "Impact"),
]
TECH_TACTIC = [(re.compile(a), b) for a, b in TECH_TACTIC]


def tactic_of(tech):
    for rx, t in TECH_TACTIC:
        if rx.search(tech or ""):
            return t
    return None


def _is_ip(s):
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", s or "")) or (":" in (s or "") and re.match(r"^[0-9a-f:.%]+$", s or "", re.I))


def _is_public(ip):
    try:
        import ipaddress
        a = ipaddress.ip_address(ip.split("%")[0])
        if any(a in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")):
            return True  # documentation ranges: not internal
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                    or a.is_unspecified or a.is_reserved)
    except Exception:
        return False


def _event_time(f):
    """When the thing a finding describes happened (not when the scan saw it), or ''."""
    ev = f.get("evidence") or {}
    for k in ("time", "timestamp", "mtime", "modified", "start"):
        v = ev.get(k)
        if isinstance(v, str) and re.match(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d", v):
            return v[:19].replace(" ", "T")
    return ""


def _short(name):
    return (name or "").split(".")[0].lower()


def load_cases(root):
    """Newest finished case per host found under root."""
    hosts = {}
    for dirpath, dirs, files in os.walk(root):
        if "results.json" not in files:
            continue
        try:
            with io.open(os.path.join(dirpath, "results.json"), encoding="utf-8") as f:
                d = json.load(f)
            name = d["host"]["hostname"]
        except Exception:
            continue
        cur = hosts.get(_short(name))
        if not cur or d.get("started", "") > cur["data"].get("started", ""):
            hosts[_short(name)] = {"data": d, "dir": dirpath}
    return hosts


def build(root, out_dir):
    cases = load_cases(root)
    nodes, by_ip = {}, {}
    for key, c in cases.items():
        d = c["data"]
        counts = d["summary"]["counts"]
        status = "suspected" if counts["critical"] else "suspicious" if counts["high"] else "clear"
        fs = d.get("findings", [])
        strong = [f for f in fs if f["severity"] in ("critical", "high")]
        times = sorted(t for t in (_event_time(f) for f in strong) if t)
        stages = {}
        for f in fs:
            if f["severity"] in ("low", "info"):
                continue
            for m in f.get("mitre") or []:
                t = tactic_of(m)
                if t:
                    stages.setdefault(t, set()).add(m)
        rep = os.path.join(c["dir"], "report.html")
        nodes[key] = {
            "id": key, "label": d["host"]["hostname"], "kind": "assessed", "status": status,
            "os": d["host"].get("os", ""), "ips": d["host"].get("ips") or [], "counts": counts,
            "verdict": d["summary"]["verdict"], "scanned": d.get("started", ""), "mode": d.get("mode", ""),
            "incomplete": bool(d.get("interrupted")),
            "first_activity": times[0] if times else "",
            "stages": dict((k, sorted(v)) for k, v in stages.items()),
            "top": [{"severity": f["severity"], "title": f["title"], "path": f.get("path", ""),
                     "time": _event_time(f), "module": f["module"]} for f in
                    sorted(strong, key=lambda f: (f["severity"] != "critical", _event_time(f) or "9"))[:12]],
            "report": os.path.relpath(rep, out_dir).replace(os.sep, "/") if os.path.exists(rep) else "",
        }
        for ip in nodes[key]["ips"]:
            by_ip[ip.lower()] = key

    def resolve(peer):
        p = (peer or "").lower()
        if p in by_ip:
            return by_ip[p]
        if not _is_ip(p) and _short(p) in nodes:
            return _short(p)
        return None

    def node_for(peer):
        k = resolve(peer)
        if k:
            return k
        pid = "x:" + peer.lower()
        if pid not in nodes:
            ext = _is_ip(peer) and _is_public(peer)
            nodes[pid] = {"id": pid, "label": peer, "kind": "external" if ext else "unassessed",
                          "status": "unknown", "ips": [peer] if _is_ip(peer) else [], "stages": {}, "top": []}
        return pid

    # ---- edges from each host's inbound / outbound evidence -------------
    edges = {}
    for key, c in cases.items():
        lat = c["data"].get("lateral") or {}
        for direction in ("inbound", "outbound"):
            for r in lat.get(direction) or []:
                other = node_for(r["peer"])
                if other == key:
                    continue
                src, dst = (other, key) if direction == "inbound" else (key, other)
                method = re.sub(r"\s*\(.*\)$", "", r.get("method", ""))
                ek = (src, dst, method, (r.get("account") or "").lower())
                e = edges.get(ek)
                if not e:
                    e = edges[ek] = {"src": src, "dst": dst, "method": method, "account": r.get("account", ""),
                                     "first": "", "last": "", "count": 0, "seen_on": []}
                e["count"] += r.get("count", 1)
                if r.get("first") and (not e["first"] or r["first"] < e["first"]):
                    e["first"] = r["first"]
                if r.get("last") and r["last"] > e["last"]:
                    e["last"] = r["last"]
                where = "%s (%s log)" % (nodes[key]["label"], direction)
                if where not in e["seen_on"]:
                    e["seen_on"].append(where)
    edges = list(edges.values())

    hot = [k for k, n in nodes.items() if n["kind"] == "assessed" and n["status"] in ("suspected", "suspicious")]

    # merge "same link, account unknown on one side" into one edge
    merged = {}
    for e in edges:
        k = (e["src"], e["dst"], e["method"])
        tgt = None
        for m in merged.get(k, []):
            if not m["account"] or not e["account"] or m["account"].lower() == e["account"].lower():
                tgt = m
                break
        if not tgt:
            merged.setdefault(k, []).append(e)
            continue
        tgt["account"] = tgt["account"] or e["account"]
        tgt["count"] += e["count"]
        if e["first"] and (not tgt["first"] or e["first"] < tgt["first"]):
            tgt["first"] = e["first"]
        if e["last"] > tgt["last"]:
            tgt["last"] = e["last"]
        tgt["seen_on"] = sorted(set(tgt["seen_on"] + e["seen_on"]))
    edges = [e for v in merged.values() for e in v]

    # ---- strong indicators shared between hosts (also used to group hosts) --
    strong_shared = {}
    for key, c in cases.items():
        for f in c["data"].get("findings", []):
            if f["severity"] in ("low", "info"):
                continue
            ev = f.get("evidence") or {}
            for kind, val in (("hash", ev.get("sha256") if f["module"] == "ioc" else None),
                              ("cmd", re.sub(r"\s+", " ", ev["command"])[:200] if f["module"] == "persistence" and ev.get("command") else None)):
                if val:
                    strong_shared.setdefault((kind, val), set()).add(key)

    # ---- group suspected hosts into separate intrusions --------------------
    parent = dict((k, k) for k in hot)

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for e in edges:
        if e["src"] in parent and e["dst"] in parent:
            parent[find(e["src"])] = find(e["dst"])
    for hosts_ in strong_shared.values():
        hs = [h for h in hosts_ if h in parent]
        for h in hs[1:]:
            parent[find(h)] = find(hs[0])
    groups = {}
    for k in hot:
        groups.setdefault(find(k), []).append(k)

    def weight(g):
        return (len(g), sum(nodes[k]["counts"]["critical"] for k in g), sum(nodes[k]["counts"]["high"] for k in g))
    groups = sorted(groups.values(), key=weight, reverse=True)

    def exposure(k):
        """Evidence that this host was entered from outside the assessed set."""
        why = []
        d = cases[k]["data"]
        for f in d.get("findings", []):
            if f["severity"] in ("critical", "high") and set(f.get("mitre") or []) & set(["T1190", "T1505.003"]):
                why.append("web-facing foothold: " + f["title"])
                break
        for f in d.get("findings", []):
            if "followed by successful" in f["title"]:
                why.append(f["title"])
                break
        for e in edges:
            if e["dst"] == k and nodes[e["src"]]["kind"] == "external":
                why.append("%s from public address %s" % (e["method"], nodes[e["src"]]["label"]))
                break
        return why

    exposed = dict((k, exposure(k)) for k in hot)
    for k in hot:
        if exposed[k]:
            nodes[k]["stages"].setdefault("Initial access", [])

    def origin_of(g):
        reasons, conf = [], "low"
        timed = sorted([k for k in g if nodes[k]["first_activity"]], key=lambda k: nodes[k]["first_activity"])
        if not timed:
            cand = [k for k in g if exposed[k]] or g
            o = sorted(cand, key=lambda k: (-nodes[k]["counts"]["critical"], -nodes[k]["counts"]["high"]))[0]
            reasons.append("No finding in this group carries a usable time, so order cannot be established. Chosen by strongest findings%s."
                           % (" and entry from outside" if exposed[o] else ""))
            return o, reasons, conf
        o = timed[0]
        for k in timed[1:]:  # an exposed host active the same day beats an internal one
            if exposed[k] and not exposed[o] and nodes[k]["first_activity"][:10] == nodes[o]["first_activity"][:10]:
                o = k
                break
        reasons.append("%s suspicious activity among the linked hosts (%s UTC)." % (
            "Earliest" if o == timed[0] else "Same-day", nodes[o]["first_activity"].replace("T", " ")))
        if exposed[o]:
            reasons += ["Entry from outside: %s." % w for w in exposed[o][:2]]
            conf = "medium"
        earlier_in = [e for e in edges if e["dst"] == o and e["src"] in g and e["first"]
                      and e["first"] <= nodes[o]["first_activity"]]
        if earlier_in:
            conf = "low"
            reasons.append("Caution: another suspected host connected to it before this activity, so the true origin may be earlier.")
        elif conf == "medium" and len(timed) == len(g) and len(g) > 1:
            conf = "high"
        if len(g) == 1:
            reasons.append("No link to any other assessed host was found, so this looks like separate activity.")
        return o, reasons, conf

    # ---- attack path inside each group -------------------------------------
    depth, path, origins, unlinked = {}, [], [], []
    for gi, g in enumerate(groups):
        o, reasons, conf = origin_of(g)
        origins.append({"id": o, "host": nodes[o]["label"], "confidence": conf, "reasons": reasons,
                        "hosts": [nodes[k]["label"] for k in g], "group": gi + 1})
        depth[o] = 0
        nodes[o]["origin"] = True
        remaining = sorted([k for k in g if k != o], key=lambda k: nodes[k]["first_activity"] or "9")
        progress = True
        while remaining and progress:
            progress = False
            for k in list(remaining):
                act = nodes[k]["first_activity"]
                cands = [e for e in edges if e["dst"] == k and e["src"] in depth and e["src"] in g]
                if not cands:
                    continue

                def rank(e):
                    t = e["first"] or ""
                    before = 1 if (t and act and t[:13] <= act[:13]) else 0
                    untimed = 1 if not (t and act) else 0
                    return (before, untimed, t if before else "", 1 if e["account"] else 0, e["count"])
                best = sorted(cands, key=rank, reverse=True)[0]
                t = best["first"]
                best["path"] = True
                best["fit"] = ("the logon comes just before the first suspicious activity on the destination" if (t and act and t[:13] <= act[:13])
                               else "times are missing, so the link rests on the connection alone" if not (t and act)
                               else "the logon is recorded after the first suspicious activity, so the order is uncertain")
                depth[k] = depth[best["src"]] + 1
                path.append(best)
                remaining.remove(k)
                progress = True
        for k in remaining:  # in the group through a shared indicator only
            depth[k] = -1
            unlinked.append(k)
    path.sort(key=lambda e: (e["first"] or "9"))
    for i, e in enumerate(path, 1):
        e["step"] = i
    for e in edges:
        e.setdefault("path", False)
        e.setdefault("step", 0)
        e.setdefault("fit", "")
    main = origins[0] if origins else None
    pz = main["id"] if main else None
    pz_reasons = main["reasons"] if main else []
    pz_conf = main["confidence"] if main else ""
    group_of = {}
    for gi, g in enumerate(groups):
        for k in g:
            group_of[k] = gi + 1
    for k, n in nodes.items():
        n["depth"] = depth.get(k, -1)
        n["patient_zero"] = (k == pz)
        n["origin"] = bool(n.get("origin"))
        n["group"] = group_of.get(k, 0)
        n["standalone"] = bool(k in group_of and len(groups[group_of[k] - 1]) == 1)
        if n["kind"] == "assessed" and any(e["path"] and e["src"] == k for e in edges):
            n["stages"].setdefault("Lateral movement", [])

    # ---- scope to expand ---------------------------------------------------
    scope = {}
    for e in edges:
        for a, b, verb in ((e["src"], e["dst"], "connected to"), (e["dst"], e["src"], "was reached from")):
            if nodes[a]["kind"] == "unassessed" and b in hot:
                s = scope.setdefault(a, {"host": nodes[a]["label"], "reasons": [], "priority": 0})
                frm = "%s %s it" % (nodes[b]["label"], "connected to" if verb == "was reached from" else "was reached from")
                s["reasons"].append("%s over %s%s%s" % (frm, e["method"], (" as " + e["account"]) if e["account"] else "",
                                                       (", first " + e["first"].replace("T", " ") + " UTC") if e["first"] else ""))
                act = nodes[b]["first_activity"]
                outward_after = verb == "was reached from" and (not e["last"] or not act or e["last"] >= act)
                s["priority"] = max(s["priority"], 2 if outward_after else 1)
    scope = sorted(scope.values(), key=lambda s: (-s["priority"], s["host"]))
    for s in scope:
        s["priority"] = "high" if s["priority"] == 2 else "medium"
        s["reasons"] = s["reasons"][:6]
    external = sorted(set(nodes[e["src"]]["label"] for e in edges if nodes[e["src"]]["kind"] == "external" and e["dst"] in hot))

    # ---- shared indicators ---------------------------------------------------
    shared = {}

    def share(kind, value, host, detail=""):
        if not value:
            return
        s = shared.setdefault((kind, value), {"kind": kind, "value": value, "hosts": set(), "detail": detail})
        s["hosts"].add(host)

    for key, c in cases.items():
        label = nodes[key]["label"]
        for f in c["data"].get("findings", []):
            if f["severity"] in ("low", "info"):
                continue
            ev = f.get("evidence") or {}
            if f["module"] == "ioc":
                share("file hash (SHA-256)", ev.get("sha256"), label, os.path.basename(f.get("path", "")))
                if f.get("path"):
                    share("file name", re.split(r"[\\/]", f["path"])[-1].lower(), label)
                for m in ev.get("matches") or []:
                    y = re.match(r"YARA (\S+)", m)
                    if y:
                        share("YARA rule", y.group(1), label)
            if re.search(r"known C2", f["title"], re.I):
                share("C2 indicator", ev.get("indicator") or ev.get("remote") or f["title"].split()[-1], label)
            if f["module"] == "persistence" and ev.get("command"):
                share("persistence command", re.sub(r"\s+", " ", ev["command"])[:200], label, ev.get("mechanism", ""))
    for e in path:
        if e["account"]:
            for h in (e["src"], e["dst"]):
                if nodes[h]["kind"] == "assessed":
                    share("account used to move between hosts", e["account"].lower(), nodes[h]["label"])
    shared = sorted(({"kind": s["kind"], "value": s["value"], "detail": s["detail"], "hosts": sorted(s["hosts"])}
                     for s in shared.values() if len(s["hosts"]) > 1),
                    key=lambda s: (-len(s["hosts"]), s["kind"]))

    # ---- story -------------------------------------------------------------
    story = []

    def did(k, n=3):
        t = nodes[k]["top"][:n]
        return "; ".join("%s (%s)" % (x["title"], x["severity"]) for x in t)

    assessed = [n for n in nodes.values() if n["kind"] == "assessed"]
    if not hot:
        story.append({"title": "No host shows strong indicators",
                      "text": "%d host(s) were assessed and none has a high or critical finding. That does not prove they are clean: "
                              "an intruder using valid accounts and built-in tools may leave nothing these checks look for." % len(assessed)})
    else:
        multi = [o for o in origins if len(o["hosts"]) > 1]
        solo = [o for o in origins if len(o["hosts"]) == 1]
        if len(origins) > 1:
            story.append({"title": "%d separate sets of activity" % len(origins),
                          "text": "The suspected hosts fall into %d group(s) linked by logons or shared files, plus %d host(s) with no link to the others. "
                                  "Unlinked hosts may be unrelated incidents, or the linking evidence may be missing." % (len(multi), len(solo))})
        for o in multi or origins[:1]:
            story.append({"title": "Where it most likely started: %s" % o["host"], "host": o["id"],
                          "text": "%s Confidence: %s. On this host: %s." % (" ".join(o["reasons"]), o["confidence"], did(o["id"]) or "see its report")})
            g = set(k for k in hot if group_of[k] == o["group"])
            for e in [e for e in path if e["dst"] in g]:
                s_, d_ = nodes[e["src"]], nodes[e["dst"]]
                when = (" at %s UTC" % e["first"].replace("T", " ")) if e["first"] else ""
                story.append({"title": "Step %d: %s to %s" % (e["step"], s_["label"], d_["label"]), "host": e["dst"],
                              "text": "%s reached %s over %s%s%s, recorded %d time(s); %s. On %s: %s." % (
                                  s_["label"], d_["label"], e["method"], (" as " + e["account"]) if e["account"] else "", when,
                                  e["count"], e["fit"], d_["label"], did(e["dst"]) or "see its report")})
        for k in unlinked:
            story.append({"title": "Same tools, no recorded logon: %s" % nodes[k]["label"], "host": k,
                          "text": "%s shares a file or persistence command with the hosts above, but no logon from them was recorded. "
                                  "It belongs to the same intrusion; how it was reached is unknown. Findings: %s." % (nodes[k]["label"], did(k, 2))})
        for o in (solo if multi else solo[1:]):
            story.append({"title": "Separate activity: %s" % o["host"], "host": o["id"],
                          "text": "%s has strong findings (%s) but no recorded connection to or from another suspected host and no shared files. "
                                  "Treat it as its own case unless new evidence links it." % (o["host"], did(o["id"], 2) or "see its report")})
        if scope:
            story.append({"title": "Where to look next",
                          "text": "%d machine(s) appear in the remote-access evidence of suspected hosts but were not assessed: %s. "
                                  "Scan them next; see Scope to expand." % (len(scope), ", ".join(x["host"] for x in scope[:8]))})
        if external:
            story.append({"title": "Outside addresses involved",
                          "text": "Suspected hosts were reached from public address(es): %s. Block them and search perimeter logs for the same sources."
                                  % ", ".join(external[:10])})

    data = {
        "tool": "Remnant fleet view", "version": VERSION, "author": AUTHOR, "generated": now_iso(),
        "source": os.path.abspath(root),
        "summary": {"assessed": len(assessed), "suspected": len([n for n in assessed if n["status"] == "suspected"]),
                    "suspicious": len([n for n in assessed if n["status"] == "suspicious"]),
                    "clear": len([n for n in assessed if n["status"] == "clear"]),
                    "unassessed": len([n for n in nodes.values() if n["kind"] == "unassessed"]),
                    "external": len([n for n in nodes.values() if n["kind"] == "external"]),
                    "path_steps": len(path)},
        "patient_zero": {"host": nodes[pz]["label"] if pz else "", "id": pz or "", "confidence": pz_conf if pz else "",
                         "reasons": pz_reasons},
        "tactics": TACTICS, "nodes": list(nodes.values()), "edges": edges, "story": story,
        "scope": scope, "external": external, "shared": shared,
        "unlinked": [nodes[k]["label"] for k in unlinked],
        "origins": origins,
    }
    return data


def write(data, out_dir):
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir)
    with open(os.path.join(out_dir, "fleet.json"), "w") as f:
        json.dump(data, f, indent=1, default=str)
    tpl = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fleet_template.html")
    with io.open(tpl, encoding="utf-8") as f:
        html = f.read()
    blob = json.dumps(data, default=str).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    out = os.path.join(out_dir, "fleet.html")
    with io.open(out, "w", encoding="utf-8") as f:
        f.write(html.replace("/*__DATA__*/", blob))
    return out


def run(args):
    root = args.cases
    if not os.path.isdir(root):
        print("  Folder not found: %s" % root)
        return 1
    out_dir = args.out or os.path.join(root, "_fleet")
    data = build(root, os.path.abspath(out_dir))
    s = data["summary"]
    if not s["assessed"]:
        print("  No case folders with results.json were found under %s." % os.path.abspath(root))
        print("  Scan the hosts first, then copy or point their case folders here.")
        return 1
    rep = write(data, out_dir)
    print("")
    print("  Remnant %s  fleet view" % VERSION)
    print("  Hosts assessed   %d  (suspected %d, suspicious %d, no strong indicators %d)"
          % (s["assessed"], s["suspected"], s["suspicious"], s["clear"]))
    if data["patient_zero"]["host"]:
        print("  Likely origin    %s  (confidence %s)" % (data["patient_zero"]["host"], data["patient_zero"]["confidence"]))
    for e in sorted([e for e in data["edges"] if e["path"]], key=lambda e: e["step"]):
        lab = dict((n["id"], n["label"]) for n in data["nodes"])
        print("    step %d  %s -> %s  %s%s  %s" % (e["step"], lab[e["src"]], lab[e["dst"]], e["method"],
                                                  (" as " + e["account"]) if e["account"] else "",
                                                  e["first"].replace("T", " ") if e["first"] else "time unknown"))
    solo = [o["host"] for o in data["origins"] if len(o["hosts"]) == 1 and o["id"] != data["patient_zero"]["id"]]
    if solo:
        print("  Separate activity  %s" % ", ".join(solo))
    if data["scope"]:
        print("  Scan next        %s" % ", ".join(x["host"] for x in data["scope"][:10]))
    print("  Report           %s" % os.path.abspath(rep))
    print("")
    return 0
