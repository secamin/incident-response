"""Network inspection (deep mode): listeners, connections to public addresses,
hosts file, DNS cache, and Windows port forwarding / firewall state."""
import re

from ..core import IS_WINDOWS, run_cmd, read_text

MOD = "system"
ATTACK_PORTS = set([1337, 4444, 4445, 5555, 6666, 6667, 7777, 8888, 9001, 9999, 12345, 31337, 54321])
STAGING = re.compile(r"(?i)^(/tmp|/var/tmp|/dev/shm)/|\\(windows\\temp|users\\public|perflogs|"
                     r"appdata\\local\\temp|\$recycle\.bin)\\|\(deleted\)|memfd:")
LOLBIN = re.compile(r"(?i)^(powershell|pwsh|cmd|rundll32|regsvr32|mshta|certutil|bitsadmin|wscript|cscript|"
                    r"msbuild|installutil|regasm|regsvcs|msiexec|wmic|curl|wget|nc|ncat|socat)(\.exe)?$")
SEC_DOMAINS = re.compile(r"(?i)(microsoft|windowsupdate|defender|symantec|kaspersky|mcafee|sophos|"
                         r"crowdstrike|sentinelone|trendmicro|eset|bitdefender|virustotal|malwarebytes|paloalto)")


def _is_public(ip):
    try:
        import ipaddress
        a = ipaddress.ip_address(ip.split("%")[0])
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                    or a.is_unspecified or a.is_reserved)
    except Exception:
        return False


def run(ctx):
    ctx.log("Network inspection")
    conns = getattr(ctx, "conns", [])
    exe = dict((p["pid"], p.get("exe") or "") for p in getattr(ctx, "procs", []))

    ctx.progress.update(0.1, "listening ports")
    listeners = []
    for c in conns:
        udp_bound = c["proto"].startswith("udp") and c["remote"] in ("0.0.0.0", "::", "*", "")
        if c["state"] in ("LISTEN", "LISTENING") or udp_bound:
            e = exe.get(c["pid"], "")
            listeners.append([c["proto"], c["local"], c["lport"], c["pid"], c["process"], e])
            if STAGING.search(e):
                ctx.finding(MOD, "high", "Listener run from a staging location: port %s" % c["lport"],
                            "%s (pid %s) listens on %s:%s and its binary is %s."
                            % (c["process"], c["pid"], c["local"], c["lport"], e), c, ["T1571"], e)
            elif c["lport"] in ATTACK_PORTS and c["proto"].startswith("tcp"):
                ctx.finding(MOD, "medium", "Listener on a port often used by attack tools: %s" % c["lport"],
                            "%s (pid %s) listens on %s:%s. Confirm this service is expected."
                            % (c["process"], c["pid"], c["local"], c["lport"]), c, ["T1571"], e)
    ctx.table("system", "Listening ports", ["proto", "address", "port", "pid", "process", "binary"],
              sorted(listeners, key=lambda r: r[2]))

    ctx.progress.update(0.4, "connections to public addresses")
    ext = []
    for c in conns:
        if c["state"] in ("LISTEN", "LISTENING") or not _is_public(c["remote"]):
            continue
        e = exe.get(c["pid"], "")
        ext.append([c["process"], c["pid"], c["remote"], c["rport"], c["proto"], c["state"], e])
        if LOLBIN.match(c["process"] or ""):
            ctx.finding(MOD, "high", "System tool connected to a public address: %s" % c["process"],
                        "%s (pid %s) is connected to %s:%s. These tools rarely hold outside connections in normal use."
                        % (c["process"], c["pid"], c["remote"], c["rport"]), c, ["T1218", "T1071"], e)
        elif STAGING.search(e):
            ctx.finding(MOD, "high", "Program in a staging location connected to a public address",
                        "%s (pid %s, %s) is connected to %s:%s." % (c["process"], c["pid"], e, c["remote"], c["rport"]),
                        c, ["T1071"], e)
        elif c["rport"] in ATTACK_PORTS:
            ctx.finding(MOD, "medium", "Connection to a port often used by attack tools: %s:%s" % (c["remote"], c["rport"]),
                        "%s (pid %s) is connected to %s:%s." % (c["process"], c["pid"], c["remote"], c["rport"]),
                        c, ["T1571"], e)
    ctx.table("system", "Connections to public addresses",
              ["process", "pid", "remote", "port", "proto", "state", "binary"], ext)

    ctx.progress.update(0.6, "hosts file")
    hosts_path = r"C:\Windows\System32\drivers\etc\hosts" if IS_WINDOWS else "/etc/hosts"
    rows = []
    for ln in read_text(hosts_path).splitlines():
        s = ln.split("#")[0].split()
        if len(s) < 2:
            continue
        ip, names = s[0], s[1:]
        if all(n.lower() in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
                             "ip6-allnodes", "ip6-allrouters", "broadcasthost") for n in names):
            continue
        rows.append([ip, " ".join(names)])
        bad = [n for n in names if SEC_DOMAINS.search(n)]
        if bad:
            ctx.finding(MOD, "high", "Hosts file redirects a security or update domain",
                        "%s is pointed at %s. Intruders do this to block updates and security tools."
                        % (", ".join(bad), ip), {"line": ln.strip()}, ["T1562.001", "T1565.001"], hosts_path)
    ctx.table("system", "Hosts file entries", ["address", "names"], rows)

    if IS_WINDOWS:
        ctx.progress.update(0.75, "DNS cache")
        rc, out = run_cmd(["ipconfig", "/displaydns"], timeout=60)
        names = sorted(set(re.findall(r"Record Name[ .]*:\s*(\S+)", out)))
        ctx.table("system", "DNS cache", ["name"], [[n] for n in names])

        ctx.progress.update(0.85, "port forwarding and firewall")
        rc, out = run_cmd(["netsh", "interface", "portproxy", "show", "all"], timeout=30)
        pp = [l.split() for l in out.splitlines() if re.match(r"^\s*[\d*.:a-fA-F]+\s+\d+\s+\S+\s+\d+", l)]
        ctx.table("system", "Port forwarding rules (portproxy)",
                  ["listen_address", "listen_port", "connect_address", "connect_port"], pp)
        for r in pp:
            ctx.finding(MOD, "high", "Port forwarding rule: %s:%s to %s:%s" % tuple(r[:4]),
                        "A netsh portproxy rule relays traffic through this host. Common for pivoting; rare otherwise.",
                        {"rule": " ".join(r)}, ["T1090.001"])
        rc, out = run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=30)
        off = len(re.findall(r"(?im)^State\s+OFF", out))
        if off:
            ctx.finding(MOD, "medium", "Windows Firewall is off for %d profile(s)" % off,
                        "Confirm this is intended. Intruders often turn the firewall off.", {"output": out[:600]},
                        ["T1562.004"])
    ctx.module_stats["network"] = {"listeners": len(listeners), "public_connections": len(ext)}
