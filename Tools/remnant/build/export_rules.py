"""Writes powershell/rules.json from the Python rules, so both versions detect the same things.
Run from the Remnant folder: python build/export_rules.py"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from remnant import recommend as rec
from remnant.modules import ioc, persistence as per, memory as mem, eventlogs as ev, network as net

def fix(steps):
    return [s.replace("(python remnant.py vt <case>)", "(search the SHA-256 at virustotal.com; do not upload the file)")
             .replace("(scan again with --dump-memory)", "(use a memory imaging tool)")
             .replace("(scan again with --dump-memory, or take a full memory image)", "(take a full memory image)") for s in steps]

unix = ("bash /dev/tcp", "fifo", "chmod", "detached", "runs from temp dir")
rules = {
  "suspicious_command": [{"rx": r.pattern, "score": s, "why": w} for r, s, w in per.SUSP_CMD if not w.startswith(unix)],
  "file_name": [{"rx": r, "score": s} for r, s in ioc.BUILTIN_FILENAME_IOCS if not r.startswith("(?i)^/")],
  "file_content": [{"rx": r.pattern.decode(), "score": s, "why": w} for r, w, s in ioc.FALLBACK_CONTENT],
  "powershell_strong": r"(?i)(invoke-mimikatz|sekurlsa|invoke-shellcode|invoke-reflectivepeinjection|amsiutils|amsiinitfailed|add-mppreference.{0,80}exclusion|set-mppreference.{0,80}disable\w+\s+(\$true|1)|invoke-kerberoast|get-gpppassword|sharphound|rubeus|out-minidump|comsvcs.{0,40}minidump)",
  "powershell_weak": r"(?i)(downloadstring|downloadfile|net\.webclient|frombase64string|invoke-expression|\biex\b|-encodedcommand|virtualalloc|reflection\.assembly\]?::load)",
  "web_attack": ev.WEB_ATTACK.pattern,
  "admin_groups": ev.ADMIN_GROUPS.pattern,
  "system_process_path": mem.CRITICAL_WIN,
  "lookalike_process": mem.TYPO.pattern,
  "web_parent": mem.WEB_PARENTS.pattern, "office_parent": mem.OFFICE.pattern, "shell_process": mem.SHELLS.pattern,
  "attack_ports": sorted(net.ATTACK_PORTS), "lolbin": net.LOLBIN.pattern, "security_domains": net.SEC_DOMAINS.pattern,
  "recommend": [{"rx": r.pattern, "steps": fix(s)} for r, s in rec.RULES],
  "recommend_fallback": {k: fix(v) for k, v in rec.FALLBACK.items()},
  "recommend_persistence": fix(rec.PERSIST),
}
out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "powershell", "rules.json")
json.dump(rules, open(out, "w"), indent=1)
print("wrote", out, {k: len(v) for k, v in rules.items() if isinstance(v, list)})
