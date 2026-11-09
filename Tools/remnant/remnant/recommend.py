"""Recommended next steps for a finding. First matching rule wins; each module has a fallback.

Steps are ordered: preserve evidence first, then confirm, then contain and clean up.
"""
import re

ROOTKIT = ["Do not trust tools running on this host: a rootkit can hide files, processes and connections from them.",
           "Take a memory image and a disk image, and analyse them on a separate clean machine.",
           "Isolate the host from the network once the images are taken.",
           "Plan a rebuild from known-good media; cleaning a rootkit in place is not reliable."]
CRED_THEFT = ["Treat every credential used on this host as stolen.",
              "List the accounts that logged on here (see Event logs) and reset their passwords, service accounts included.",
              "On a domain controller, also reset the krbtgt password twice, at least 10 hours apart.",
              "Review where those accounts logged on afterwards to find lateral movement."]
PERSIST = ["Ask the system owner whether this entry is expected. Many are legitimate software.",
           "If nobody can explain it, export the entry and copy the file it launches before changing anything.",
           "Disable the entry instead of deleting it, so it can be examined and restored.",
           "Examine the launched file (hash, VirusTotal, YARA) and search other hosts for the same entry."]
FILE = ["Do not open or run the file.",
        "Record its hashes and timestamps, then check the hash on VirusTotal (python remnant.py vt <case>).",
        "Compare its modified and change times with logons and other findings to see how it arrived.",
        "Look for evidence that it ran (process events, Prefetch, shell history), then quarantine a copy and remove it."]

RULES = [
    (r"(?i)hidden process|ld\.so\.preload|LD_PRELOAD|kernel tainted|kernel thread", ROOTKIT),
    (r"(?i)lsass|ntds|\bsam\b|\.dmp\b|mimikatz|WDigest|LSA |credential", CRED_THEFT),
    (r"(?i)known C2|C2 domain", [
        "Isolate the host from the network, keeping it powered on so memory is preserved.",
        "Identify the process holding the connection and capture its memory (scan again with --dump-memory).",
        "Block the address or domain at the firewall, proxy and DNS.",
        "Search proxy, DNS and firewall logs for other hosts contacting the same indicator."]),
    (r"(?i)webshell|T1505\.003|web attack|\.(php|aspx?|jsp)\b", [
        "Copy the file with its timestamps as evidence; do not browse to it.",
        "Search the web access logs for requests to this path and note the client addresses and times.",
        "Check which commands were run through it and what the web service account did afterwards.",
        "Remove the file, fix the flaw that allowed the upload, and rotate secrets the web application can read."]),
    (r"(?i)log cleared|empty log file|history redirected|anti-forensics|event log cleared", [
        "Assume it was deliberate until someone can explain it.",
        "Find the account and the time of the clearing, and what that account did just before.",
        "Recover the missing period from copies outside this host: SIEM, log forwarder, backups.",
        "Widen the review of all other findings around that time."]),
    (r"(?i)brute force", [
        "Check whether any attempt succeeded. A success after many failures means the account is compromised.",
        "If so, reset that account's password and review everything its sessions did.",
        "Block the source address and confirm the service needs to be reachable from there at all.",
        "Enforce lockout and multi-factor authentication on this entry point."]),
    (r"(?i)account (created|enabled|changed|change)|privileged group|UID 0|empty password|DSRM|password reset|root SSH login", [
        "Confirm the change with whoever owns account management. Look for an approved request.",
        "If it was not approved, disable the account now and keep it for evidence; do not delete it yet.",
        "Review what the account did since the change: logons, processes, files.",
        "Find out which account made the change, and treat that one as compromised too."]),
    (r"(?i)authorized_key|sshd_config", [
        "Confirm who owns the key or setting and why it is there.",
        "Remove keys nobody can account for and restore the standard sshd settings.",
        "Review SSH logins for that user since the file was last modified.",
        "If a key was abused, rotate that user's keys on every host where they are trusted."]),
    (r"(?i)sudoers|PermitRootLogin|RestrictedAdmin|firewall is off", [
        "Confirm the setting is intended and documented.",
        "If it is not needed, restore the restrictive default.",
        "Check when it changed and which account changed it."]),
    (r"(?i)\bPAM\b|pam_", [
        "Verify the module against its package (rpm -V pam, or debsums on Debian and Ubuntu).",
        "If it differs, copy it as evidence and reinstall the package.",
        "Reset the passwords of everyone who logged on since the module changed; a modified PAM module can record them."]),
    (r"(?i)SUID|SGID", [
        "Confirm the file is expected to be set-uid. Almost nothing outside system folders should be.",
        "Copy it as evidence, then remove the set-uid bit (chmod u-s,g-s).",
        "Check when it was created and by which user, and examine what it does."]),
    (r"(?i)defender|security service stopped|protection changed", [
        "Turn protection back on and confirm it stays on.",
        "Read the detection details: threat name, path, and the action taken.",
        "Find which account or process changed the protection and when.",
        "Treat a disabled security tool as a sign of hands-on activity and review the period around it."]),
    (r"(?i)kerberoast|RC4 Kerberos", [
        "Check whether the requesting account normally uses this service.",
        "Give the targeted service account a long random password, or convert it to a managed service account.",
        "Disable RC4 for Kerberos where your systems allow it."]),
    (r"(?i)hollowing|injected code|suspicious memory|YARA in memory|image header|CreateRemoteThread|process tampering", [
        "Do not end the process or reboot yet; the evidence is only in memory.",
        "Dump it (scan again with --dump-memory, or take a full memory image) and note the process's network connections.",
        "Isolate the host from the network.",
        "Analyse the dump offline, then look for the persistence that would restart the code. A reboot alone does not remove it."]),
    (r"(?i)port forwarding|listener|connected to a public address|holding a network socket|port often used", [
        "Identify the process, the binary behind it, and the user it runs as.",
        "Confirm with the system owner that this service or connection is expected.",
        "If it is not, record the remote address and process details, then block it and stop the process.",
        "Search firewall and proxy logs for the same remote address from other hosts."]),
    (r"(?i)hosts file", [
        "Remove the entry and confirm updates and security tools can reach their servers again.",
        "Check when the hosts file changed and which account changed it.",
        "Review what was missed while the redirect was active: updates, security tool check-ins."]),
    (r"(?i)suspicious process|masquerad|multiple lsass", [
        "Record the process details first: full command line, parent, user, start time, open connections.",
        "Copy its binary as evidence (on Linux a deleted binary can still be copied from /proc/<pid>/exe).",
        "Follow the parent chain to see what started it, then end the process.",
        "Look for the persistence entry that would start it again."]),
    (r"(?i)powershell|process creation|sudo command|shell history|sigma:|WMI|BITS|service installed|scheduled task created", [
        "Identify the account, the parent process and the logon session behind the command.",
        "Recover the full command and decode any encoded part to see what it did.",
        "Check what it downloaded, created or started, and whether those are still present.",
        "Trace the same session backwards to find how the account was obtained."]),
]
RULES = [(re.compile(rx), steps) for rx, steps in RULES]

FALLBACK = {
    "ioc": FILE,
    "persistence": PERSIST,
    "memory": ["Record the process details and its connections before changing anything.",
               "Confirm with the system owner whether this behaviour is expected for that software.",
               "If it is not, capture memory, isolate the host, and analyse offline."],
    "eventlogs": ["Read the full event in the original log, with the events just before and after it.",
                  "Identify the account and source address involved, and confirm the activity with its owner.",
                  "If nobody can explain it, review everything that account did in the same period."],
    "system": ["Confirm with the system owner whether this is expected.",
               "If it is not, record the details, then contain it and review related activity."],
}


def recommend(module, title, description="", mitre=None, path=""):
    text = " ".join([title or "", description or "", " ".join(mitre or []), path or ""])
    if module == "persistence":
        # persistence entries get the persistence playbook unless a more specific rule matches the title
        for rx, steps in RULES:
            if rx.search(title or ""):
                return steps
        return PERSIST
    for rx, steps in RULES:
        if rx.search(text):
            return steps
    return FALLBACK.get(module, FALLBACK["system"])
