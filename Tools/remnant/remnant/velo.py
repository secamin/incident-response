"""Send a Remnant case folder to a Velociraptor server.

How it works: this host must already run a Velociraptor client. Using an API
config, Remnant asks the server to schedule the Custom.Remnant.Upload artifact
on this client with the case folder path. The client then uploads the findings
(as rows) and every file in the case folder to the server, where they appear
under the client's collections.

Needs the velociraptor binary (any OS) and an API config made on the server:
  velociraptor --config server.config.yaml config api_client \
      --name remnant --role investigator,api api.config.yaml
"""
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARTIFACT = os.path.join(HERE, "velociraptor", "Custom.Remnant.Upload.yaml")


def _q(s):
    """Quote a value as a VQL string literal."""
    return "'" + str(s).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _vql(args, query):
    cmd = [args.velociraptor_bin, "--api_config", args.api_config, "query", "--format", "jsonl"]
    if args.org:
        cmd += ["--org", args.org]
    cmd.append(query)
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate(timeout=180)
    except OSError as e:
        raise RuntimeError("Could not run '%s': %s. Pass --velociraptor-bin with the full path."
                           % (args.velociraptor_bin, e))
    if p.returncode != 0:
        raise RuntimeError("Velociraptor query failed: %s" % err.decode("utf-8", "replace")[-600:])
    rows = []
    for ln in out.decode("utf-8", "replace").splitlines():
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                rows.append(json.loads(ln))
            except ValueError:
                pass
    return rows


def push(args):
    case = os.path.abspath(args.case)
    if not os.path.isfile(os.path.join(case, "results.json")):
        print("No results.json in %s. Point at a case folder made by 'remnant.py scan'." % case)
        return 1
    try:
        with open(ARTIFACT) as f:
            definition = f.read()
        if "'''" in definition:
            raise RuntimeError("artifact file contains ''' and cannot be sent")
        print("[velo] installing Custom.Remnant.Upload on the server")
        _vql(args, "SELECT name FROM artifact_set(definition='''%s''')" % definition)

        client_id = args.client_id
        if not client_id:
            host = args.hostname or socket.gethostname()
            rows = _vql(args, "SELECT client_id, os_info.hostname AS Hostname FROM clients(search=%s)"
                        % _q("host:" + host))
            if not rows:
                print("[velo] No Velociraptor client named '%s' on the server. Install the client on this "
                      "host, or pass --client-id / --hostname." % host)
                return 1
            if len(rows) > 1:
                print("[velo] %d clients match '%s': %s. Pass --client-id."
                      % (len(rows), host, ", ".join(r.get("client_id", "") for r in rows)))
                return 1
            client_id = rows[0]["client_id"]
        print("[velo] client %s, scheduling upload of %s" % (client_id, case))
        rows = _vql(args, "SELECT collect_client(client_id=%s, artifacts='Custom.Remnant.Upload', "
                          "env=dict(CaseDir=%s)) AS Flow FROM scope()" % (_q(client_id), _q(case)))
        flow = (rows[0].get("Flow") or {}) if rows else {}
        flow_id = flow.get("flow_id")
        if not flow_id:
            print("[velo] The server did not return a flow id: %s" % rows)
            return 1
        print("[velo] flow %s scheduled" % flow_id)
        deadline = time.time() + args.wait
        state = ""
        while time.time() < deadline:
            time.sleep(5)
            r = _vql(args, "SELECT state, total_uploaded_files, total_collected_rows FROM flows(client_id=%s, flow_id=%s)"
                     % (_q(client_id), _q(flow_id)))
            state = (r[0].get("state") if r else "") or ""
            if state in ("FINISHED", "ERROR"):
                print("[velo] %s: %s files uploaded, %s rows" % (state, r[0].get("total_uploaded_files"),
                                                                r[0].get("total_collected_rows")))
                break
        else:
            print("[velo] Still running after %ds (state %s). The client uploads when it next checks in." % (args.wait, state))
        print("[velo] Open it in the Velociraptor GUI: client %s, Collected Artifacts, flow %s" % (client_id, flow_id))
        return 0 if state != "ERROR" else 2
    except RuntimeError as e:
        print("[velo] %s" % e)
        return 2


if __name__ == "__main__":
    sys.exit(1)
