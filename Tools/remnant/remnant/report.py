"""Builds the single-file offline HTML report from a results dict."""
import io
import json
import os


def write_report(data, out_dir):
    tpl = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_template.html")
    with io.open(tpl, encoding="utf-8") as f:
        html = f.read()
    # '<' is escaped so no scanned string (path, command line) can close the script tag
    blob = json.dumps(data, default=str).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    out = os.path.join(out_dir, "report.html")
    with io.open(out, "w", encoding="utf-8") as f:
        f.write(html.replace("/*__DATA__*/", blob))
    return out
