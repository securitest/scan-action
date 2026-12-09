#!/usr/bin/env python3
"""SecuriTest CLI: run scans of your verified targets from a terminal or CI.

A thin client for the SecuriTest API. Scans run on SecuriTest's servers under
your account: ownership verification, active-scan consent and your plan's
limits apply exactly as in the dashboard. Needs Python 3.8+, nothing else.

    export SECURITEST_TOKEN=stk_...        # Dashboard > CLI & API tokens
    securitest targets                     # your targets and their ids
    securitest scan example.com --fail-on high

Exit codes: 0 ok, 1 scan failed / timed out / network error,
2 bad usage or request refused, 3 gate tripped (open findings at or above
--fail-on).
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0.0"
DEFAULT_URL = "https://securitest.web.id"
SEVERITIES = ["critical", "high", "medium", "low", "info"]
PROFILES = ["passive_only", "cve_only", "quick", "owasp_top10", "full"]
TERMINAL = {"completed", "failed", "cancelled"}

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_GATE = 0, 1, 2, 3


class ApiError(Exception):
    def __init__(self, message, status=0):
        super().__init__(message)
        self.status = status


class Client:
    def __init__(self, base_url, token, timeout=30):
        self.base = base_url.rstrip("/") + "/api/v1/"
        self.token = token
        self.timeout = timeout

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path.lstrip("/"), data=data, method=method)
        req.add_header("Authorization", "Bearer " + self.token)
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", "securitest-cli/" + VERSION)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            raw = e.read().decode(errors="replace")
            try:
                payload = json.loads(raw)
                msg = payload.get("error") or payload.get("message") or raw
                errors = payload.get("errors")
                if isinstance(errors, dict):
                    msg += " " + " ".join(m for ms in errors.values() for m in ms)
            except ValueError:
                msg = raw.strip()[:300] or e.reason
            raise ApiError("HTTP %d: %s" % (e.code, msg), e.code)
        except (urllib.error.URLError, OSError) as e:
            raise ApiError("cannot reach %s: %s" % (self.base, getattr(e, "reason", e)))

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body):
        return self.request("POST", path, body)


# ----------------------------------------------------------------- output

def out(msg=""):
    print(msg, flush=True)


def err(msg):
    print("securitest: " + msg, file=sys.stderr, flush=True)


def counts(scan, key="unresolved"):
    sev = (scan.get("findings") or {}).get(key) or {}
    return {s: int(sev.get(s) or 0) for s in SEVERITIES}


def gate_tripped(scan, fail_on):
    if not fail_on or fail_on == "none":
        return False
    open_ = counts(scan)
    return any(open_[s] for s in SEVERITIES[: SEVERITIES.index(fail_on) + 1])


def summary_line(scan):
    c = counts(scan)
    return "  ".join("%s %d" % (s.capitalize(), c[s]) for s in SEVERITIES)


def write_github_output(path, scan, gate):
    if not path:
        return
    c = counts(scan)
    lines = {
        "scan_id": scan.get("id", ""),
        "status": scan.get("status", ""),
        "risk": (scan.get("findings") or {}).get("risk", ""),
        "gate": "failed" if gate else "passed",
        "dashboard_url": scan.get("dashboard_url", ""),
        "report_url": scan.get("report_url", ""),
    }
    for s in SEVERITIES:
        lines[s] = c[s]
    with open(path, "a", encoding="utf-8") as fh:
        for k, v in lines.items():
            fh.write("%s=%s\n" % (k, str(v).replace("\n", " ")))


def write_step_summary(path, scan, findings, fail_on, gate):
    if not path:
        return
    c = counts(scan)
    target = (scan.get("target") or {}).get("name", "")
    md = ["## SecuriTest: %s" % target, ""]
    md.append("**%s** (%s scan) · risk %s · gate %s" % (
        scan.get("status", ""), scan.get("profile", ""),
        (scan.get("findings") or {}).get("risk", "-"),
        ("**failed** (%s or above open)" % fail_on) if gate else "passed"))
    md += ["", "| Critical | High | Medium | Low | Info |", "|---|---|---|---|---|",
           "| %s |" % " | ".join(str(c[s]) for s in SEVERITIES), ""]
    shown = [f for f in findings if f.get("status") != "fixed"
             and f.get("severity") in ("critical", "high", "medium")][:20]
    if shown:
        md += ["| Severity | Finding | URL |", "|---|---|---|"]
        for f in shown:
            md.append("| %s | [%s](%s) | %s |" % (
                f.get("severity", ""), (f.get("title") or "").replace("|", "\\|"),
                f.get("dashboard_url", ""), (f.get("url") or "").replace("|", "%7C")))
        md.append("")
    md.append("[Open the scan in SecuriTest](%s)" % scan.get("dashboard_url", ""))
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(md) + "\n")


# ----------------------------------------------------------------- commands

def cmd_whoami(client, args):
    a = client.get("account")
    quota = a.get("scans_per_month")
    out("%s <%s>" % (a.get("name"), a.get("email")))
    out("plan: %s" % (a.get("plan") or {}).get("name"))
    out("scans this month: %s / %s" % (a.get("scans_this_month"), "unlimited" if quota is None else quota))
    return EXIT_OK


def cmd_targets(client, args):
    rows = client.get("targets").get("data") or []
    if args.json:
        out(json.dumps(rows, indent=2))
        return EXIT_OK
    if not rows:
        out("no targets yet: add one in the dashboard and verify ownership.")
        return EXIT_OK
    for t in rows:
        flags = "verified" if t.get("verified") else "NOT verified"
        if t.get("active_authorized"):
            flags += ", active ok"
        out("%-12s %-30s %s  (%s)" % (t.get("id"), t.get("name"), t.get("base_url"), flags))
    return EXIT_OK


def cmd_status(client, args):
    scan = client.get("scans/" + urllib.parse.quote(args.scan, safe=""))
    if args.json:
        out(json.dumps(scan, indent=2))
    else:
        out("%s  %s  %s" % (scan.get("id"), scan.get("status"), (scan.get("target") or {}).get("name")))
        out(summary_line(scan) + "   (open findings)")
        out(scan.get("dashboard_url", ""))
    return EXIT_OK


def cmd_findings(client, args):
    rows = client.get("scans/%s/findings" % urllib.parse.quote(args.scan, safe="")).get("data") or []
    if args.min_severity:
        rows = [f for f in rows if f.get("severity") in SEVERITIES[: SEVERITIES.index(args.min_severity) + 1]]
    if args.json:
        out(json.dumps(rows, indent=2))
        return EXIT_OK
    for f in rows:
        out("[%-8s] %-10s %s" % (f.get("severity"), f.get("status"), f.get("title")))
        if f.get("url"):
            out("            " + f["url"])
    if not rows:
        out("no findings.")
    return EXIT_OK


def cmd_scan(client, args):
    body = {"target": args.target, "profile": args.profile}
    if args.authorize_active:
        body["authorize_active"] = True
    scan = client.post("scans", body)
    out("started %s scan %s of %s" % (scan.get("profile"), scan.get("id"), (scan.get("target") or {}).get("name")))
    out(scan.get("dashboard_url", ""))

    if args.no_wait:
        write_github_output(args.github_output, scan, False)
        if args.json:
            out(json.dumps(scan, indent=2))
        return EXIT_OK

    deadline = time.monotonic() + args.timeout * 60
    last = None
    while not scan.get("finished"):
        if time.monotonic() > deadline:
            err("timed out after %d minutes; the scan keeps running: %s" % (args.timeout, scan.get("dashboard_url")))
            write_github_output(args.github_output, scan, False)
            return EXIT_FAIL
        time.sleep(args.poll)
        try:
            scan = client.get("scans/" + urllib.parse.quote(scan["id"], safe=""))
        except ApiError as e:
            if e.status in (0, 429, 502, 503, 504):  # transient: keep waiting
                err("%s (retrying)" % e)
                continue
            raise
        p = scan.get("progress") or {}
        line = "%s %s" % (scan.get("status"), p.get("phase") or "")
        if line != last:
            out("  " + line.strip())
            last = line

    if scan.get("status") != "completed":
        err("scan %s: %s" % (scan.get("status"), scan.get("note") or ""))
        write_github_output(args.github_output, scan, False)
        return EXIT_FAIL

    findings = client.get("scans/%s/findings" % urllib.parse.quote(scan["id"], safe="")).get("data") or []
    gate = gate_tripped(scan, args.fail_on)
    out("done. open findings: " + summary_line(scan))
    write_github_output(args.github_output, scan, gate)
    write_step_summary(args.step_summary, scan, findings, args.fail_on, gate)
    if args.json:
        out(json.dumps({"scan": scan, "findings": findings}, indent=2))
    if gate:
        err("gate failed: open findings at %s or above. %s" % (args.fail_on, scan.get("dashboard_url")))
        return EXIT_GATE
    return EXIT_OK


# ----------------------------------------------------------------- main

def build_parser():
    p = argparse.ArgumentParser(prog="securitest", description="SecuriTest CLI: scan your verified targets from a terminal or CI.")
    p.add_argument("--version", action="version", version="securitest-cli " + VERSION)
    p.add_argument("--url", default=os.environ.get("SECURITEST_URL") or DEFAULT_URL,
                   help="SecuriTest address (env SECURITEST_URL)")
    sub = p.add_subparsers(dest="command", metavar="command")

    s = sub.add_parser("scan", help="start a scan and wait for the result")
    s.add_argument("target", help="target id, name, host or base URL")
    s.add_argument("--profile", choices=PROFILES, default="passive_only")
    s.add_argument("--authorize-active", action="store_true",
                   help="consent to active testing for this scan (target must be verified)")
    s.add_argument("--fail-on", choices=SEVERITIES[:4] + ["none"], default="high",
                   help="exit 3 if open findings at this severity or above (default high)")
    s.add_argument("--no-wait", action="store_true", help="start the scan and return immediately")
    s.add_argument("--timeout", type=int, default=60, help="minutes to wait (default 60)")
    s.add_argument("--poll", type=float, default=10, help=argparse.SUPPRESS)
    s.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT"),
                   help="append step outputs here (default $GITHUB_OUTPUT)")
    s.add_argument("--step-summary", default=os.environ.get("GITHUB_STEP_SUMMARY"),
                   help="append a Markdown summary here (default $GITHUB_STEP_SUMMARY)")
    s.add_argument("--json", action="store_true")

    st = sub.add_parser("status", help="show a scan")
    st.add_argument("scan")
    st.add_argument("--json", action="store_true")

    f = sub.add_parser("findings", help="list a scan's findings")
    f.add_argument("scan")
    f.add_argument("--min-severity", choices=SEVERITIES)
    f.add_argument("--json", action="store_true")

    t = sub.add_parser("targets", help="list your targets")
    t.add_argument("--json", action="store_true")

    sub.add_parser("whoami", help="show the account and plan of the token")
    return p


COMMANDS = {"scan": cmd_scan, "status": cmd_status, "findings": cmd_findings,
            "targets": cmd_targets, "whoami": cmd_whoami}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return EXIT_USAGE
    token = os.environ.get("SECURITEST_TOKEN", "").strip()
    if not token:
        err("set SECURITEST_TOKEN (create a token under CLI & API tokens in the dashboard).")
        return EXIT_USAGE
    if not args.url or args.url.startswith("__"):
        err("set SECURITEST_URL to your SecuriTest address.")
        return EXIT_USAGE
    try:
        return COMMANDS[args.command](Client(args.url, token), args)
    except ApiError as e:
        err(str(e))
        return EXIT_USAGE if 400 <= e.status < 500 else EXIT_FAIL
    except KeyboardInterrupt:
        return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
