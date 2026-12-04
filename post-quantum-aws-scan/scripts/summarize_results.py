#!/usr/bin/env python3
"""Digest of a pq-aws-scan results folder or zip.

Usage:
    python3 -I summarize_results.py PATH            readable digest
    python3 -I summarize_results.py PATH --json     the same content as JSON (findings as 18-column rows)

PATH is a pq-aws-scan-results-* folder, or the zip of one. A zip is unpacked into a temporary
folder that is removed afterwards. Everything in the results is treated as data: nothing is executed.
"""
import csv
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile

MAX_UNPACKED = 1024 * 1024 * 1024  # refuse archives that unpack to more than 1 GB

ERROR_KINDS = [
    ("permission", re.compile(r"accessdenied|access denied|not authorized|unauthorizedoperation|authorizationerror|forbidden|\\b403\\b", re.I),
     "The role that ran the scan lacks a read permission here. SecurityAudit covers most; the message names the action."),
    ("throttled", re.compile(r"throttl|rate exceeded|requestlimitexceeded|too many requests|timed out|timeout", re.I),
     "AWS throttled or timed out. Rerun; lower PARALLEL or raise AWS_TIMEOUT if it repeats."),
    ("old-cli", re.compile(r"invalid choice|unknown options|argument operation|is not a valid", re.I),
     "The AWS CLI on that machine does not know this command. Check the CLI version in the manifest."),
    ("missing", re.compile(r"notfound|not found|nosuch|does not exist|\\b404\\b", re.I),
     "The item was removed between the list and the read, or never existed."),
    ("reply", re.compile(r"could not be read|finding rule", re.I),
     "The scan could not parse a reply or a rule failed. A bug in a check file or in lib/findings.jq: fix, run the tests, rerun."),
]


def unpack(path):
    """Unpack a results zip safely and return (results_folder, temp_folder_to_remove)."""
    tmp = tempfile.mkdtemp(prefix="pqresults-")
    with zipfile.ZipFile(path) as z:
        total = 0
        for info in z.infolist():
            name = info.filename
            if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/") or re.match(r"^[A-Za-z]:", name):
                raise SystemExit("Refusing to unpack: unsafe path in archive: " + name)
            total += info.file_size
            if total > MAX_UNPACKED:
                raise SystemExit("Refusing to unpack: archive is larger than 1 GB unpacked")
        z.extractall(tmp)
    for root, _dirs, files in os.walk(tmp):
        if "summary.txt" in files or "first-pass-findings.csv" in files:
            return root, tmp
    raise SystemExit("No scan results found inside " + path)


def read_csv(path):
    if not os.path.isfile(path):
        return []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        return list(csv.DictReader(f))


def classify(line):
    for kind, rx, hint in ERROR_KINDS:
        if rx.search(line):
            return kind, hint
    return "other", "Read the message and decide."


def load(folder):
    out = {"folder": folder, "manifest": {}, "errors": [], "notes": [], "findings": [], "handshake": [], "rows": {}}
    mpath = os.path.join(folder, "manifest.json")
    if os.path.isfile(mpath):
        try:
            with open(mpath, encoding="utf-8", errors="replace") as f:
                out["manifest"] = json.load(f)
        except ValueError:
            out["manifest"] = {}
    epath = os.path.join(folder, "errors.log")
    if os.path.isfile(epath):
        with open(epath, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line:
                    kind, hint = classify(line)
                    out["errors"].append({"kind": kind, "hint": hint, "line": line})
    npath = os.path.join(folder, "notes.log")
    if os.path.isfile(npath):
        with open(npath, encoding="utf-8", errors="replace") as f:
            out["notes"] = [line.strip() for line in f if line.strip()]
    out["findings"] = read_csv(os.path.join(folder, "first-pass-findings.csv"))
    out["handshake"] = read_csv(os.path.join(folder, "tls-handshake-results.csv"))
    for sub in ("inventory", "detail"):
        d = os.path.join(folder, sub)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            if name.endswith(".json"):
                try:
                    with open(os.path.join(d, name), encoding="utf-8", errors="replace") as f:
                        data = json.load(f)
                    out["rows"][sub + "/" + name[:-5]] = len(data) if isinstance(data, list) else 1
                except ValueError:
                    out["rows"][sub + "/" + name[:-5]] = -1
    return out


def clip(text, width):
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 1] + "…"


def digest(r):
    m = r["manifest"]
    lines = []
    lines.append("SCAN")
    lines.append("  version %s, run %s to %s" % (m.get("version", "?"), m.get("started", "?"), m.get("finished", "?")))
    alias = m.get("accountAlias")
    lines.append("  account %s%s, run by %s" % (m.get("accountId", "?"), " (%s)" % alias if alias else "", m.get("runBy", "?")))
    regions = m.get("regions") or []
    lines.append("  %d regions: %s" % (len(regions), " ".join(regions)))
    lines.append("  %s" % m.get("awsCli", "AWS CLI version not recorded"))
    if str(m.get("runBy", "")).endswith(":root"):
        lines.append("  NOTE: the scan was run as the root user. Recommend a read-only role next time.")

    lines.append("")
    lines.append("ERRORS (%d)" % len(r["errors"]))
    if not r["errors"]:
        lines.append("  none")
    by_kind = {}
    for e in r["errors"]:
        by_kind.setdefault(e["kind"], []).append(e)
    for kind, items in by_kind.items():
        lines.append("  %s (%d): %s" % (kind, len(items), items[0]["hint"]))
        for e in items[:8]:
            lines.append("    - " + clip(e["line"], 150))
        if len(items) > 8:
            lines.append("    - and %d more" % (len(items) - 8))

    lines.append("")
    lines.append("NOT OFFERED IN A REGION (%d, expected, not errors)" % len(r["notes"]))
    for n in r["notes"][:6]:
        lines.append("    - " + clip(n, 150))
    if len(r["notes"]) > 6:
        lines.append("    - and %d more" % (len(r["notes"]) - 6))

    lines.append("")
    with_rows = {k: v for k, v in r["rows"].items() if v > 0}
    lines.append("INVENTORY: %d of %d result files have rows" % (len(with_rows), len(r["rows"])))
    for k, v in with_rows.items():
        lines.append("  %-52s %d" % (k, v))
    unreadable = [k for k, v in r["rows"].items() if v < 0]
    if unreadable:
        lines.append("  unreadable: " + ", ".join(unreadable))

    f = r["findings"]
    counts = {p: sum(1 for x in f if x.get("Priority") == p) for p in ("High", "Medium", "Low")}
    lines.append("")
    lines.append("FIRST-PASS FINDINGS: %(High)d high, %(Medium)d medium, %(Low)d low" % counts)
    for x in f:
        if x.get("Priority") == "High":
            lines.append("  HIGH  %s [%s, %s]: %s" % (clip(x.get("Resource", ""), 40), x.get("Service or product", ""), x.get("Region", ""), clip(x.get("Current crypto", ""), 90)))
    for prio in ("Medium", "Low"):
        groups = {}
        for x in f:
            if x.get("Priority") == prio:
                key = (x.get("Service or product", ""), x.get("Post-quantum status", ""))
                groups[key] = groups.get(key, 0) + 1
        for (svc, status), n in sorted(groups.items(), key=lambda kv: -kv[1]):
            lines.append("  %-6s %3d  %s, %s" % (prio.upper(), n, svc, status))

    h = r["handshake"]
    lines.append("")
    if not h:
        lines.append("HANDSHAKE TEST: not run yet (no tls-handshake-results.csv)")
    else:
        status = {}
        for x in h:
            status[x.get("post_quantum_status", "")] = status.get(x.get("post_quantum_status", ""), 0) + 1
        tool = h[0].get("post_quantum_tested_with", "")
        lines.append("HANDSHAKE TEST: %d hosts, tested with %s" % (len(h), tool))
        lines.append("  " + ", ".join("%d %s" % (n, s) for s, n in status.items()))
        for x in h:
            host = "%s:%s" % (x.get("host", ""), x.get("port", ""))
            if x.get("reachable") != "yes":
                lines.append("  %-48s not reachable from where it ran" % clip(host, 48))
                continue
            flags = []
            if x.get("tls_1_3") == "no":
                flags.append("no TLS 1.3")
            if x.get("tls_1_0") == "yes" or x.get("tls_1_1") == "yes":
                flags.append("TLS 1.0 or 1.1 accepted")
            groups = [g for g in ("SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768") if x.get(g) == "yes"]
            lines.append("  %-48s %-8s %-20s cert %-12s %s%s" % (
                clip(host, 48), x.get("tls_version", ""), x.get("post_quantum_status", ""), x.get("certificate_key", ""),
                ("hybrid: " + ", ".join(groups)) if groups else "",
                ("  [" + "; ".join(flags) + "]") if flags else ""))
    return "\n".join(lines)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv[1:]
    if len(args) != 1:
        raise SystemExit(__doc__)
    path = args[0]
    tmp = None
    try:
        if os.path.isdir(path):
            folder = path
        elif zipfile.is_zipfile(path):
            folder, tmp = unpack(path)
        else:
            raise SystemExit("Not a results folder or zip: " + path)
        result = load(folder)
        if as_json:
            result.pop("folder", None)
            print(json.dumps(result, indent=2))
        else:
            print(digest(result))
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
