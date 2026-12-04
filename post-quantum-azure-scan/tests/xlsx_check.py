#!/usr/bin/env python3
"""Checks on the checklist workbook, for run-tests.sh. Standard library only.

  xlsx_check.py blank WORKBOOK                       a blank checklist: five tabs, 55 checks, nothing on Findings
  xlsx_check.py filled WORKBOOK RESULTS [HOSTS]      Findings holds the rows of first-pass-findings.csv, in order
                                                     within each priority, plus HOSTS rows from the handshake test
  xlsx_check.py combined WORKBOOK RESULTS RESULTS    one workbook built from two results folders holds the rows
                                                     of both, sorted by priority, each with its own platform
  xlsx_check.py same WORKBOOK_A WORKBOOK_B           both hold the same parts (the zip bytes may differ)
  xlsx_check.py hostile MAKE_WORKBOOK WORK_FOLDER    values that look like formulas or carry control characters
                                                     stay plain text and the file stays well formed

Prints what is wrong and exits 1, or prints nothing and exits 0.
"""
import csv
import json
import os
import re
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
TABS = ["Checklist", "Algorithms", "Findings", "Products", "Mitigation plan"]
FINDINGS_HEADER = ["Priority", "Resource", "Post-quantum status", "Current crypto", "Action", "NSA action", "Platform",
                   "Service or product", "Account, subscription or site", "Region", "Controlled by", "Owner",
                   "Target date", "On NSA flag list", "Long-lived data", "Internet-facing",
                   "Mission critical or widely depended on", "Notes"]
ACTIONS = {"1 Inventory": 21, "2 TLS 1.3": 12, "3 CAs and roots of trust": 3, "4 Certificates and signing": 6,
           "5 Updates": 7, "6 Triage and detection": 6}
CHECKS = sum(ACTIONS.values())   # 55; the checks start on row 8 of the Checklist tab


def column(ref):
    number = 0
    for ch in re.match(r"[A-Z]+", ref).group(0):
        number = number * 26 + ord(ch) - 64
    return number


def load(path):
    """Returns {tab name: {"rows": {row: {column: text}}, "formulas": [cell refs], "xml": text}}."""
    archive = zipfile.ZipFile(path)
    if archive.testzip() is not None:
        raise ValueError("the zip is damaged")
    for name in archive.namelist():
        if name.endswith(".xml") or name.endswith(".rels"):
            ET.fromstring(archive.read(name))
    workbook = ET.fromstring(archive.read("xl/workbook.xml"))
    tabs = {}
    for number, sheet in enumerate(workbook.iter(NS + "sheet"), 1):
        raw = archive.read("xl/worksheets/sheet%d.xml" % number)
        rows, formulas = {}, []
        for row in ET.fromstring(raw).iter(NS + "row"):
            cells = {}
            for cell in row.iter(NS + "c"):
                if cell.find(NS + "f") is not None:
                    formulas.append(cell.get("r"))
                text = cell.find(NS + "is/" + NS + "t")
                value = cell.find(NS + "v")
                cells[column(cell.get("r"))] = (text.text if text is not None else value.text if value is not None else "") or ""
            rows[int(row.get("r"))] = cells
        tabs[sheet.get("name")] = {"rows": rows, "formulas": formulas, "xml": raw.decode("utf-8")}
    return tabs


def row_values(tab, number, width):
    cells = tab["rows"].get(number, {})
    return [cells.get(i, "") for i in range(1, width + 1)]


def check_shape(tabs):
    problems = []
    if list(tabs) != TABS:
        return ["tabs are %s" % list(tabs)]
    checklist = tabs["Checklist"]
    if row_values(checklist, 7, 3) != ["Done", "NSA action", "What to track"]:
        problems.append("row 7 of the Checklist tab is not the header")
    actions = {}
    for number in range(8, 8 + CHECKS):
        action = row_values(checklist, number, 2)[1]
        actions[action] = actions.get(action, 0) + 1
    if actions != ACTIONS:
        problems.append("the %d checks are not grouped as expected: %s" % (CHECKS, actions))
    if 8 + CHECKS in checklist["rows"]:
        problems.append("the Checklist tab has more than %d checks" % CHECKS)
    if checklist["formulas"] != ["C3"] or any(tabs[name]["formulas"] for name in TABS[1:]):
        problems.append("the only formula should be the progress count in Checklist C3")
    if row_values(checklist, 6, 2)[1] != "Scan results":
        problems.append("row 6 of the Checklist tab should say what the scan filled in")
    if len(tabs["Algorithms"]["rows"]) != 13:
        problems.append("the Algorithms tab should have a header and 12 rows")
    if row_values(tabs["Findings"], 1, 18) != FINDINGS_HEADER:
        problems.append("the Findings header is not the 18 expected columns")
    for name, width in (("Products", 11), ("Mitigation plan", 11)):
        if len(tabs[name]["rows"]) != 1 or "" in row_values(tabs[name], 1, width):
            problems.append("the %s tab should hold its header row and nothing else" % name)
    for name, needs in (("Checklist", 2), ("Findings", 9), ("Products", 2), ("Mitigation plan", 2)):
        if tabs[name]["xml"].count("<dataValidation ") != needs:
            problems.append("the %s tab should have %d dropdown columns" % (name, needs))
    return problems


def blank(path):
    tabs = load(path)
    problems = check_shape(tabs)
    if not problems and len(tabs["Findings"]["rows"]) != 1:
        problems.append("a blank checklist should have no findings")
    return problems


def platform_of(results):
    """AWS or Azure, the way make-workbook.py decides it: the scan's manifest, or failing that the folder's name."""
    try:
        with open(os.path.join(results, "manifest.json"), encoding="utf-8") as handle:
            scan = str(json.load(handle).get("scan", ""))
    except (OSError, ValueError, AttributeError):
        scan = ""
    said = "%s %s" % (scan, os.path.basename(os.path.abspath(results)))
    return "AWS" if re.search(r"(?i)\baws\b", said.replace("-", " ")) else "Azure"


def scan_rows_of(results):
    with open(os.path.join(results, "first-pass-findings.csv"), newline="", encoding="utf-8") as handle:
        return [row for row in csv.reader(handle)][1:]


def combined(path, first, second):
    tabs = load(path)
    problems = check_shape(tabs)
    if problems:
        return problems
    found = [row_values(tabs["Findings"], n, 18) for n in sorted(tabs["Findings"]["rows"]) if n > 1]
    from_scan = [row for row in found if "tls-handshake-results.csv" not in row[17]]
    expected = scan_rows_of(first) + scan_rows_of(second)
    if sorted(from_scan) != sorted(expected):
        problems.append("the scan rows are not the rows of both folders (%d against %d)" % (len(from_scan), len(expected)))
    order = [row[0] for row in found]
    if order != sorted(order, key=["High", "Medium", "Low"].index):
        problems.append("the Findings tab is not sorted High, Medium, Low")
    platforms = set(row[6] for row in found)
    if platforms != set([platform_of(first), platform_of(second)]):
        problems.append("the Platform column holds %s" % sorted(platforms))
    note = row_values(tabs["Checklist"], 6, 3)[2]
    for results in (first, second):
        if "%s scan" % platform_of(results) not in note:
            problems.append("the scan results note does not mention the %s scan: %s" % (platform_of(results), note))
    if "Rows on the Findings tab: %d (" % len(found) not in note:
        problems.append("the scan results note does not give the number of findings (%d): %s" % (len(found), note))
    return problems


def filled(path, results, hosts=None):
    tabs = load(path)
    problems = check_shape(tabs)
    if problems:
        return problems
    with open(os.path.join(results, "first-pass-findings.csv"), newline="", encoding="utf-8") as handle:
        expected = [row for row in csv.reader(handle)][1:]
    found = [row_values(tabs["Findings"], n, 18) for n in sorted(tabs["Findings"]["rows"]) if n > 1]
    from_scan = [row for row in found if "tls-handshake-results.csv" not in row[17]]
    from_hosts = [row for row in found if "tls-handshake-results.csv" in row[17]]
    if from_scan != expected:
        problems.append("the scan rows on the Findings tab differ from first-pass-findings.csv (%d against %d)"
                        % (len(from_scan), len(expected)))
    order = [row[0] for row in found]
    if order != sorted(order, key=["High", "Medium", "Low"].index):
        problems.append("the Findings tab is not sorted High, Medium, Low")
    if hosts is not None and len(from_hosts) != hosts:
        problems.append("expected %d handshake rows, found %d" % (hosts, len(from_hosts)))
    for row in from_hosts:
        if (row[5] != "2 TLS 1.3" or row[6] != platform_of(results) or row[10] not in ("You", "Provider")
                or not row[3] or not row[4]):
            problems.append("handshake row for %s is incomplete" % row[1])
    note = row_values(tabs["Checklist"], 6, 3)[2]
    if "Rows on the Findings tab: %d (" % len(found) not in note:
        problems.append("the scan results note does not give the number of findings (%d): %s" % (len(found), note))
    return problems


def same(first, second):
    a, b = zipfile.ZipFile(first), zipfile.ZipFile(second)
    if a.namelist() != b.namelist():
        return ["the two workbooks hold different parts"]
    return ["%s differs" % name for name in a.namelist() if a.read(name) != b.read(name)]


def hostile(script, work):
    """A results folder whose text tries to become a formula, break the XML or overflow a cell."""
    folder = os.path.join(work, "pq-azure-scan-results-HOSTILE")
    os.makedirs(folder)
    nasty = ['=HYPERLINK("http://example.test","click")', "+1+1", "@SUM(A1)", "-2+3", "a\x00b\x07c\x1fd", "<b>&amp;</b> ]]>",
             "_x000D_ literal", "line one\r\nline two", "x" * 40000, "😀 café"]
    with open(os.path.join(folder, "first-pass-findings.csv"), "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL)
        writer.writerow(FINDINGS_HEADER)
        for index, text in enumerate(nasty):
            writer.writerow(["High", text, "Unconfirmed", text, text, "1 Inventory", "Azure", text, "sub", "", "You",
                             "", "", "", "", "", "", "Source: test %d" % index])
        writer.writerow(["Not a priority", "this row should be left out"] + [""] * 16)
    with open(os.path.join(folder, "tls-handshake-results.csv"), "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL)
        writer.writerow(["host", "port", "reachable", "tls_version", "cipher", "post_quantum_status", "note"])
        writer.writerow(["=cmd|' /C calc'!A0", "443", "yes", "TLSv1.3", "=1+1", "PQ hybrid on", "=2+2"])
    with open(os.path.join(folder, "manifest.json"), "w", encoding="utf-8") as handle:
        handle.write('{"finished": "=NOW()", "version": "<script>"}')
    done = subprocess.run([sys.executable, "-I", script, "--results", folder], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode != 0:
        return ["make-workbook.py failed on hostile input: %s" % done.stdout.decode("utf-8", "replace")[:300]]
    tabs = load(os.path.join(folder, "Post-Quantum-Readiness-Checklist.xlsx"))
    problems = check_shape(tabs)
    rows = [row_values(tabs["Findings"], n, 18) for n in sorted(tabs["Findings"]["rows"]) if n > 1]
    if len(rows) != len(nasty) + 1:
        problems.append("expected %d rows, found %d" % (len(nasty) + 1, len(rows)))
    resources = [row[1] for row in rows]
    for text in nasty[:4] + [nasty[5]]:
        if text not in resources:
            problems.append("a value was changed on the way in: %r" % text)
    if "abcd" not in resources:
        problems.append("control characters were not removed")
    if any(len(cell) > 32767 for row in rows for cell in row):
        problems.append("a cell is longer than Excel allows")
    if "this row should be left out" in resources:
        problems.append("a row without a priority was kept")
    return problems


def main():
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "blank":
        problems = blank(args[0])
    elif mode == "filled":
        problems = filled(args[0], args[1], int(args[2]) if len(args) > 2 else None)
    elif mode == "combined":
        problems = combined(args[0], args[1], args[2])
    elif mode == "same":
        problems = same(args[0], args[1])
    elif mode == "hostile":
        problems = hostile(args[0], args[1])
    else:
        problems = ["unknown mode %s" % mode]
    if problems:
        print("; ".join(problems))
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception as problem:   # a broken workbook should fail the check, not crash the test run
        print("could not read the workbook: %s" % problem)
        sys.exit(1)
