#!/usr/bin/env python3
"""Writes the Post-Quantum Readiness Checklist as an Excel workbook.

  python3 make-workbook.py --out FILE                  a blank checklist
  python3 make-workbook.py --results RESULTS_FOLDER    the checklist with the scan's findings on the Findings tab,
                                                       written into that folder (or to --out)
  python3 make-workbook.py --results A --results B --out FILE
                                                       one checklist that holds the findings of several scans,
                                                       for example an AWS run and an Azure run

The same script ships with the AWS scan and the Azure scan. It tells which of the two a results folder
came from by the manifest the scan wrote there.

It only reads local files: checklist-template.json next to this script and, with --results,
first-pass-findings.csv, tls-handshake-results.csv, manifest.json and errors.log in each folder.
It connects to nothing and needs only the Python 3 standard library.
"""
import argparse
import csv
import json
import math
import os
import re
import sys
import zipfile
from xml.sax.saxutils import escape

FILE_NAME = "Post-Quantum-Readiness-Checklist.xlsx"
MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
DOC_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
SPARE_ROWS = 500      # empty rows below the data that keep the dropdowns and colours
CELL_LIMIT = 32000    # Excel holds 32,767 characters in a cell
PRIORITIES = ["High", "Medium", "Low"]

# Cell styles, in the order styles.xml lists them.
S_PLAIN, S_HEADER, S_BODY, S_LABEL, S_TOP, S_BOLD, S_DATE, S_CENTRE = range(8)

# Dropdown values that get a colour: value, fill, text colour. The order is the order of the styles in styles.xml.
PALETTE = [
    ("High", "FFC7CE", "9C0006"), ("Medium", "FFEB9C", "7F6000"), ("Low", "E7E6E6", "3A3A3A"),
    ("PQ hybrid on", "C6EFCE", "006100"), ("Quantum-safe (symmetric)", "D0F0EC", "0B5345"),
    ("Quantum-vulnerable", "FFF2CC", "7F6000"), ("Not encrypted", "FFC7CE", "9C0006"),
    ("Not enforced", "FCE4D6", "843C0C"), ("Not enabled", "F8D7E8", "7B1E57"),
    ("Unconfirmed", "E7E6E6", "3A3A3A"), ("Expired or unused", "E4DFEC", "3F3151"),
    ("1 Inventory", "EDEDED", "3A3A3A"), ("2 TLS 1.3", "DDEBF7", "1F4E78"),
    ("3 CAs and roots of trust", "E4DFEC", "3F3151"), ("4 Certificates and signing", "F8D7E8", "7B1E57"),
    ("5 Updates", "D0F0EC", "0B5345"), ("6 Triage and detection", "FCE4D6", "843C0C"),
    ("Done", "C6EFCE", "006100"),
]
COLOUR_ID = {name: i for i, (name, _, _) in enumerate(PALETTE)}

# Hostnames on a front end that the cloud provider runs: how the name ends (a pattern that itself ends with a dot
# may sit anywhere in the name), the service, and who controls the TLS settings. The first match wins.
FRONT_ENDS = {
    "Azure": [
        (".azurewebsites.net", "App Service", "Provider"),
        (".azurecontainerapps.io", "Container Apps", "Provider"),
        (".azurefd.net", "Front Door", "Provider"),
        (".azureedge.net", "Azure CDN", "Provider"),
        (".azure-api.net", "API Management", "Provider"),
        (".redis.cache.windows.net", "Azure Cache for Redis", "Provider"),
        (".vault.azure.net", "Key Vault", "Provider"),
        (".core.windows.net", "Storage account", "Provider"),
        (".cloudapp.azure.com", "Public IP name", "You"),
    ],
    "AWS": [
        (".cloudfront.net", "CloudFront", "You"),
        (".elb.amazonaws.com", "Load balancer", "You"),
        (".execute-api.", "API Gateway", "You"),
        (".es.amazonaws.com", "OpenSearch", "You"),
        (".elasticbeanstalk.com", "Elastic Beanstalk", "You"),
        (".awsapprunner.com", "App Runner", "Provider"),
        (".amazonaws.com", "AWS service endpoint", "Provider"),
    ],
}
PROVIDER = {"Azure": "Microsoft", "AWS": "AWS"}
# What to do about TLS 1.0 and 1.1 where the usual step does not apply, by service.
OLD_TLS_STEP = {
    "CloudFront": "CloudFront fixes the minimum at TLSv1 on a cloudfront.net name. Serve the site from your own domain "
                  "name and certificate, then choose the security policy TLSv1.2_2021 or newer",
}
GROUPS = ["SecP384r1MLKEM1024", "X25519MLKEM768", "SecP256r1MLKEM768"]

_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
_LOOKS_ESCAPED = re.compile(r"_x([0-9A-Fa-f]{4})_")


# ---- cells ------------------------------------------------------------------------------------
def clean(value):
    """Text that is safe to put in a cell: no control characters, within Excel's length limit."""
    if value is None:
        return ""
    text = str(value).encode("utf-8", "replace").decode("utf-8")
    text = _ILLEGAL.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    if len(text) > CELL_LIMIT:
        text = text[:CELL_LIMIT] + " [cut]"
    return text


def xml_text(text):
    return escape(_LOOKS_ESCAPED.sub(r"_x005F_x\1_", text))


def col_letter(number):
    letters = ""
    while number:
        number, rest = divmod(number - 1, 26)
        letters = chr(65 + rest) + letters
    return letters


def text_cell(ref, value, style):
    """Every value is written as text, so nothing read from a results file can become a formula."""
    text = clean(value)
    if not text:
        return '<c r="%s" s="%d"/>' % (ref, style)
    keep = ' xml:space="preserve"' if text != text.strip() or "\n" in text or "  " in text else ""
    return '<c r="%s" s="%d" t="inlineStr"><is><t%s>%s</t></is></c>' % (ref, style, keep, xml_text(text))


def formula_cell(ref, formula, shown, style):
    return '<c r="%s" s="%d" t="str"><f>%s</f><v>%s</v></c>' % (ref, style, escape(formula), xml_text(shown))


def row_xml(number, cells, height=None):
    size = ' ht="%s" customHeight="1"' % height if height else ""
    return '<row r="%d"%s>%s</row>' % (number, size, "".join(cells))


# ---- one worksheet ----------------------------------------------------------------------------
def sheet_xml(spec, rows, first_data_row, last_row, selected, merges=()):
    ncols = len(spec["header"])
    last_col = col_letter(ncols)
    header_row = first_data_row - 1
    spare_end = max(last_row, header_row) + SPARE_ROWS
    freeze_rows, freeze_cols = spec.get("freeze", [1, 0])
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="%s">' % MAIN,
           '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>',
           '<dimension ref="A1:%s%d"/>' % (last_col, max(last_row, header_row))]

    top_left = "%s%d" % (col_letter(freeze_cols + 1), freeze_rows + 1)
    view = '<sheetViews><sheetView %sworkbookViewId="0">' % ('tabSelected="1" ' if selected else "")
    if freeze_cols:
        view += ('<pane xSplit="%d" ySplit="%d" topLeftCell="%s" activePane="bottomRight" state="frozen"/>'
                 '<selection pane="topRight"/><selection pane="bottomLeft"/>'
                 '<selection pane="bottomRight" activeCell="%s" sqref="%s"/>'
                 % (freeze_cols, freeze_rows, top_left, top_left, top_left))
    else:
        view += ('<pane ySplit="%d" topLeftCell="%s" activePane="bottomLeft" state="frozen"/>'
                 '<selection pane="bottomLeft" activeCell="%s" sqref="%s"/>' % (freeze_rows, top_left, top_left, top_left))
    out.append(view + "</sheetView></sheetViews>")
    out.append('<sheetFormatPr defaultRowHeight="15"/>')

    dates = set(spec.get("date_columns", []))
    out.append("<cols>" + "".join(
        '<col min="%d" max="%d" width="%s" style="%d" customWidth="1"/>'
        % (i, i, width, S_DATE if i in dates else S_TOP) for i, width in enumerate(spec["widths"], 1)) + "</cols>")
    out.append("<sheetData>" + "".join(rows) + "</sheetData>")

    if spec.get("filter"):
        out.append('<autoFilter ref="A%d:%s%d"/>' % (header_row, last_col, max(last_row, header_row)))
    if merges:
        out.append('<mergeCells count="%d">%s</mergeCells>'
                   % (len(merges), "".join('<mergeCell ref="%s"/>' % m for m in merges)))

    rule_number = 0
    validations = []
    for column, options in sorted(spec.get("dropdowns", {}).items(), key=lambda kv: int(kv[0])):
        letter = col_letter(int(column))
        cells = "%s%d:%s%d" % (letter, first_data_row, letter, spare_end)
        validations.append(
            '<dataValidation type="list" errorStyle="warning" allowBlank="1" showInputMessage="1" showErrorMessage="1" '
            'errorTitle="Not on the list" error="This value is not one of the choices for this column." sqref="%s">'
            '<formula1>"%s"</formula1></dataValidation>' % (cells, escape(",".join(options))))
        coloured = [(o, COLOUR_ID[o]) for o in options if o in COLOUR_ID]
        if int(column) == spec.get("done_column"):
            coloured = [("Yes", COLOUR_ID["Done"])]
        if coloured:
            rules = ""
            for option, colour in coloured:
                rule_number += 1
                rules += ('<cfRule type="cellIs" dxfId="%d" priority="%d" operator="equal"><formula>"%s"</formula></cfRule>'
                          % (colour, rule_number, escape(option)))
            out.append('<conditionalFormatting sqref="%s">%s</conditionalFormatting>' % (cells, rules))
    if validations:
        out.append('<dataValidations count="%d">%s</dataValidations>' % (len(validations), "".join(validations)))

    out.append('<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>')
    out.append('<pageSetup orientation="landscape" fitToHeight="0"/>')
    out.append("</worksheet>")
    return "".join(out)


def header_cells(spec, row):
    return [text_cell("%s%d" % (col_letter(i), row), title, S_HEADER) for i, title in enumerate(spec["header"], 1)]


def body_cells(spec, row, values):
    bold = spec.get("bold_column")
    done = spec.get("done_column")
    cells = []
    for i in range(1, len(spec["header"]) + 1):
        value = values[i - 1] if i - 1 < len(values) else ""
        style = S_BOLD if i == bold else S_CENTRE if i == done else S_BODY
        cells.append(text_cell("%s%d" % (col_letter(i), row), value, style))
    return cells


def checklist_sheet(spec, scan_note, selected):
    """Rows 1 to 5 are the notes from the master sheet, row 6 says what the scan filled in, row 7 is the header."""
    header_row = len(spec["top"]) + 2
    first, last = header_row + 1, header_row + len(spec["rows"])
    last_col = col_letter(len(spec["header"]))
    rows, merges = [], []
    notes = list(spec["top"]) + [["Scan results", scan_note]]
    for number, (label, text) in enumerate(notes, 1):
        cells = [text_cell("B%d" % number, label, S_LABEL)]
        if text is None:   # the Progress row
            formula = 'COUNTIF(A%d:A%d,"Yes")&" of "&COUNTA(C%d:C%d)&" checks done"' % (first, last, first, last)
            cells.append(formula_cell("C%d" % number, formula, "0 of %d checks done" % len(spec["rows"]), S_TOP))
            height = 15
        else:
            cells.append(text_cell("C%d" % number, text, S_TOP))
            height = 15 * max(1, int(math.ceil(len(text) / 230.0)))
        rows.append(row_xml(number, cells, height))
        merges.append("C%d:%s%d" % (number, last_col, number))
    rows.append(row_xml(header_row, header_cells(spec, header_row), 30))
    for offset, values in enumerate(spec["rows"]):
        rows.append(row_xml(first + offset, body_cells(spec, first + offset, [""] + list(values))))
    return sheet_xml(spec, rows, first, last, selected, merges)


def table_sheet(spec, data, selected):
    rows = [row_xml(1, header_cells(spec, 1), 30)]
    for offset, values in enumerate(data):
        rows.append(row_xml(2 + offset, body_cells(spec, 2 + offset, values)))
    return sheet_xml(spec, rows, 2, 1 + len(data), selected)


# ---- the fixed parts of the file --------------------------------------------------------------
def styles_xml():
    def font(extra=""):
        return '<font>%s<sz val="10"/><name val="Arial"/><family val="2"/></font>' % extra

    def xf(font_id, fill_id, border_id, align, number_format=0):
        return ('<xf numFmtId="%d" fontId="%d" fillId="%d" borderId="%d" xfId="0" applyFont="1" applyFill="1" '
                'applyBorder="1" applyAlignment="1"%s>%s</xf>'
                % (number_format, font_id, fill_id, border_id, ' applyNumberFormat="1"' if number_format else "", align))

    edge = '<%s style="thin"><color rgb="FFBFBFBF"/></%s>'
    top_wrap = '<alignment vertical="top" wrapText="1"/>'
    fonts = [font(), font("<b/>"), font('<b/><color rgb="FFFFFFFF"/>')]
    fills = ['<fill><patternFill patternType="none"/></fill>', '<fill><patternFill patternType="gray125"/></fill>',
             '<fill><patternFill patternType="solid"><fgColor rgb="FF1F3864"/><bgColor indexed="64"/></patternFill></fill>']
    borders = ["<border><left/><right/><top/><bottom/><diagonal/></border>",
               "<border>%s%s%s%s<diagonal/></border>" % tuple(edge % (s, s) for s in ("left", "right", "top", "bottom"))]
    cell_styles = [
        xf(0, 0, 0, '<alignment vertical="top"/>'),                                   # S_PLAIN
        xf(2, 2, 1, '<alignment horizontal="left" vertical="center" wrapText="1"/>'),  # S_HEADER
        xf(0, 0, 1, top_wrap),                                                        # S_BODY
        xf(1, 0, 0, '<alignment vertical="top"/>'),                                   # S_LABEL
        xf(0, 0, 0, top_wrap),                                                        # S_TOP
        xf(1, 0, 1, top_wrap),                                                        # S_BOLD
        xf(0, 0, 0, top_wrap, 14),                                                    # S_DATE (empty rows of date columns)
        xf(0, 0, 1, '<alignment horizontal="center" vertical="top"/>'),               # S_CENTRE
    ]
    colours = "".join(
        '<dxf><font><color rgb="FF%s"/></font><fill><patternFill><bgColor rgb="FF%s"/></patternFill></fill></dxf>'
        % (text, fill) for _, fill, text in PALETTE)
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<styleSheet xmlns="%s">' % MAIN
            + '<fonts count="%d">%s</fonts>' % (len(fonts), "".join(fonts))
            + '<fills count="%d">%s</fills>' % (len(fills), "".join(fills))
            + '<borders count="%d">%s</borders>' % (len(borders), "".join(borders))
            + '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            + '<cellXfs count="%d">%s</cellXfs>' % (len(cell_styles), "".join(cell_styles))
            + '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
            + '<dxfs count="%d">%s</dxfs>' % (len(PALETTE), colours)
            + "</styleSheet>")


def workbook_parts(template, sheets, created):
    names = [s["name"] for s in template["sheets"]]
    filters = []
    for index, (spec, (_, last_row, header_row)) in enumerate(zip(template["sheets"], sheets)):
        if spec.get("filter"):
            quoted = "'%s'" % spec["name"].replace("'", "''")
            filters.append('<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">%s!$A$%d:$%s$%d</definedName>'
                           % (index, escape(quoted), header_row, col_letter(len(spec["header"])), max(last_row, header_row)))
    workbook = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="%s" xmlns:r="%s">' % (MAIN, DOC_REL)
                + '<bookViews><workbookView xWindow="0" yWindow="0" windowWidth="28800" windowHeight="16000"/></bookViews>'
                + "<sheets>" + "".join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (escape(n), i, i)
                                       for i, n in enumerate(names, 1)) + "</sheets>"
                + ("<definedNames>%s</definedNames>" % "".join(filters) if filters else "")
                + '<calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>')
    count = len(names)
    workbook_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="%s">' % PKG_REL
                     + "".join('<Relationship Id="rId%d" Type="%s/worksheet" Target="worksheets/sheet%d.xml"/>' % (i, DOC_REL, i)
                               for i in range(1, count + 1))
                     + '<Relationship Id="rId%d" Type="%s/styles" Target="styles.xml"/></Relationships>' % (count + 1, DOC_REL))
    root_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="%s">' % PKG_REL
                 + '<Relationship Id="rId1" Type="%s/officeDocument" Target="xl/workbook.xml"/>' % DOC_REL
                 + '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/'
                   'core-properties" Target="docProps/core.xml"/></Relationships>')
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            "<dc:title>%s</dc:title><dc:creator>Post-quantum readiness scan</dc:creator>"
            '<dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created>'
            '<dcterms:modified xsi:type="dcterms:W3CDTF">%s</dcterms:modified></cp:coreProperties>'
            % (escape(template["name"]), created, created))
    office = "application/vnd.openxmlformats-officedocument.spreadsheetml"
    types = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
             '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             '<Default Extension="xml" ContentType="application/xml"/>'
             '<Override PartName="/xl/workbook.xml" ContentType="%s.sheet.main+xml"/>' % office
             + "".join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="%s.worksheet+xml"/>' % (i, office)
                       for i in range(1, count + 1))
             + '<Override PartName="/xl/styles.xml" ContentType="%s.styles+xml"/>' % office
             + '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
             + "</Types>")
    parts = [("[Content_Types].xml", types), ("_rels/.rels", root_rels), ("docProps/core.xml", core),
             ("xl/workbook.xml", workbook), ("xl/_rels/workbook.xml.rels", workbook_rels), ("xl/styles.xml", styles_xml())]
    parts += [("xl/worksheets/sheet%d.xml" % i, xml) for i, (xml, _, _) in enumerate(sheets, 1)]
    return parts


# ---- scan results -----------------------------------------------------------------------------
def read_csv(path):
    if not os.path.isfile(path):
        return []
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        return [row for row in csv.reader(handle) if any(cell.strip() for cell in row)]


def scan_rows(folder, width):
    rows = read_csv(os.path.join(folder, "first-pass-findings.csv"))
    if rows and rows[0][:2] == ["Priority", "Resource"]:
        rows = rows[1:]
    return [(row + [""] * width)[:width] for row in rows if row[0] in PRIORITIES]


def read_manifest(folder):
    try:
        with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, ValueError):
        manifest = {}
    return manifest if isinstance(manifest, dict) else {}


def platform_of(folder):
    """AWS or Azure: from the manifest the scan wrote, or failing that from the name of the folder."""
    said = "%s %s" % (read_manifest(folder).get("scan", ""), os.path.basename(os.path.abspath(folder)))
    return "AWS" if re.search(r"(?i)\baws\b", said.replace("-", " ")) else "Azure"


def front_end(host, platform):
    for pattern, name, who in FRONT_ENDS.get(platform, []):
        if host.endswith(pattern) or (pattern.endswith(".") and pattern in host):
            return name, who
    return "Custom hostname", "You"


def handshake_rows(folder, platform):
    """One Findings row per host the handshake test tried."""
    table = read_csv(os.path.join(folder, "tls-handshake-results.csv"))
    if len(table) < 2:
        return []
    names = table[0]
    found = []
    for line in table[1:]:
        h = dict(zip(names, line + [""] * len(names)))
        host = h.get("host", "").strip().lower()
        if not host:
            continue
        service, control = front_end(host, platform)
        status = h.get("post_quantum_status") or "Unconfirmed"
        accepted = [g for g in GROUPS if h.get(g) == "yes"]
        versions = [label for key, label in (("tls_1_3", "1.3"), ("tls_1_2", "1.2"), ("tls_1_1", "1.1"), ("tls_1_0", "1.0"))
                    if h.get(key) == "yes"]
        old_tls = h.get("tls_1_0") == "yes" or h.get("tls_1_1") == "yes"
        reached = h.get("reachable") == "yes" and bool(h.get("tls_version"))

        crypto, steps = [], []
        if reached:
            crypto.append("Negotiated %s with %s" % (h.get("tls_version"), h.get("cipher") or "an unnamed cipher"))
            if versions:
                crypto.append("TLS versions accepted: " + ", ".join(versions))
            if accepted:
                crypto.append("Hybrid groups accepted: " + ", ".join(accepted))
            elif status == "Quantum-vulnerable":
                crypto.append("No hybrid post-quantum group accepted (key exchange %s)"
                              % (h.get("key_exchange_this_client_got") or "classical"))
            else:
                crypto.append("Hybrid groups not tested")
            if h.get("certificate_key"):
                crypto.append("Certificate %s, %s, expires %s"
                              % (h.get("certificate_key"), h.get("certificate_signature") or "signature unknown",
                                 " ".join(h.get("certificate_expires", "").split()) or "unknown"))
        else:
            crypto.append("No TLS handshake from where the test ran")

        if old_tls:
            steps.append(OLD_TLS_STEP.get(service, "Turn off TLS 1.0 and 1.1 by raising the minimum TLS version"))
        if reached and h.get("tls_1_3") == "no":
            steps.append("Turn on TLS 1.3")
        if not reached:
            steps.append(h.get("note") or "Test again from a machine that can reach this host")
        elif status == "PQ hybrid on" and h.get("meets_nsa_key_size") == "yes":
            steps.append("Key exchange meets NSA's size. The certificate is still classical, so track it with the certificates")
        elif status == "PQ hybrid on" and control == "Provider":
            steps.append("Key exchange is post-quantum but below NSA's size (ML-KEM-768). %s runs this front end, so "
                         "record it and track %s's rollout. The certificate is still classical"
                         % (PROVIDER[platform], PROVIDER[platform]))
        elif status == "PQ hybrid on":
            steps.append("Key exchange is post-quantum but below NSA's size (ML-KEM-768). Select SecP384r1MLKEM1024 where "
                         "the service offers it. The certificate is still classical")
        elif status == "Quantum-vulnerable" and control == "Provider":
            steps.append("%s runs this front end and offers no setting for key exchange groups. Record it and "
                         "track %s's rollout" % (PROVIDER[platform], PROVIDER[platform]))
        elif status == "Quantum-vulnerable":
            steps.append("Choose a TLS policy with a hybrid post-quantum group where the service offers one. If it "
                         "offers none, record the gap and track the service")
        else:
            steps.append("Run the handshake test again on a machine with OpenSSL 3.5 or later")

        # Old TLS versions rank Medium, the same as the scans' own rules for a minimum version that is set too low.
        if old_tls:
            priority = "Medium"
        elif not reached or status == "PQ hybrid on":
            priority = "Low"
        else:
            priority = "Medium"
        port = h.get("port", "443")
        note = "Source: tls-handshake-results.csv"
        if h.get("post_quantum_tested_with"):
            note += ". Post-quantum test with: " + h["post_quantum_tested_with"]
        found.append([priority, host if port in ("", "443") else "%s:%s" % (host, port), status, ". ".join(crypto),
                      ". ".join(steps), "2 TLS 1.3", platform, service, "", "", control, "", "", "", "", "", "", note])
    return found


def scan_note(folder, platform, handshake):
    """What one results folder holds, as sentences for row 6 of the Checklist tab, and when its scan finished."""
    manifest = read_manifest(folder)
    try:
        with open(os.path.join(folder, "errors.log"), encoding="utf-8", errors="replace") as handle:
            failed = sum(1 for line in handle if line.strip())
    except OSError:
        failed = 0
    created = str(manifest.get("finished", ""))
    if not re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", created):
        created = ""
    version = str(manifest.get("version", ""))
    if not re.match(r"^[0-9A-Za-z.-]{1,20}$", version):
        version = ""
    first = "%s scan%s%s." % (platform, " finished " + created[:10] if created else "",
                              " (scan version %s)" % version if version else "")
    rest = []
    if os.path.isfile(os.path.join(folder, "tls-handshake-results.csv")):
        rest.append("Rows the handshake test added: %d." % len(handshake))
    else:
        rest.append("The handshake test has not been run, so no hostname has been tested from the outside yet.")
    if failed:
        rest.append("Steps that failed: %d. They are listed in errors.log, and those parts are not covered." % failed)
    return first, rest, created


# ---- main -------------------------------------------------------------------------------------
def build(template, folders=()):
    by_name = dict((s["name"], s) for s in template["sheets"])
    findings, note = [], "None yet. scan.sh writes a copy of this workbook with its findings on the Findings tab."
    created = template.get("snapshot", "2026-01-01") + "T00:00:00Z"
    counts = [0, 0]
    if folders:
        said, finished_at = [], []
        for folder in folders:
            platform = platform_of(folder)
            scan = scan_rows(folder, len(by_name["Findings"]["header"]))
            handshake = handshake_rows(folder, platform)
            findings += scan + handshake
            counts[0] += len(scan)
            counts[1] += len(handshake)
            first, rest, finished = scan_note(folder, platform, handshake)
            said.append((first, rest))
            if finished:
                finished_at.append(finished)
        findings.sort(key=lambda row: PRIORITIES.index(row[0]))
        count = dict((p, sum(1 for row in findings if row[0] == p)) for p in PRIORITIES)
        total = "Rows on the Findings tab: %d (%d high, %d medium, %d low)." % (len(findings), count["High"],
                                                                              count["Medium"], count["Low"])
        if len(said) == 1:
            parts = [said[0][0], total] + said[0][1]
        else:
            parts = [sentence for first, rest in said for sentence in [first] + rest] + [total]
        parts.append("Owner, Target date and the yes or no columns are left for you. "
                     "MANUAL-CHECKS.md lists what the scan cannot see.")
        note = " ".join(parts)
        created = max(finished_at) if finished_at else created
    sheets = []
    for index, spec in enumerate(template["sheets"]):
        if "top" in spec:
            header_row = len(spec["top"]) + 2
            sheets.append((checklist_sheet(spec, note, index == 0), header_row + len(spec["rows"]), header_row))
        else:
            data = findings if spec["name"] == "Findings" else spec["rows"]
            sheets.append((table_sheet(spec, data, index == 0), 1 + len(data), 1))
    return workbook_parts(template, sheets, created), tuple(counts)


def write(parts, path):
    temporary = path + ".tmp"
    with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, text.encode("utf-8"))
    os.replace(temporary, path)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description="Write the Post-Quantum Readiness Checklist as an Excel workbook.")
    parser.add_argument("--results", action="append", default=[],
                        help="scan results folder; its findings go on the Findings tab. Give it once for each scan "
                             "to put several scans in one workbook")
    parser.add_argument("--out", help="file to write (default: %s in the first results folder)" % FILE_NAME)
    parser.add_argument("--template", default=os.path.join(here, "checklist-template.json"))
    args = parser.parse_args()
    if not args.results and not args.out:
        parser.error("give --results FOLDER, --out FILE, or both")
    for folder in args.results:
        if not os.path.isdir(folder):
            parser.error("no results folder at %s" % folder)
    with open(args.template, encoding="utf-8") as handle:
        template = json.load(handle)
    parts, (from_scan, from_handshake) = build(template, args.results)
    path = args.out or os.path.join(args.results[0], FILE_NAME)
    write(parts, path)
    if args.results:
        print("%s: %d findings from the scan, %d from the handshake test" % (path, from_scan, from_handshake))
    else:
        print("%s: blank checklist" % path)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError) as problem:
        sys.exit("make-workbook: %s" % problem)
