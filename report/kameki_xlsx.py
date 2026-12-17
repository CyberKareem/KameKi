"""Remediation workbook writer, styled to match the Clone Systems deliverable."""
import branding
from openpyxl import Workbook
from openpyxl.worksheet.cell_range import MultiCellRange
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

# Header fills take the configured accent. Severity red and orange are not
# configurable: they carry meaning rather than brand, and a reader who has
# seen one report should read the next one the same way.
# Header rows carry the brand blue with white type, matching the PDF tables.
BLUE = 'FF' + branding.BRAND_ACCENT.lstrip('#').upper()
GREY = 'FFDDDDDD'
RED = 'FFF90101'
ORANGE = 'FFF88D24'
# Low-severity cells are filled behind DARK text, so they take a tint of the
# brand blue rather than the blue itself: the saturated value is unreadable
# under black type and would be indistinguishable from a header row.
TEAL = 'FFD6DEFF'
WHITE = 'FFFFFFFF'

FILL = {
    'HIGH': PatternFill('solid', fgColor=RED),
    'MEDIUM': PatternFill('solid', fgColor=ORANGE),
    'LOW': PatternFill('solid', fgColor=TEAL),
}
F_BLUE = PatternFill('solid', fgColor=BLUE)
F_GREY = PatternFill('solid', fgColor=GREY)

# A workbook font is a NAME reference that Excel resolves when the file is
# opened, not an embedded face, so the deliverable can simply ask for Segoe UI
# and get the real thing on any Windows or Mac Office host. (The PDFs cannot:
# they must embed, so they use Selawik, Microsoft's metric-compatible open
# substitute. See kameki_pdf.py.)
ARIAL = branding.WORKBOOK_FONT
THIN = Side(style='thin', color='FFB0B0B0')
BOX = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)

WRAP_L = Alignment(horizontal='left', vertical='center', wrap_text=True)
WRAP_C = Alignment(horizontal='center', vertical='center', wrap_text=True)
WRAP_TL = Alignment(horizontal='left', vertical='top', wrap_text=True)


# openpyxl copies style objects per assignment, so building a fresh Font for
# every one of the ~130k cells in the the first scope workbook dominates runtime.
# Fonts are interned here instead.
_FONT_CACHE = {}

# openpyxl validates every new merge against the ranges already registered on
# the sheet, which is quadratic once a sheet holds tens of thousands of them
# (the the first scope remediation worksheet holds about twenty thousand). Ranges are
# accumulated here and registered in one pass by flush_merges().
_PENDING_MERGES = {}


def _merge(ws, r1, c1, r2, c2):
    _PENDING_MERGES.setdefault(id(ws), (ws, []))[1].append(
        f'{get_column_letter(c1)}{r1}:{get_column_letter(c2)}{r2}')


def flush_merges():
    for ws, ranges in _PENDING_MERGES.values():
        ws.merged_cells = MultiCellRange(ranges)
    _PENDING_MERGES.clear()


def _font(bold, size, color):
    key = (bold, size, color)
    f = _FONT_CACHE.get(key)
    if f is None:
        f = Font(name=ARIAL, size=size, bold=bold, color=color)
        _FONT_CACHE[key] = f
    return f


def _set(ws, row, col, value, *, bold=False, size=11, fill=None, color=None,
         align=WRAP_L, border=True):
    c = ws.cell(row=row, column=col, value=value)
    c.font = _font(bold, size, color or 'FF000000')
    if fill is not None:
        c.fill = fill
    c.alignment = align
    if border:
        c.border = BOX
    return c


def _banner(ws, row, text, ncols=10, size=14):
    _merge(ws, row, 1, row, ncols)
    _set(ws, row, 1, text, bold=True, size=size, fill=F_BLUE, color=WHITE,
         align=WRAP_L)
    for col in range(2, ncols + 1):
        ws.cell(row=row, column=col).fill = F_BLUE
        ws.cell(row=row, column=col).border = BOX
    ws.row_dimensions[row].height = 22


DETAIL_HEADERS = [
    'Component', 'Hostname', 'Operating System',
    'Detected Open Ports, Services/Protocols', 'Summary', 'Severity Level',
    'CVSS Score', 'CVSS v3 Score', 'CVSS v3 Version', 'CVE Number',
    'Vulnerability Detection Result', 'Impact', 'Solution',
    'Affected Software/OS', 'Detection Reliability', 'Vulnerability Insight',
    'References', 'Scan',
]
DETAIL_WIDTHS = [25, 25, 20, 20, 40, 8, 8, 15, 40, 40, 40, 40, 40, 40, 40,
                 20, 60, 15.4]


def write_remediation_detail(ws, findings, scan_name):
    ws.title = 'Remediation Detail'
    for i, h in enumerate(DETAIL_HEADERS, 1):
        _set(ws, 1, i, h, bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
        ws.column_dimensions[get_column_letter(i)].width = DETAIL_WIDTHS[i - 1]
    ws.freeze_panes = 'A2'
    r = 2
    for f in findings:
        row = [
            f['ip'], f.get('hostname') or '-', f.get('os') or '-',
            f.get('port_label') or '', f.get('summary') or '',
            f['severity'], _num(f.get('cvss_v2_score')),
            _num(f.get('cvss_v3_score')), f.get('cvss_v3_vector') or '',
            f.get('cve') or 'NOCVE', f.get('detection_result') or '',
            f.get('impact') or '', f.get('solution') or '',
            f.get('affected') or '', f.get('detection_reliability') or '',
            f.get('insight') or '', _refs(f), scan_name,
        ]
        for i, v in enumerate(row, 1):
            _set(ws, r, i, v, align=WRAP_TL, border=False)
        ws.cell(row=r, column=6).font = _font(True, 11, 'FF000000')
        r += 1
    ws.auto_filter.ref = f'A1:{get_column_letter(len(DETAIL_HEADERS))}{max(r - 1, 1)}'


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return ''


def _refs(f):
    out = []
    if f.get('detection_name'):
        out.append(f"Details: {f['detection_name']}")
    if f.get('detection_id'):
        out.append(f"Check: {f['detection_id']}")
    if f.get('cvss_v2_vector'):
        out.append(f"CVSS v2 Vector: ({f['cvss_v2_vector']})")
    if f.get('cvss_v3_vector'):
        out.append(f"CVSS v3 Vector: {f['cvss_v3_vector']}")
    out.append(f"CVE: {f.get('cve') or 'NOCVE'}")
    if f.get('cwe'):
        out.append(f"CWE: {f['cwe']}")
    for ref in (f.get('references') or [])[:6]:
        out.append(ref)
    if f.get('evidence_file'):
        out.append(f"Evidence: {f['evidence_file']}")
    return '\n'.join(out)


def write_remediation_worksheet(ws, by_host, totals, scan_date, host_meta):
    ws.title = 'Remediation'
    for i, w in enumerate([15, 15, 15, 15, 15, 30, 30, 25, 20, 40], 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.row_dimensions[1].height = 90
    ws.row_dimensions[2].height = 90
    _merge(ws, 2, 1, 2, 10)
    _set(ws, 2, 1, 'REMEDIATION WORKSHEET', bold=True, size=24, align=WRAP_C,
         border=False)

    r = 3
    _banner(ws, r, 'SCAN - SUMMARY')
    r += 1
    r = _summary_rows(ws, r, scan_date, totals['high'], totals['medium'])

    for ip in sorted(by_host, key=_ipkey):
        items = by_host[ip]
        meta = host_meta.get(ip, {})
        label = f"{ip} ({meta.get('hostname') or '-'})"
        _banner(ws, r, f'{label} - SUMMARY')
        r += 1
        hi = sum(1 for f in items if f['severity'] == 'HIGH')
        me = sum(1 for f in items if f['severity'] == 'MEDIUM')
        r = _summary_rows(ws, r, scan_date, hi, me)
        _banner(ws, r, f'{label} - DETAIL')
        r += 1
        for f in items:
            r = _finding_block(ws, r, f)
    return r


def _summary_rows(ws, r, scan_date, high, medium):
    _set(ws, r, 1, 'DATE', bold=True, fill=F_GREY, align=WRAP_C)
    _set(ws, r, 2, None, fill=F_GREY, align=WRAP_C)
    _set(ws, r, 3, 'HIGH', bold=True, fill=FILL['HIGH'], align=WRAP_C)
    _set(ws, r, 4, 'MEDIUM', bold=True, fill=FILL['MEDIUM'], align=WRAP_C)
    _set(ws, r, 5, 'TOTAL', bold=True, fill=F_GREY, align=WRAP_C)
    _merge(ws, r, 6, r, 10)
    _set(ws, r, 6, 'HOST NOTES / INSTRUCTIONS', bold=True, fill=F_GREY,
         align=WRAP_L)
    for col in range(7, 11):
        ws.cell(row=r, column=col).fill = F_GREY
        ws.cell(row=r, column=col).border = BOX
    r += 1
    _set(ws, r, 1, scan_date, align=WRAP_C)
    _set(ws, r, 2, None, align=WRAP_C)
    _set(ws, r, 3, high, align=WRAP_C)
    _set(ws, r, 4, medium, align=WRAP_C)
    _set(ws, r, 5, high + medium, align=WRAP_C)
    _merge(ws, r, 6, r, 10)
    _set(ws, r, 6, None, align=WRAP_L)
    for col in range(7, 11):
        ws.cell(row=r, column=col).border = BOX
    return r + 1


def _finding_block(ws, r, f):
    # header row 1
    _set(ws, r, 1, 'SEVERITY', bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
    _set(ws, r, 2, 'CVE / PORT', bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
    _merged_header(ws, r, 3, 5, 'SUMMARY')
    _merged_header(ws, r, 6, 7, 'IMPACT')
    _set(ws, r, 8, 'ASSIGNED', bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
    _set(ws, r, 9, 'STATUS', bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
    _set(ws, r, 10, 'NOTES', bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
    r += 1
    # data row 1
    sev = f['severity']
    score = f.get('cvss_v2_score')
    _set(ws, r, 1, f"{sev}\n{score if score is not None else ''}", bold=True,
         fill=FILL.get(sev), align=WRAP_C)
    _set(ws, r, 2, f"{f.get('cve') or 'NOCVE'}\n{f.get('port_label') or ''}",
         align=WRAP_C)
    _merged_value(ws, r, 3, 5, f.get('summary') or '')
    _merged_value(ws, r, 6, 7, f.get('impact') or '')
    _set(ws, r, 8, None, align=WRAP_L)
    _set(ws, r, 9, f.get('status') or 'OPEN', align=WRAP_C)
    _set(ws, r, 10, None, align=WRAP_L)
    ws.row_dimensions[r].height = 102
    r += 1
    # header row 2
    _set(ws, r, 1, None, fill=F_BLUE, align=WRAP_C)
    _set(ws, r, 2, None, fill=F_BLUE, align=WRAP_C)
    _merged_header(ws, r, 3, 5, 'SOLUTION')
    _merged_header(ws, r, 6, 7, 'VULNERABILITY INSIGHT')
    _merged_header(ws, r, 8, 10, 'REFERENCES')
    r += 1
    # data row 2
    _set(ws, r, 1, None, align=WRAP_C)
    _set(ws, r, 2, None, align=WRAP_C)
    _merged_value(ws, r, 3, 5, f.get('solution') or '')
    _merged_value(ws, r, 6, 7, f.get('insight') or '')
    _merged_value(ws, r, 8, 10, _refs(f))
    ws.row_dimensions[r].height = 102
    return r + 1


def _merged_header(ws, r, c1, c2, text):
    _merge(ws, r, c1, r, c2)
    _set(ws, r, c1, text, bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
    for col in range(c1 + 1, c2 + 1):
        ws.cell(row=r, column=col).fill = F_BLUE
        ws.cell(row=r, column=col).border = BOX


def _merged_value(ws, r, c1, c2, text):
    _merge(ws, r, c1, r, c2)
    _set(ws, r, c1, text, align=WRAP_TL)
    for col in range(c1 + 1, c2 + 1):
        ws.cell(row=r, column=col).border = BOX


def write_asset_summary(ws, assets):
    """Every live host, including those where nothing answered.

    A host dropped from this sheet for having no open port is indistinguishable
    from a host that was never in scope, so each one is listed with what was
    actually observed and a note saying why the row is empty.
    """
    ws.title = 'Asset Summary'
    cols = ['Host', 'Hostname', 'Detected Open Ports', 'Note']
    for i, (h, w) in enumerate(zip(cols, [25, 40, 70, 60]), 1):
        _set(ws, 1, i, h, bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = 'A2'
    r = 2
    for a in assets:
        _set(ws, r, 1, a['ip'], align=WRAP_L, border=False)
        _set(ws, r, 2, a.get('hostname') or '-', align=WRAP_L, border=False)
        _set(ws, r, 3, a.get('ports') or 'none observed', align=WRAP_TL,
             border=False)
        _set(ws, r, 4, a.get('note') or '', align=WRAP_TL, border=False)
        r += 1


INVENTORY_HEADERS = [
    'Host', 'Hostname', 'Port', 'Service', 'Version', 'Matched CPE',
    'CVE Number', 'CVSS Score', 'Severity', 'Public Exploit Referenced',
    'Build-Level Match', 'Advisory',
]
INVENTORY_WIDTHS = [16, 22, 10, 16, 30, 34, 18, 11, 11, 22, 16, 44]


def write_cve_inventory(ws, rows):
    """Flat per-CVE listing.

    The finding sheets report one row per component, because that is the unit
    of remediation. This sheet keeps the underlying per-CVE detail so a
    CVE-keyed tracking system still has everything it needs.
    """
    ws.title = 'CVE Inventory'
    for i, h in enumerate(INVENTORY_HEADERS, 1):
        _set(ws, 1, i, h, bold=True, fill=F_BLUE, color=WHITE, align=WRAP_C)
        ws.column_dimensions[get_column_letter(i)].width = INVENTORY_WIDTHS[i - 1]
    ws.freeze_panes = 'A2'
    if not rows:
        _set(ws, 2, 1,
             'No CVE data. No service announced a version during this '
             'assessment, so there was nothing to match against a '
             'vulnerability database. This is an absence of measurement, not '
             'an absence of vulnerabilities; see the coverage findings in the '
             'Vulnerability Assessment report.',
             align=WRAP_L, border=False)
        return
    r = 2
    for x in sorted(rows, key=lambda d: (_ipkey(d['ip']), -d['score'], d['cve'])):
        vals = [x['ip'], x.get('hostname') or '-', x['port'], x['service'],
                x['version'], x['cpe'], x['cve'], float(x['score']),
                x['severity'], x['exploit'], x['match_precise'], x['advisory']]
        for i, v in enumerate(vals, 1):
            _set(ws, r, i, v, align=WRAP_TL, border=False)
        ws.cell(row=r, column=9).font = _font(True, 11, 'FF000000')
        r += 1
    ws.auto_filter.ref = f'A1:{get_column_letter(len(INVENTORY_HEADERS))}{max(r - 1, 1)}'


def _ipkey(ip):
    try:
        return tuple(int(x) for x in ip.split('.'))
    except ValueError:
        return (999, 999, 999, 999)


def build_workbook(path, findings_hm, by_host, totals, scan_date, scan_name,
                   host_meta, assets, cve_inventory=()):
    wb = Workbook()
    write_remediation_detail(wb.active, findings_hm, scan_name)
    write_remediation_worksheet(wb.create_sheet('Remediation'), by_host, totals,
                                scan_date, host_meta)
    write_asset_summary(wb.create_sheet('Asset Summary'), assets)
    # Always created, even with nothing in it. The README names four sheets, so
    # a missing one reads as a broken workbook, and an empty one with its
    # headers in place says plainly that there was no CVE data to list.
    write_cve_inventory(wb.create_sheet('CVE Inventory'), cve_inventory)
    flush_merges()
    wb.save(path)
    return path
