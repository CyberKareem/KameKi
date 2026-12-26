"""The three PDF deliverables: Executive VRMS, Vulnerability Summary,
Vulnerability Assessment."""
from kameki_pdf import (BAND_DK, CONTENT_W, FONT, FONT_B, FONT_O, INK,
                        MARGIN_B, MARGIN_L, MARGIN_R, MUTED, PAGE_W, RULE,
                        SEV, Report, wrap)

SEV_ORDER = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}


def band(score):
    if score >= 700:
        return 'High'
    if score >= 400:
        return 'Medium'
    return 'Low'


def _cve_cell(ctx, key):
    """A CVE statistic, or a plain statement that it was never measured.

    Two ways it can be unmeasured: no service announced a version, or versions
    were read but no CVE source reached the generator. Either way a bare 0 in
    a statistics tile reads as "we looked and found none".
    """
    if (ctx.get('versions_obtained', True)
            and ctx.get('cve_source_present', True)):
        return ctx[key]
    return 'Not assessed'


def risk_label(score):
    # None means the host was reached by discovery and nothing else. Printing
    # "Low (0)" there would report an absence of measurement as a clean result.
    if score is None:
        return 'Not assessed'
    return f'{band(score)} ({int(round(score))})'


def ipkey(ip):
    try:
        return tuple(int(x) for x in ip.split('.'))
    except (ValueError, AttributeError):
        return (999, 999, 999, 999)


# ==========================================================================
# 1. Executive VRMS
# ==========================================================================
def build_executive(ctx, path):
    r = Report(path, 'Executive VRMS', ctx['org'], ctx['audited'])
    r.cover()
    r.h1('Executive Summary')
    r.para(ctx['exec_narrative'])
    r.gap(6)

    os_items = ctx['os_breakdown'][:6] or [('Not determined', ctx['live'])]
    r.stat_cards([
        ('Statistics', [
            ('Scanned IP Addresses', ctx['supplied']),
            ('Live Assets', ctx['live']),
            ('Assets With Findings', ctx['assets_with_findings']),
            ('Total Vulnerabilities', ctx['total_hm']),
            ('Avg High+Medium per Affected Asset', ctx['avg_per_asset']),
            ('Avg Asset Risk Score', f"{ctx['avg_risk']} / 1000"),
        ]),
        ('Total Vulnerabilities', [
            # Material only. The narrative beside this card counts the same
            # way, and quoting the raw Low band here (651 against 34 on
            # the client, 17 December 2026) contradicted it on the same page.
            ('High', ctx['high']),
            ('Medium', ctx['medium']),
            ('Low', ctx.get('material_low', ctx['low'])),
            ('Attack Surface Inventory', ctx.get('inventory_total', 0)),
            ('Coverage and Process', ctx.get('coverage_total', 0)),
            # A CVE count is only a measurement if some service announced a
            # version. Where none did, printing 0 claims the estate is clear
            # of known vulnerabilities when nothing was ever compared.
            ('Distinct CVEs (all sources)', _cve_cell(ctx, 'distinct_cves')),
            ('CVE Instances Behind Them', _cve_cell(ctx, 'cve_instance_count')),
            ('Endpoints With Public Exploit', _cve_cell(ctx, 'exploit_count')),
        ]),
        ('Operating Systems Discovered', os_items),
    ])

    r.h2('Severity Distribution')
    r.severity_bar(ctx['high'], ctx['medium'],
                   ctx.get('material_low', ctx['low']))

    r.h1('Highest-Risk Assets')
    rows = [[h['ip'], h['hostname'] or '-', h['high'], h['medium'], h['low'],
             risk_label(h['risk'])] for h in ctx['top_hosts'][:14]]
    r.table(['IP Address', 'Asset Name', 'High', 'Medium', 'Low', 'Risk Score'],
            rows, [110, 250, 70, 80, 80, 120],
            aligns=['l', 'l', 'r', 'r', 'r', 'r'])

    r.h1('Assessment Coverage and Confidence')
    r.para(ctx['coverage_narrative'])
    r.gap(4)
    r.table(['Coverage Measure', 'Result', 'Effect on Confidence'],
            ctx['coverage_rows'], [230, 130, 413],
            aligns=['l', 'r', 'l'])

    if ctx.get('coverage_rollup'):
        r.h2('Coverage and Process Findings')
        r.para('These are recorded as Low in the vulnerability tables because '
               'they are not CVSS-scorable weaknesses. That band understates '
               'them: each one describes part of the estate this assessment '
               'could not see, and they should be read before any conclusion '
               'is drawn from the scored findings.',
               font=FONT_O, color=MUTED, size=8.0)
        r.gap(4)
        r.table(['Coverage Finding', 'Hosts Affected'],
                [[c['name'], c['hosts']] for c in ctx['coverage_rollup']],
                [623, 150], aligns=['l', 'r'])

    if ctx.get('inventory_rollup'):
        r.h2('Attack Surface Inventory')
        r.para('These record what each host exposes, not a weakness in it: a '
               'port answered, a banner was read, a host replied to '
               'discovery. They are rolled up here instead of being counted '
               'as findings, because an inventory of the estate is not a '
               'defect in it. They are retained because they are the evidence '
               'of how far this assessment reached.',
               font=FONT_O, color=MUTED, size=8.0)
        r.gap(4)
        r.table(['Inventory Record', 'Hosts', 'Instances'],
                [[c['name'], c['hosts'], c['total']]
                 for c in ctx['inventory_rollup']],
                [543, 120, 110], aligns=['l', 'r', 'r'])

    r.h1('Recommended Priorities')
    for i, item in enumerate(ctx['priorities'], 1):
        r.para(f'{i}.  {item}', indent=4)
        r.gap(2)
    r.finish()
    return path


# ==========================================================================
# 2. Vulnerability Summary
# ==========================================================================
def build_summary(ctx, path):
    r = Report(path, 'Vulnerability Summary', ctx['org'], ctx['audited'])
    r.cover()

    r.h1('Part 1. Scan Information')
    r.kv_block([
        ('Organization Scanned:', ctx['org']),
        ('Scope:', ctx['scope_label']),
        ('Scan Start Date:', ctx['scan_start']),
        ('Scan Completion Date:', ctx['scan_end']),
        ('Scan Profile(s):', ctx['profile_name']),
        ('Scan Profile Description:', ctx['profile_desc']),
        ('Assessment Tooling:', ctx['tooling']),
        ('Result Summary:', ctx['result_summary']),
    ], key_w=165)
    r.gap(6)

    r.h1('Part 2. Live Host Summary')
    r.para('Hosts are ordered by risk score. Risk score is the highest CVSS '
           'score observed on the host, expressed on a 0-1000 scale.',
           font=FONT_O, color=MUTED, size=8.0)
    r.gap(4)
    r.running_head('Part 2. Live Host Summary (continued)')
    rows = [[h['ip'], h['hostname'] or '-', h['high'], h['medium'], h['low'],
             risk_label(h['risk'])] for h in ctx['hosts_with_findings']]
    r.table(['IP Address', 'Asset Name', 'High', 'Medium', 'Low', 'Risk Score'],
            rows, [110, 250, 70, 80, 80, 120],
            aligns=['l', 'l', 'r', 'r', 'r', 'r'],
            row_colors=lambda ri, ci: (
                SEV['HIGH'] if ci == 5 and (ctx['hosts_with_findings'][ri]['risk'] or 0) >= 700
                else SEV['MEDIUM'] if ci == 5 and (ctx['hosts_with_findings'][ri]['risk'] or 0) >= 400
                else None))
    r.clear_running_head()

    r.h1('Part 3. Services and Ports')
    r.running_head('Part 3. Services and Ports (continued)')
    rows = [[h['ip'], h['hostname'] or '-', h['ports']]
            for h in ctx['service_rows']]
    r.table(['IP Address', 'Asset Name', 'Services (Ports)'], rows,
            [110, 200, 463], aligns=['l', 'l', 'l'])
    r.clear_running_head()

    r.h1('Part 4. Top Vulnerabilities in Your Environment')
    rows = [[t['name'], t['hosts'], t['total'], f"{t['risk']:.1f}", t['severity']]
            for t in ctx['top_vulns']]
    r.table(['Vulnerability Name', 'Affected Hosts', 'Total', 'Risk',
             'Severity'], rows, [413, 100, 80, 80, 100],
            aligns=['l', 'r', 'r', 'r', 'c'],
            row_colors=lambda ri, ci: (
                SEV.get(ctx['top_vulns'][ri]['severity']) if ci == 4 else None))

    r.h1('Part 5. Most Affected Components')
    r.para('Service CVE findings are reported once per host and component, '
           'because a single upgrade clears every CVE attributed to that '
           'component. "Build Unconfirmed" counts the instances where the '
           'vulnerability database matched a release line rather than a '
           'specific build, so the CVE count for those is an upper bound. '
           'The per-CVE detail is in the CVE Inventory sheet of the '
           'remediation workbook.', font=FONT_O, color=MUTED, size=8.0)
    r.gap(4)
    rows = [[t['name'], t['hosts'], t['cves'], t['high'], t['medium'],
             f"{t['risk']:.1f}"] for t in ctx['top_components']]
    r.table(['Component', 'Hosts', 'Distinct CVEs', 'Findings',
             'Build Unconfirmed', 'Max Risk'], rows, [303, 70, 100, 80, 130, 90],
            aligns=['l', 'r', 'r', 'r', 'r', 'r'])

    r.h1('Part 6. Assessment Coverage')
    r.para(ctx['coverage_narrative'])
    r.gap(4)
    r.table(['Coverage Measure', 'Result', 'Effect on Confidence'],
            ctx['coverage_rows'], [230, 130, 413], aligns=['l', 'r', 'l'])

    if ctx.get('coverage_rollup'):
        r.h2('Coverage and Process Findings Recorded')
        r.para('Listed as Low in the vulnerability tables because they are '
               'not CVSS-scorable weaknesses. Each describes part of the '
               'estate this assessment could not see.',
               font=FONT_O, color=MUTED, size=8.0)
        r.gap(4)
        r.table(['Coverage Finding', 'Hosts Affected', 'Instances'],
                [[c['name'], c['hosts'], c['total']]
                 for c in ctx['coverage_rollup']],
                [543, 120, 110], aligns=['l', 'r', 'r'])

    if ctx.get('inventory_rollup'):
        r.h2('Attack Surface Inventory Recorded')
        r.para('What each host exposes rather than what is wrong with it. '
               'Rolled up here rather than counted as findings.',
               font=FONT_O, color=MUTED, size=8.0)
        r.gap(4)
        r.table(['Inventory Record', 'Hosts', 'Instances'],
                [[c['name'], c['hosts'], c['total']]
                 for c in ctx['inventory_rollup']],
                [543, 120, 110], aligns=['l', 'r', 'r'])
    r.finish()
    return path


# ==========================================================================
# 3. Vulnerability Assessment
# ==========================================================================
DET_COLS = [88, 88, 356, 76, 105, 60]
DET_HEADERS = ['Component', 'Detected Open\nPorts, Services/\nProtocols',
               'Vulnerability', 'Severity Level', 'CVE Number', 'CVSS\nScore']


def build_assessment(ctx, path):
    r = Report(path, 'Vulnerability Assessment Report', ctx['org'],
               ctx['audited'])
    r.cover()

    r.h1('Part 1. Scan Information')
    r.kv_block([
        ('Organization Scanned:', ctx['org']),
        ('Scope:', ctx['scope_label']),
        ('Scan Start Date:', ctx['scan_start']),
        ('Scan Completion Date:', ctx['scan_end']),
        ('Scan Profile(s):', ctx['profile_name']),
        ('Scan Profile Description:', ctx['profile_desc']),
        ('Assessment Tooling:', ctx['tooling']),
        ('Result Summary:', ctx['assessment_result_summary']),
    ], key_w=165)
    r.gap(6)

    r.h1('Part 2. Live Host Summary')
    r.running_head('Part 2. Live Host Summary (continued)')
    rows = [[h['ip'], h['hostname'] or '-', h['high'], h['medium'], h['low'],
             risk_label(h['risk'])] for h in ctx['all_hosts']]
    r.table(['IP Address', 'Asset Name', 'High', 'Medium', 'Low', 'Risk Score'],
            rows, [110, 250, 70, 80, 80, 120],
            aligns=['l', 'l', 'r', 'r', 'r', 'r'])
    r.clear_running_head()

    if ctx.get('unassessed_hosts'):
        r.h1('Part 2b. Supplied Targets Not Assessed')
        r.para('These addresses were supplied in the agreed target list but '
               'did not respond to host discovery, so no assessment of them '
               'was possible. They are listed here so the gap is explicit '
               'rather than silent.', font=FONT_O, color=MUTED, size=8.0)
        r.gap(4)
        r.running_head('Part 2b. Supplied Targets Not Assessed (continued)')
        r.table(['IP Address', 'Status'],
                # The ports named here are the internal discovery probe's.
                # An external run sweeps the scope's own port range and never
                # touches 445/3389/22 unless they are in it, so naming them
                # told the reader which ports were tried, wrongly.
                [[h['ip'], ctx.get('unassessed_reason',
                                   'No response to ICMP echo or TCP SYN '
                                   'on 445, 3389, 22')]
                 for h in sorted(ctx['unassessed_hosts'],
                                 key=lambda x: ipkey(x['ip']))],
                [130, 643], aligns=['l', 'l'])
        r.clear_running_head()

    r.h1('Part 3. Vulnerability Detail')
    r.para('Findings are grouped by host and ordered by severity. Every entry '
           'names the evidence file in the kameKi raw output that produced it, '
           'so each result can be traced back to the original scanner data.',
           font=FONT_O, color=MUTED, size=8.0)
    r.gap(6)

    for host in ctx['detail_hosts']:
        _host_detail(r, host, ctx)
    r.clear_running_head()
    r.finish()
    return path


def _host_detail(r, host, ctx):
    label = f"{host['ip']}  {host['hostname'] or ''}".strip()
    r.ensure(60)
    r.h2(f"Host {label}   -   {risk_label(host['risk'])}   -   "
         f"High {host['high']} / Medium {host['medium']} / Low {host['low']}")
    r.running_head(f"Part 3. Vulnerability Detail - {label} (continued)")
    _detail_header(r)
    for f in host['findings']:
        _finding_block(r, f)
    r.clear_running_head()
    r.gap(6)


def _detail_header(r):
    r.ensure(34)
    c = r.c
    from kameki_pdf import BAND
    c.setFillColor(BAND)
    c.rect(MARGIN_L, r.y - 28, sum(DET_COLS), 30, stroke=0, fill=1)
    c.setFont(FONT_B, 7.6)
    c.setFillColor(BAND_DK)
    x = MARGIN_L
    for h, w in zip(DET_HEADERS, DET_COLS):
        lines = h.split('\n')
        for i, ln in enumerate(lines):
            c.drawCentredString(x + w / 2, r.y - 10 - i * 8.6, ln)
        x += w
    r.y -= 34


def _finding_block(r, f):
    """Two-column finding block: narrative left, provenance right."""
    left_x = MARGIN_L + DET_COLS[0]
    left_w = DET_COLS[1] + DET_COLS[2] + DET_COLS[3] - 10
    right_x = MARGIN_L + sum(DET_COLS[:4]) + 4
    right_w = sum(DET_COLS[4:]) - 6

    left_parts = []
    if f.get('detection_result'):
        left_parts.append(('Vulnerability Detection Result: ',
                           f['detection_result']))
    if f.get('impact'):
        left_parts.append(('Impact: ', f['impact']))
    if f.get('solution'):
        st = f.get('solution_type')
        left_parts.append(('Solution: ',
                           (f'[{st}] ' if st else '') + f['solution']))
    if f.get('insight'):
        left_parts.append(('Vulnerability Insight: ', f['insight']))

    right_parts = []
    if f.get('affected'):
        right_parts.append(('Affected: ', f['affected']))
    right_parts.append(('Detection: ', f.get('detection_name') or f['name']))
    right_parts.append(('Check: ', f.get('detection_id') or ''))
    right_parts.append(('Reliability: ', f.get('detection_reliability') or ''))
    right_parts.append(('Evidence: ', f.get('evidence_file') or 'n/a'))
    if f.get('cvss_v2_vector'):
        right_parts.append(('CVSS v2: ', f"({f['cvss_v2_vector']})"))
    if f.get('cvss_v3_vector'):
        right_parts.append(('CVSS v3: ', f['cvss_v3_vector']))
    right_parts.append(('CVE: ', f.get('cve') or 'NOCVE'))
    if f.get('cwe'):
        right_parts.append(('CWE: ', f['cwe']))
    if f.get('epss') is not None:
        right_parts.append(('EPSS: ', str(f['epss'])))
    for ref in (f.get('references') or [])[:3]:
        right_parts.append(('', ref))

    size = 6.3
    lead = size + 1.55
    left_lines = _lay(left_parts, left_w, size)
    right_lines = _lay(right_parts, right_w, size)

    vuln_w = DET_COLS[2] - 8
    vuln_lines = wrap(f.get('summary_short') or f['name'], FONT, 7.0, vuln_w)[:4]
    comp_lines = wrap(f['ip'], FONT, 7.0, DET_COLS[0] - 8)
    port_lines = wrap(f.get('port_label') or '', FONT, 7.0, DET_COLS[1] - 8)
    head_h = max(len(vuln_lines), len(comp_lines), len(port_lines)) * 8.6 + 5
    body_h = max(len(left_lines), len(right_lines)) * lead + 5

    r.ensure(min(head_h + body_h + 7, 430))
    _emit_block(r, f, head_h, left_lines, right_lines, vuln_lines, comp_lines,
                port_lines, size, lead, left_x, right_x)


def _lay(parts, width, size):
    """[(label, body)] -> [(text, is_label_line, label_len)] wrapped to width."""
    out = []
    for label, body in parts:
        text = (label or '') + (body or '')
        lines = wrap(text, FONT, size, width)
        for i, ln in enumerate(lines):
            out.append((ln, bool(label) and i == 0, len(label or '')))
    return out


def _emit_block(r, f, head_h, left_lines, right_lines, vuln_lines, comp_lines,
                port_lines, size, lead, left_x, right_x):
    c = r.c
    r.ensure(head_h + lead * 2 + 8)
    y0 = r.y

    c.setFont(FONT_B, 7.0)
    c.setFillColor(INK)
    for i, ln in enumerate(comp_lines):
        c.drawString(MARGIN_L + 4, y0 - 7.5 - i * 8.6, ln)
    c.setFont(FONT, 7.0)
    c.setFillColor(MUTED)
    for i, ln in enumerate(port_lines):
        c.drawCentredString(MARGIN_L + DET_COLS[0] + DET_COLS[1] / 2,
                            y0 - 7.5 - i * 8.6, ln)
    c.setFillColor(INK)
    c.setFont(FONT_B, 7.0)
    for i, ln in enumerate(vuln_lines):
        c.drawString(MARGIN_L + DET_COLS[0] + DET_COLS[1] + 4,
                     y0 - 7.5 - i * 8.6, ln)
    sev = f['severity']
    c.setFont(FONT_B, 7.0)
    c.setFillColor(SEV.get(sev, INK))
    c.drawCentredString(MARGIN_L + sum(DET_COLS[:3]) + DET_COLS[3] / 2,
                        y0 - 7.5, sev.lower())
    c.setFont(FONT, 7.0)
    c.setFillColor(INK)
    c.drawCentredString(MARGIN_L + sum(DET_COLS[:4]) + DET_COLS[4] / 2,
                        y0 - 7.5, f.get('cve') or 'NOCVE')
    score = f.get('cvss_v2_score')
    c.drawCentredString(MARGIN_L + sum(DET_COLS[:5]) + DET_COLS[5] / 2,
                        y0 - 7.5, f'{score:.1f}' if score is not None else '0.0')
    r.y = y0 - head_h

    li = ri = 0
    floor = MARGIN_B + 14
    while li < len(left_lines) or ri < len(right_lines):
        avail = int((r.y - floor) / lead)
        if avail < 2:
            r._new_page()
            avail = int((r.y - floor) / lead)
        n_left = min(max(len(left_lines) - li, 0), avail)
        n_right = min(max(len(right_lines) - ri, 0), avail)
        rows = max(n_left, n_right)
        y = r.y
        for k in range(rows):
            if li + k < len(left_lines) and k < n_left:
                ln, bold, llen = left_lines[li + k]
                yy = y - size - k * lead
                if bold and llen:
                    c.setFont(FONT_B, size)
                    c.setFillColor(BAND_DK)
                    c.drawString(left_x, yy, ln[:llen])
                    c.setFont(FONT, size)
                    c.setFillColor(INK)
                    from kameki_pdf import sw
                    c.drawString(left_x + sw(ln[:llen], FONT_B, size), yy,
                                 ln[llen:])
                else:
                    c.setFont(FONT, size)
                    c.setFillColor(INK)
                    c.drawString(left_x, yy, ln)
            if ri + k < len(right_lines) and k < n_right:
                ln, bold, llen = right_lines[ri + k]
                yy = y - size - k * lead
                c.setFillColor(MUTED)
                if bold and llen:
                    c.setFont(FONT_B, size)
                    c.drawString(right_x, yy, ln[:llen])
                    c.setFont(FONT, size)
                    from kameki_pdf import sw
                    c.drawString(right_x + sw(ln[:llen], FONT_B, size), yy,
                                 ln[llen:])
                else:
                    c.setFont(FONT, size)
                    c.drawString(right_x, yy, ln)
        li += n_left
        ri += n_right
        r.y = y - rows * lead
        if rows == 0:
            break

    r.y -= 3
    c.setStrokeColor(RULE)
    c.setLineWidth(0.3)
    c.line(MARGIN_L, r.y, MARGIN_L + sum(DET_COLS), r.y)
    r.y -= 5
