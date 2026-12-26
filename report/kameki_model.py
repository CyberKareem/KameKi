"""Assemble parsed evidence + detectors + knowledge base into a report model."""
import datetime as dt
import collections
import glob
import os
import re
from collections import Counter, defaultdict

import kameki_detect as D
import kameki_parse as K

def _load_rule_modules():
    mods = []
    for name in ('kameki_rules_cleartext', 'kameki_rules_eol',
                 'kameki_rules_external'):
        try:
            mods.append(__import__(name))
        except ImportError:
            pass
    return mods


def _detect_args(mod, raw_dir):
    """Pass raw_dir only to a module that asks for it.

    The internal rule modules work from the parsed structures alone. The
    external one reads evidence the parsers do not cover -- the HTTP surface,
    the TLS transcripts, the content hits and, above all, check-state.txt, which
    is the only record of which checks finished and which a control cut short.
    Rather than widen the contract for every module, the keyword is passed to
    the modules whose signature accepts it.
    """
    try:
        import inspect
        if 'raw_dir' in inspect.signature(mod.detect).parameters:
            return {'raw_dir': raw_dir}
    except (TypeError, ValueError, AttributeError):
        pass
    return {}


NMAP_TS = re.compile(r'# Nmap [\d.]+ scan initiated (.+?) as:')
NMAP_DONE = re.compile(r'# Nmap done at (.+?) --')
SEV_RANK = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}

# Findings that describe the limits of the assessment rather than a weakness in
# the estate. The knowledge base scores them 0.0 (correctly, they are not
# CVSS-scorable), which bands them Low; they are rolled up separately so that
# band does not bury them.
COVERAGE_IDS = {
    'credential-scope-directory-mismatch',
    'assessment-account-locked-out-during-scan',
    'domain-secure-channel-or-netlogon-failure',
    'cve-attribution-by-version-inference',
    'version-inference-limitation',
    'directory-coverage-incomplete',
    'auth-failed-no-patch-data',
    'target-no-response',
    'no-windows-patch-level-data',
    'scope-unauthenticated',
    # kameki_aliases maps the short name below onto the long one the detector
    # actually emits, so BOTH must be listed: matching on the short name alone
    # let this coverage statement be counted as an estate weakness.
    'web-cve-list-not-populated',
    'web-application-cve-list-not-populated',
    'smb-authorisation-check-failed',
    'no-smb-channel-for-credentialed-assessment',
    'live-host-no-open-port',
    'retest-service-enumeration-not-achieved',
    'adcs-present-not-assessed',
    'ad-check-not-executed',
    'nxc-module-no-verdict',
    'service-enumeration-not-achieved',
}

# Findings that record WHAT IS THERE rather than what is wrong with it: a port
# answered, a banner was read, a host replied to discovery. They carry no
# remediation, and on an estate of any size they outnumber real weaknesses by
# more than ten to one -- 518 of 659 on the client, 17 December 2026, which buried
# 1 High and 7 Mediums under 651 Lows and made the severity split meaningless.
# They are rolled up the way COVERAGE_IDS is rather than dropped: an inventory
# is evidence of reach, and deleting it would make the assessment look narrower
# than it was.
INVENTORY_IDS = {
    'service-detection',
    'web-server-detection',
    'kameki-host-alive-detection',
    'kameki-os-detection-consolidation',
    'kameki-smb-domain-workgroup-detection',
    'smb-cifs-detection',
    'msrpc-enumeration',
    'rdp-detection',
    'winrm-detection',
    'ssh-detection',
    'windows-management-services-exposed',
}


def is_inventory(f):
    # By declared nature first, by name second. is_coverage() has always keyed
    # on category, and keying inventory only on a hardcoded id set meant a new
    # knowledge-base entry had to be registered in two places or it silently
    # entered the finding count -- which is how an attack-surface row becomes a
    # reported weakness.
    return ((f.get('category') or '') == 'inventory'
            or (f.get('kb_id') or f.get('id')) in INVENTORY_IDS)


def is_coverage(f):
    return ((f.get('category') or '') == 'coverage'
            or (f.get('kb_id') or f.get('id')) in COVERAGE_IDS)


def is_material(f):
    """A finding that asserts a weakness with a remediation."""
    return not is_inventory(f) and not is_coverage(f)


def ipkey(ip):
    try:
        return tuple(int(x) for x in ip.split('.'))
    except (ValueError, AttributeError):
        return (999, 999, 999, 999)


def retest_info(raw_dir, svc):
    """Describe a merged retest, or None when the directory holds one run."""
    path = os.path.join(raw_dir, 'retest-manifest.txt')
    if not os.path.exists(path):
        return None
    date, hosts = '', []
    with open(path, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            line = line.strip()
            if line.startswith('date='):
                date = line.split('=', 1)[1]
            elif line and not line.startswith('#') and '=' not in line:
                hosts.append(line)
    if not hosts:
        return None
    no_ports = sorted(h for h in hosts if not (svc.get(h, {}).get('ports')))
    return {'date': date, 'hosts': hosts, 'count': len(hosts),
            'no_ports': no_ports}


RUN_GENERATED = re.compile(r'^\*\*Generated:\*\*\s*([\d-]+ [\d:]+)', re.M)
RUN_RUNTIME = re.compile(r'^\*\*Runtime:\*\*\s*(\d+)\s*minute', re.M)


def run_summary_window(raw_dir):
    """The window the run itself recorded, from the summary kameKi writes.

    The nmap banners only bound the nmap phases. A run whose service scan
    finished early still goes on to authenticate, enumerate the directory and
    test modules, and the evidence for the most serious findings is usually
    produced after nmap has stopped. Reporting the nmap window as the
    assessment window dated one report eighteen minutes before the evidence
    for both of its high findings.
    """
    for cand in glob.glob(os.path.join(os.path.dirname(raw_dir.rstrip('/')),
                                       'kameki-*.md')):
        try:
            with open(cand, encoding='utf-8', errors='replace') as fh:
                body = fh.read()
        except OSError:
            continue
        g = RUN_GENERATED.search(body)
        if not g:
            continue
        try:
            start = dt.datetime.strptime(g.group(1), '%Y-%m-%d %H:%M:%S')
        except ValueError:
            continue
        mins = RUN_RUNTIME.search(body)
        end = start + dt.timedelta(minutes=int(mins.group(1))) if mins else None
        return start, end
    return None, None


def scan_window(raw_dir, nuclei):
    # Every nmap banner in the evidence is read, not just the first line of
    # each file. A directory that merges a later retest into an earlier run
    # carries the retest's banners further down, and taking only the first
    # line reports the original window as though it covered every host.
    stamps = []
    for path in sorted(glob.glob(os.path.join(raw_dir, '*.txt'))) + \
            sorted(glob.glob(os.path.join(raw_dir, '*.gnmap'))):
        try:
            with open(path, encoding='utf-8', errors='replace') as fh:
                for line in fh:
                    if not line.startswith('# Nmap'):
                        continue
                    m = NMAP_TS.search(line) or NMAP_DONE.search(line)
                    if not m:
                        continue
                    try:
                        stamps.append(dt.datetime.strptime(
                            m.group(1).strip(), '%a %b %d %H:%M:%S %Y'))
                    except ValueError:
                        pass
        except OSError:
            continue
    for n in nuclei:
        ts = n.get('timestamp') or ''
        m = re.match(r'(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})', ts)
        if m:
            try:
                stamps.append(dt.datetime.strptime(
                    f'{m.group(1)} {m.group(2)}', '%Y-%m-%d %H:%M:%S'))
            except ValueError:
                pass
    # The run's own record outranks the nmap banners for the end of the
    # window, because work continues after nmap stops.
    r_start, r_end = run_summary_window(raw_dir)
    if r_start:
        stamps.append(r_start)
    if r_end:
        stamps.append(r_end)
    if not stamps:
        return None, None
    return min(stamps), max(stamps)


def fmt(t):
    return t.strftime('%a %b %d %Y %H:%M:%S') if t else 'not recorded'


def build(scope_dir, raw_dir, supplied_targets, kb, aliases, fallbacks,
          content, org, scope_label, today, suppress_nuclei=()):
    svc = K.parse_service_cves(os.path.join(raw_dir, 'service-cves.txt'))
    live = K.read_ip_list(os.path.join(raw_dir, 'live.txt'))
    no_resp = K.read_ip_list(os.path.join(raw_dir, 'no-response.txt'))
    auth_ok = K.read_ip_list(os.path.join(raw_dir, 'auth-ok.txt'))
    # kameKi's auth-fail.txt proved unreliable in both directions on a real
    # run: it listed a host whose session never completed, and omitted one
    # that was refused outright. The three states are therefore derived from
    # the combined log, which is the same source the banner and outcome
    # parsing already uses, so the coverage numbers cannot disagree with each
    # other.
    _auth_fail_file = K.read_ip_list(os.path.join(raw_dir, 'auth-fail.txt'))
    banners, _ = K.parse_nxc(os.path.join(raw_dir, 'auth-status.txt'))
    outcomes = K.parse_auth_outcomes(os.path.join(raw_dir, 'auth-status.txt'))
    # A host that was asked and said no, versus one that was never asked or
    # whose session never completed. Reporting the second as "rejected the
    # credentials" claims a verdict nobody obtained.
    _attempted = {ip for ip, r in outcomes.items()
                  if r.get('statuses') or r.get('principals')}
    _smb = set(K.smb_reachable_hosts(os.path.join(raw_dir, 'auth-status.txt')))
    auth_fail = sorted(( _smb - set(auth_ok)) & _attempted, key=ipkey)
    auth_noverdict = sorted(_smb - set(auth_ok) - _attempted, key=ipkey)
    if sorted(auth_fail) != sorted(_auth_fail_file):
        pass  # the derived set is authoritative; the file is kept for audit
    smb_hosts = K.smb_reachable_hosts(os.path.join(raw_dir, 'auth-status.txt'))
    smbsec = K.parse_smb_security(os.path.join(raw_dir, 'smb-security.txt'))
    shares = K.parse_shares(os.path.join(raw_dir, 'shares.txt'))
    pol = K.parse_pass_pol(os.path.join(raw_dir, 'password-policy.txt'))
    la = K.parse_local_admins(os.path.join(raw_dir, 'local-admins.txt'))
    pwned = K.parse_pwned(os.path.join(raw_dir, 'auth-status.txt'))
    nuclei = K.parse_nuclei(os.path.join(raw_dir, 'nuclei.json'))
    disc = K.parse_gnmap(os.path.join(raw_dir, 'discovery.gnmap'))
    web = K.parse_gnmap(os.path.join(raw_dir, 'web.gnmap'))

    # ---- identity helpers -------------------------------------------------
    def hostname_of(ip):
        # Each source is cleaned, so a tool's placeholder for "no name" does
        # not become the host's name in an asset table.
        b = banners.get(ip, {})
        for cand in (b.get('netbios'), b.get('name'),
                     disc.get(ip, {}).get('hostname'),
                     svc.get(ip, {}).get('hostname')):
            name = K.clean_hostname(cand)
            if name:
                return name
        return ''

    def os_of(ip):
        b = banners.get(ip, {})
        if b.get('os'):
            return b['os']
        si = svc.get(ip, {}).get('service_info') or ''
        m = re.search(r'OS:\s*([^;]+)', si)
        return m.group(1).strip() if m else ''

    anchor = live[0] if live else (supplied_targets[0] if supplied_targets
                                   else '0.0.0.0')

    # ---- detectors --------------------------------------------------------
    findings = []
    # Is this an external evidence directory? check-state.txt is written only
    # by the external subcommand, and its presence changes which detectors may
    # speak. The internal credentialed detectors below all key on conditions
    # that are TRIVIALLY TRUE externally -- zero authenticated hosts, no patch
    # data, no share enumeration -- so run unguarded they assert that a
    # credentialed stage was attempted and failed, when none was configured.
    #
    # A real external report carried the consequences to a bank: that the scope
    # was "commissioned and executed as an authenticated vulnerability
    # assessment", that "systeminfo collection was blocked across the entire
    # engagement", and a count of servers from a different engagement entirely.
    # None of it happened, and all of it was true of the internal entries'
    # conditions.
    external = os.path.exists(os.path.join(raw_dir, 'check-state.txt'))

    findings += D.cve_findings(svc, hostname_of, os_of)
    cve_inventory = D.cve_instances(svc, hostname_of)
    # The external module emits these itself, severity-aware: an info-level
    # template becomes a disclosure, not a vulnerability. Running this one
    # too emitted every nuclei row a SECOND time, as a MEDIUM asserting 'a
    # nuclei template carrying a CVE identifier matched this service' --
    # three fabricated mediums from three info-level matches carrying no CVE.
    if not external:
        findings += D.nuclei_findings(nuclei, hostname_of, os_of,
                                     suppress=suppress_nuclei)
    null_outcomes = K.parse_null_session_outcomes(
        os.path.join(raw_dir, 'null-session.txt'))
    if not external:
        findings += D.smb_findings(banners, smbsec, shares, hostname_of, os_of,
                               auth_ok, null_outcomes)
    if not external:
        findings += D.policy_findings(pol, hostname_of, os_of)
    if not external:
        findings += D.local_admin_findings(la, hostname_of, os_of)
    if not external:
        findings += D.pwned_findings(pwned, hostname_of, os_of)
    findings += D.extra_smb_findings(banners, smbsec, la, pol, hostname_of,
                                     os_of)

    # Rule modules generated from the knowledge base supersede the built-in
    # service-hygiene heuristics when they are available.
    rule_modules = _load_rule_modules()
    if rule_modules:
        for mod in rule_modules:
            for rec in mod.detect(svc, banners, nuclei, smbsec,
                                  os.path.basename(scope_dir.rstrip('/')),
                                  today, **_detect_args(mod, raw_dir)):
                f = D.make_finding(rec, hostname_of, os_of)
                f['_rule_module'] = mod
                findings.append(f)
    else:
        findings += D.service_hygiene_findings(svc, hostname_of, os_of)

    authorities = D.intended_authorities(outcomes, auth_ok)
    if not external:
        findings += D.auth_outcome_findings(outcomes, authorities, set(auth_fail),
                                        hostname_of, os_of)
    if not external:
        findings += D.no_smb_channel_findings(live, smb_hosts, hostname_of, os_of, svc)
    findings += D.no_open_port_findings(live, svc, hostname_of, os_of)
    if not external:
        findings += D.directory_coverage_finding(outcomes, auth_ok, authorities,
                                             anchor)

    cve_rows = sum(1 for f in findings if f['kb_id'] in ('service-cve', 'service-cve-unconfirmed'))
    cve_instance_count = len(cve_inventory)
    ctx0 = {'auth_fail': auth_fail, 'no_response': no_resp,
            'anchor_ip': anchor, 'live': len(live), 'auth_ok': len(auth_ok),
            'cve_rows': cve_rows}
    if not external:
        findings += D.coverage_findings(ctx0, hostname_of, os_of)
    if not external:
        findings += D.estate_findings(ctx0)
    if not external:
        findings += D.service_enumeration_gap(svc, anchor, hostname_of, os_of)
    if not external:
        findings += D.ad_module_findings(raw_dir, hostname_of, os_of, anchor)
    if not external:
        findings += D.retest_depth_findings(raw_dir, svc, hostname_of, os_of)
    if not external:
        findings += D.web_cve_gap_finding(len(nuclei), anchor)
    findings += D.host_alive_findings(live, disc, hostname_of, os_of,
                                      probe_known=not external)
    findings += D.informational_findings(svc, web, auth_ok, auth_fail,
                                         hostname_of, os_of)

    # ---- narrative merge --------------------------------------------------
    import kameki_content as C
    gaps = C.apply_kb(findings, kb, aliases, fallbacks)
    # Scrub here, before summary_short or anything else is derived from the
    # prose: a shortened copy taken first keeps whatever the scrub removes.
    _attested = C.engagement_vocabulary(raw_dir, svc, banners)
    _dropped = C.scrub_findings(findings, _attested)
    C.assert_no_foreign_identifiers(findings, _attested)
    C.assert_no_estate_claims(findings)
    # A rule module may ask for a weaker detection_reliability on a specific
    # finding (for example a port matched with no version banner). That is
    # per-finding, so it can only be applied after the knowledge-base default
    # has been merged in.
    for f in findings:
        mod = f.pop('_rule_module', None)
        override = getattr(mod, '_reliability_override', None) if mod else None
        if override:
            better = override(f)
            if better:
                f['detection_reliability'] = better
    C.apply_nuclei_content(findings)
    C.apply_cve_content(findings)
    for f in findings:
        # nuclei's own rating is the fallback when the knowledge base is silent.
        if f.get('cvss_v2_score') is None and f.get('nuclei_cvss') is not None:
            f['cvss_v2_score'] = f['nuclei_cvss']
            f.setdefault('cvss_v3_score', f['nuclei_cvss'])
        if not f.get('severity') and f.get('nuclei_severity'):
            f['severity'] = f['nuclei_severity']
        # A finding with no knowledge-base entry still has to be bandable.
        if f.get('cvss_v2_score') is None:
            f['cvss_v2_score'] = 0.0
        if not f.get('severity'):
            f['severity'] = D.sev_from_score(f['cvss_v2_score'])
        if not f.get('summary'):
            f['summary'] = f['name']
        if not f.get('summary_short'):
            f['summary_short'] = C._short(f['summary'])
        if not f.get('detection_reliability'):
            f['detection_reliability'] = C.RELIABILITY['probe']

    # Affected is computed from the findings in this report, never taken from
    # the knowledge base, so one client's estate can never appear in another
    # client's document.
    C.compute_affected(findings, len(live))

    # ---- host roll-up -----------------------------------------------------
    by_host = defaultdict(list)
    for f in findings:
        by_host[f['ip']].append(f)
    for ip in by_host:
        by_host[ip].sort(key=lambda f: (SEV_RANK[f['severity']],
                                        -(f.get('cvss_v2_score') or 0),
                                        f.get('port') or 0, f['name']))

    live_set = set(live)
    hosts = []
    for ip in sorted(live_set | set(by_host), key=ipkey):
        items = by_host.get(ip, [])
        hi = sum(1 for f in items if f['severity'] == 'HIGH')
        me = sum(1 for f in items if f['severity'] == 'MEDIUM')
        lo = sum(1 for f in items if f['severity'] == 'LOW')
        # Per-host Low, counted the same way as the estate total: inventory and
        # coverage entries are reported in their own tables, so a host row
        # showing 37 Lows against an estate total of 34 would not reconcile.
        lo_mat = sum(1 for f in items
                     if f['severity'] == 'LOW' and is_material(f))
        lo_inv = sum(1 for f in items if is_inventory(f))
        lo_cov = sum(1 for f in items if is_coverage(f))
        scores = [f.get('cvss_v2_score') or 0 for f in items]
        ports = svc.get(ip, {}).get('ports', {})
        # A live host that exposed no port and answered no protocol was
        # reached by discovery and by nothing else. Scoring it 0 and banding
        # that Low tells the reader "assessed, clean", which is the opposite
        # of what happened, so it carries no score at all.
        probed = bool(ports) or ip in banners
        risk = (round(max(scores) * 100) if scores else 0) if probed else None
        hosts.append({
            'ip': ip, 'live': ip in live_set, 'probed': probed,
            'hostname': hostname_of(ip), 'os': os_of(ip),
            'high': hi, 'medium': me, 'low': lo_mat, 'risk': risk,
            'low_all': lo, 'inventory': lo_inv, 'coverage': lo_cov,
            'findings': items,
            'ports': ', '.join(f'{p}/{pr}' for (p, pr) in sorted(ports)),
            'open_ports': sorted(ports),
        })
    hosts.sort(key=lambda h: (-(h['risk'] if h['risk'] is not None else -1),
                              -h['high'], -h['medium'], ipkey(h['ip'])))

    live_hosts = [h for h in hosts if h['live']]
    unassessed = [h for h in hosts if not h['live']]
    high = sum(h['high'] for h in hosts)
    medium = sum(h['medium'] for h in hosts)
    low = sum(h['low_all'] for h in hosts)
    with_findings = [h for h in hosts if h['high'] or h['medium']]
    # Averaged over the hosts that were actually probed. Including the
    # untested ones would drag the estate average down with zeros that
    # mean 'not measured'.
    _scored = [h for h in live_hosts if h['risk'] is not None]
    avg_risk = (round(sum(h['risk'] for h in _scored) / len(_scored))
                if _scored else 0)

    vuln_counts = defaultdict(lambda: {'hosts': set(), 'total': 0,
                                       'risk': 0.0, 'severity': 'LOW'})
    for f in findings:
        if f['severity'] == 'LOW':
            continue
        if f['kb_id'] in ('service-cve', 'service-cve-unconfirmed'):
            key = (f"{f.get('product_base') or f.get('service')}: outdated "
                   f"version with known CVEs")
        else:
            key = f.get('detection_name') or f['name']
        v = vuln_counts[key]
        v['hosts'].add(f['ip'])
        v['total'] += 1
        v['risk'] = max(v['risk'], f.get('cvss_v2_score') or 0)
        if SEV_RANK[f['severity']] < SEV_RANK[v['severity']]:
            v['severity'] = f['severity']
    top_vulns = sorted(
        ({'name': k, 'hosts': len(v['hosts']), 'total': v['total'],
          'risk': v['risk'], 'severity': v['severity']}
         for k, v in vuln_counts.items()),
        key=lambda t: (-t['risk'], -t['total']))[:25]

    comps = defaultdict(lambda: {'hosts': set(), 'cves': set(), 'risk': 0.0,
                                 'findings': 0, 'unconfirmed': 0})
    for f in findings:
        if f['kb_id'] not in ('service-cve', 'service-cve-unconfirmed'):
            continue
        key = (f.get('product') or f.get('service') or 'unidentified').strip()
        c = comps[key]
        c['hosts'].add(f['ip'])
        c['cves'].update(f.get('cve_list') or [f['cve']])
        c['risk'] = max(c['risk'], f.get('cvss_v2_score') or 0)
        c['findings'] += 1
        if not f.get('match_precise'):
            c['unconfirmed'] += 1
    top_components = sorted(
        ({'name': k, 'hosts': len(v['hosts']), 'cves': len(v['cves']),
          'high': v['findings'], 'medium': v['unconfirmed'], 'risk': v['risk']}
         for k, v in comps.items()),
        key=lambda t: (-t['risk'], -t['cves'], -t['hosts']))[:20]

    cov = defaultdict(lambda: {'hosts': set(), 'name': '', 'total': 0})
    for f in findings:
        if (f.get('category') or '') != 'coverage' and \
                f['kb_id'] not in COVERAGE_IDS:
            continue
        c = cov[f['kb_id']]
        c['name'] = f.get('detection_name') or f['name']
        c['hosts'].add(f['ip'])
        c['total'] += 1
    coverage_rollup = sorted(
        ({'kb_id': k, 'name': v['name'], 'hosts': len(v['hosts']),
          'total': v['total']} for k, v in cov.items()),
        key=lambda t: -t['hosts'])

    os_breakdown = Counter(h['os'] for h in hosts if h['os'])
    start, end = scan_window(raw_dir, nuclei)

    distinct_cves = set()
    for f in findings:
        for c in (f.get('cve_list') or ([f['cve']] if f.get('cve') else [])):
            if c and c != 'NOCVE':
                distinct_cves.add(c)
    exploit_components = D.exploit_flagged_hosts(svc)
    exploit_count = sum(len({(p, pr) for p, pr, _i, _s in v})
                        for v in exploit_components.values())
    exploit_hosts = len(exploit_components)

    # Split the Low band three ways. High and Medium are material by
    # construction -- an inventory row and a coverage statement are both scored
    # 0.0 and band Low -- so only Low moves, and the three parts sum back to it.
    inv = [f for f in findings if is_inventory(f)]
    cov_f = [f for f in findings if is_coverage(f)]
    mat = [f for f in findings if is_material(f)]
    inv_cnt = defaultdict(lambda: {'hosts': set(), 'name': '', 'total': 0})
    for f in inv:
        r = inv_cnt[f['kb_id']]
        r['name'] = f.get('detection_name') or f['name']
        r['hosts'].add(f['ip'])
        r['total'] += 1
    inventory_rollup = sorted(
        ({'kb_id': k, 'name': v['name'], 'hosts': len(v['hosts']),
          'total': v['total']} for k, v in inv_cnt.items()),
        key=lambda t: (-t['total'], t['kb_id']))
    material_low = sum(1 for f in mat if f['severity'] == 'LOW')

    return {
        'findings': findings, 'hosts': hosts, 'by_host': by_host,
        'live_hosts': live_hosts, 'unassessed_hosts': unassessed,
        'high': high, 'medium': medium, 'low': low,
        'material_high': sum(1 for f in mat if f['severity'] == 'HIGH'),
        'material_medium': sum(1 for f in mat if f['severity'] == 'MEDIUM'),
        'material_low': material_low,
        'material_total': len(mat),
        'inventory_total': len(inv),
        'coverage_total': len(cov_f),
        'inventory_rollup': inventory_rollup,
        'total_hm': high + medium, 'total': len(findings),
        'avg_risk': avg_risk, 'hosts_with_findings': with_findings,
        'assets_with_findings': len(with_findings),
        'top_vulns': top_vulns, 'top_components': top_components,
        'coverage_rollup': coverage_rollup,
        'os_breakdown': os_breakdown.most_common(),
        'supplied': len(supplied_targets), 'live': len(live),
        'no_response': len(no_resp), 'auth_ok': len(auth_ok),
        'auth_fail': len(auth_fail), 'smb_hosts': len(smb_hosts),
        'auth_noverdict': len(auth_noverdict),
        'distinct_cves': len(distinct_cves), 'exploit_count': exploit_count,
        'exploit_hosts': exploit_hosts,
        'cve_rows': cve_rows, 'nuclei_count': len(nuclei),
        'cve_inventory': cve_inventory,
        'cve_instance_count': cve_instance_count,
        'unconfirmed_matches': sum(
            1 for f in findings if f['kb_id'] == 'service-cve-unconfirmed'),
        'scan_start': fmt(start), 'scan_end': fmt(end),
        # True only if at least one service announced a version. Without
        # one there is nothing for CVE matching to compare against, so a
        # CVE count of zero is an absence of measurement, not a result.
        'versions_obtained': any((p.get('version') or '').strip()
                                 for h in svc.values()
                                 for p in h['ports'].values()),
        # Separate question from versions_obtained, and the one that was
        # missing. A current kameKi run keeps its banner-matched CVEs in
        # cve-service.txt, which nothing here reads: service-cves.txt is a port
        # inventory and adapt_kameki_schema.py writes service-cve-list.txt
        # empty. So with version banners present but no CVE source, every CVE
        # figure is zero for want of an input, and the measured wording then
        # reports "0 distinct CVEs" as though a database had been consulted and
        # come back clean. Three states are needed, not two.
        'cve_source_present': any(
            p.get('vulns') for h in svc.values()
            for p in h['ports'].values()),
        'scrubbed_sentences': _dropped,
        'retest': retest_info(raw_dir, svc),
        # Ordered by how many hosts belong to each, so the directories that
        # actually matter lead and one-machine workgroups trail.
        'directories': [d for d, _n in collections.Counter(
            (b.get('domain') or '').strip() for b in banners.values()
            if (b.get('domain') or '').strip()).most_common()],
        'authorities': sorted(authorities),
        'outcomes': outcomes, 'banners': banners, 'svc': svc,
        'org': org, 'scope_label': scope_label,
        'gaps': gaps, 'web_hosts': len(web),
        'locked_out': sum(1 for r in outcomes.values()
                          if D.is_locked(r['statuses'])),
        'no_smb': len(set(live) - set(smb_hosts)),
        # Whether a credential was OFFERED at all, which is a different
        # question from whether one worked and is the one the coverage prose
        # needs. With none offered, every sentence about refusals, lockouts,
        # directory membership and blocked collection describes an event that
        # did not occur -- and the report then tells the client to go and fix
        # a service account. Only the external stage records the distinction,
        # in its own words, so an internal run keeps the former assumption.
        'creds_offered': creds_attempted(raw_dir, external, len(auth_ok)),
    }


def creds_attempted(raw_dir, external, n_auth_ok):
    """Was a credentialed logon attempted against anything at all?

    This is the question the coverage prose needs, and it is not the same as
    "did one succeed". Every sentence about refusals, lockouts, directory
    membership and blocked collection presupposes an attempt; with none made
    they describe events that did not happen, and the report then tells the
    client to go and fix a service account.

    The first version asked whether the run had RECORDED that no credential
    was supplied. That record is written per host, by the stage that walks the
    hosts exposing SMB, WinRM or SSH -- so a perimeter exposing none of those
    produced no record at all, and the fabrications came back on exactly the
    estate shape an external assessment usually finds. Ask instead whether any
    attempt left a trace, which cannot be answered by an empty host list.

    An internal run is unchanged: it always reaches the credentialed stage.
    """
    if n_auth_ok or not external:
        return True
    try:
        if os.path.getsize(os.path.join(raw_dir, 'auth-status.txt')) > 0:
            return True
    except OSError:
        pass
    for line in K.read_lines(os.path.join(raw_dir, 'check-state.txt')):
        f = line.split('\t')
        if len(f) >= 3 and f[0] == 'credentialed' and f[2] == 'done':
            return True
    return False


# Per-engagement reconciliation assertions.
#
# These are regression data, not knowledge: each entry is one client's host
# counts and, for zero_port_hosts, a literal list of their IP addresses. They
# pin a re-run of the SAME scope so that a changed number fails loudly instead
# of being silently inherited -- which is worth having, and is exactly why it
# cannot ship in a public repository.
#
# The source therefore ships empty and loads from a file the operator keeps
# outside the repo:
#
#     export KAMEKI_EXPECTED=~/kameki-expected.py
#
# The file is plain Python defining EXPECTED as a dict of the same shape; see
# reconcile() below for the keys. With no such file every scope reconciles
# trivially, which is the right default for anyone who is not re-running an
# engagement they have a baseline for.
EXPECTED = {}


def _load_expected():
    path = os.environ.get('KAMEKI_EXPECTED', '')
    if not path:
        return
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        print(f'  KAMEKI_EXPECTED set but not found: {path}')
        return
    ns = {}
    try:
        with open(path, encoding='utf-8') as fh:
            exec(compile(fh.read(), path, 'exec'), ns)   # noqa: S102
    except Exception as exc:
        print(f'  KAMEKI_EXPECTED failed to load: {exc}')
        return
    loaded = ns.get('EXPECTED')
    if isinstance(loaded, dict):
        EXPECTED.update(loaded)


_load_expected()


# How many assertions ran, and which failed. The function used to return the
# failure list alone, so "every assertion passed" and "no expectations are
# recorded for this key" were both the empty list -- indistinguishable to the
# caller, which then told a client that twelve checks had passed when none had
# been attempted. Reporting the count is the whole point.
ReconcileResult = collections.namedtuple(
    'ReconcileResult', 'key assertions failures')


def reconcile(scope, raw_dir, supplied, strict=True):
    """Assertions from the parsing specification. Raises on a regression."""
    exp = EXPECTED.get(scope)
    if not exp:
        return ReconcileResult(scope, 0, [])
    live = K.read_ip_list(os.path.join(raw_dir, 'live.txt'))
    nore = K.read_ip_list(os.path.join(raw_dir, 'no-response.txt'))
    svc = K.parse_service_cves(os.path.join(raw_dir, 'service-cves.txt'))
    listed = {l.strip() for l in
              open(os.path.join(raw_dir, 'service-cve-list.txt'),
                   encoding='utf-8', errors='replace') if l.strip()}
    vulns = [v for h in svc.values() for p in h['ports'].values()
             for v in p['vulns']]
    cves = [v for v in vulns if v['is_cve']]
    zero = sorted(ip for ip, h in svc.items() if not h['ports'])

    checks = [
        ('A01 live + no_response == supplied',
         len(live) + len(nore), exp['supplied']),
        ('A01 supplied list length', len(supplied), exp['supplied']),
        ('A01 live and no_response disjoint',
         len(set(live) & set(nore)), 0),
        ('A01 union equals supplied list',
         len(set(live) | set(nore) | set(supplied)), exp['supplied']),
        ('A03 service-cves host count', len(svc), exp['hosts']),
        ('A03 service-cves host set == live',
         len(set(svc) ^ set(live)), 0),
        ('A04 open port rows', sum(len(h['ports']) for h in svc.values()),
         exp['open_ports']),
        ('A06 vulners rows (all ids)', len(vulns), exp['vuln_rows']),
        ('A06 vulners CVE rows', len(cves), exp['cve_rows']),
        ('A08 distinct CVEs == service-cve-list.txt',
         len({v['cve'] for v in cves}), exp['distinct_cves']),
        ('A08 CVE set identical to kameKi list',
         len({v['cve'] for v in cves} ^ listed), 0),
        ('A05 zero-port hosts', zero, exp['zero_port_hosts']),
    ]
    failures = [f'{name}: got {got!r}, expected {want!r}'
                for name, got, want in checks if got != want]
    if failures and strict:
        raise AssertionError(
            f'Reconciliation failed for {scope}:\n  ' + '\n  '.join(failures))
    return ReconcileResult(scope, len(checks), failures)
