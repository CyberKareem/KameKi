"""Produce the four VA deliverables for one kameKi scope."""
import argparse
import datetime as dt
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kameki_aliases as A
import kameki_content as C
import kameki_model as M
import kameki_pdf as _pdf
import kameki_parse as K
import kameki_reports as R
import kameki_xlsx as X

ORG = 'the client'
# What the tooling line may claim about tools and retention is decided per run
# by tooling_for(), not asserted here. This constant used to state "netexec over
# SMB" and "Raw evidence is retained for every check and named in each finding"
# unconditionally -- the first false on any run without credentials, the second
# false on every run that does not set KEEP_EVIDENCE, which is the default.
def tooling_for(raw_dir, m):
    """Name the tools that produced evidence, and nothing else.

    A tool is listed when the run left output from it. Listing netexec on a run
    with no credentials, or promising that raw evidence is retained when the
    default removes it, are both claims about work rather than descriptions of
    it -- and the second is the one a client would rely on if they ever
    challenged a finding.
    """
    import os as _os

    def _has(name):
        """Output, not a file. Whitespace is not evidence.

        getsize() > 0 was the test, and a file holding one newline passed it.
        That is what an empty join writes, so a stage that produced no rows
        still looked like a stage that ran. Everything that parses these files
        already treats whitespace as nothing; this makes the claim agree.
        """
        p = _os.path.join(raw_dir, name)
        try:
            with open(p, 'rb') as fh:
                return bool(fh.read(4096).strip())
        except OSError:
            return False

    def _dir_has_output(name):
        """A directory that exists is not a tool that ran.

        Stage E5 does mkdir -p on its TLS directory before it knows whether
        the tool is installed, so testing the directory claimed testssl.sh on
        every external run, including every run where testssl.sh is absent.
        What a reader can rely on is a file with something in it.
        """
        d = _os.path.join(raw_dir, name)
        try:
            return any(_os.path.getsize(_os.path.join(d, f)) > 0
                       for f in _os.listdir(d))
        except OSError:
            return False

    used = []
    if _has('service-cves.txt'):
        used.append('nmap with the vulners NSE script')
    if _has('nuclei.json'):
        used.append('nuclei templates')
    if _has('auth-status.txt'):
        used.append('netexec')
    if _dir_has_output('tls'):
        used.append('testssl.sh')
    # open-ports.txt is written by whichever scanner ran. naabu writes it from
    # naabu.txt; when naabu is absent the stage falls back to nmap over the top
    # 1000 ports and writes the same file, so testing it claimed naabu for work
    # nmap did -- and over 1.5% of the port range at that.
    if _has('naabu.txt'):
        used.append('naabu')
    elif _has('naabu-fallback.gnmap'):
        used.append('nmap over the top 1000 ports')
    if not used:
        return ' produced no tool output for this scope'
    if len(used) == 1:
        return ' orchestrating ' + used[0]
    return ' orchestrating ' + ', '.join(used[:-1]) + ' and ' + used[-1]


TOOLING = ('kameKi (github.com/cyberkareem/kameKi){tools}. '
           'The CVSS Score column is the CVSS v2 base score '
           'published by the source vulnerability database, which is the '
           'convention the external assessment used; where a CVSS v3.1 vector '
           'is also published it is shown in the finding. Severity '
           'bands follow that score: High is 7.0 and above, Medium is 4.0 to '
           '6.9, Low is below 4.0. A host risk score is the highest score '
           'observed on that host, expressed on a 0-1000 scale.')


def pct(n, d):
    return f'{round(100.0 * n / d)}%' if d else 'n/a'


def narratives(m, profile, org=ORG):
    live, supplied = m['live'], m['supplied']
    auth_pct = pct(m['auth_ok'], live)

    exec_narrative = (
        f"A vulnerability assessment of {org}'s {m['scope_label']} ran from "
        f"{m['scan_start']} to {m['scan_end']}. "
        f"{supplied} addresses were supplied in the agreed target list, of "
        f"which {live} responded to discovery and {m['no_response']} did not. "
        f"{m['material_total']} findings describe a weakness in the "
        f"responsive estate: {m['material_high']} high, "
        f"{m['material_medium']} medium and {m['material_low']} low. "
        f"A further {m['inventory_total']} record what each host exposes "
        f"rather than what is wrong with it, and {m['coverage_total']} record "
        f"the limits of the assessment itself; both are listed separately so "
        f"they do not dilute the figures above. "
        f"{m['assets_with_findings']} assets carry at least one "
        f"high or medium finding. "
        f"The credentialed stage authenticated to {m['auth_ok']} of {live} "
        f"live hosts ({auth_pct}); Windows patch-level enumeration returned no "
        f"data on any host, so patch-level coverage for this scope is 0%. "
        f"The contents of this report are confidential. They describe "
        f"weaknesses in live infrastructure and should not be circulated "
        f"beyond the personnel responsible for remediating them."
    )

    rt = m.get('retest')
    if rt:
        exec_narrative = (
            exec_narrative[:exec_narrative.index('The contents of this report')]
            + f"{rt['count']} of these hosts did not answer on the original "
              f"scan date and were confirmed live by a retest on "
              f"{rt['date']}. That retest established liveness and, where a "
              f"Windows service answered, protocol-level facts; it did not "
              f"obtain service versions, so no CVE matching, script check, "
              f"web sweep or patch-level read was possible against any of "
              f"them, and {len(rt['no_ports'])} of them exposed no port that "
              f"could be confirmed at all. Their low finding counts are an "
              f"absence of measurement, not a clean result, and the fall in "
              f"average asset risk score against the previous issue of this "
              f"report is that widened denominator rather than any "
              f"remediation. "
            + exec_narrative[exec_narrative.index('The contents of this report'):])

    cov = []
    cov.append(('Addresses supplied in scope', supplied,
                'Defines the assessment boundary.'))
    cov.append(('Responded to host discovery', f"{live} ({pct(live, supplied)})",
                'Only responsive hosts could be assessed.'))
    cov.append(('Did not respond', m['no_response'],
                'Not assessed. Confirm these are genuinely decommissioned.'))
    cov.append(('Exposed an SMB service', m['smb_hosts'],
                'Upper bound on credentialed coverage.'))
    # With no credential offered, these are not measurements of zero. A printed
    # 0 against "Rejected the supplied credentials" reads as "we tried and were
    # refused", which is a statement about the client's accounts; the run never
    # attempted a logon at all.
    if m.get('creds_offered', True):
        cov.append(('Accepted the supplied credentials',
                    f"{m['auth_ok']} ({auth_pct})",
                    'Hosts with authenticated configuration data.'))
        cov.append(('Rejected the supplied credentials', m['auth_fail'],
                    'Assessed by unauthenticated network checks only.'))
        cov.append(('Locked the assessment account out', m['locked_out'],
                    'Repeated rejected logons; coverage understated as a result.'))
    else:
        cov.append(('Credentialed assessment', 'Not assessed',
                    'No logon was attempted, so nothing was refused.'))
    cov.append(('Live but no SMB channel', m['no_smb'],
                'Outside the credentialed stage by construction.'))
    # Both of these were hardcoded: the patch row always read "0 (0%)" with
    # "systeminfo was blocked", and the web row always read "Assessed with
    # nuclei templates". Neither was ever a measurement. On an unauthenticated
    # run nothing is blocked, because nothing is attempted, and a row that
    # names a collection method the run never used invites a reader to believe
    # a control stopped it.
    if (m.get('auth_ok') or 0) > 0:
        cov.append(('Windows patch-level data collected', '0 (0%)',
                    'systeminfo returned no data, so no hotfix comparison '
                    'was possible.'))
    else:
        cov.append(('Windows patch-level data collected', 'Not assessed',
                    'No credentialed session was established, so patch state '
                    'was not collected and is unknown rather than clean.'))
    cov.append(('Web services identified', m['web_hosts'],
                'Assessed with nuclei templates.' if m.get('web_hosts')
                else 'No web service answered, so none was assessed.'))
    if m.get('retest'):
        cov.append((f"Confirmed live only by the {m['retest']['date']} retest",
                    m['retest']['count'],
                    'No service version, CVE, web, TLS or patch data obtained.'))

    # The directory sentence is only true when the credential's home directory
    # is known. intended_authorities() learns one from a UPN suffix or from a
    # directory where authentication succeeded; with neither, naming "an
    # unrecorded authority" and then blaming other directories asserts a cause
    # the evidence does not carry. See write_readme() for the the client case.
    if not m.get('creds_offered', True):
        # Nothing was offered, so nothing was refused, nothing was locked out
        # and no collection was blocked. Every clause below presupposes an
        # attempt, and together they sent one client to diagnose a service
        # account that had never been used.
        directory_clause = ''
        credentialed_narrative = (
            f"Coverage determines how much of this report can be relied on. "
            f"No credentialed logon was attempted against any of the {live} "
            f"live host(s), so the credentialed stage did not run rather than "
            f"running and being refused. Nothing here reflects configuration, "
            f"patch state or local privilege on any host, and that is an "
            f"absence of measurement rather than a clean result. ")
    else:
        if m['authorities']:
            directory_clause = (
                f"The supplied credentials belong to "
                f"{', '.join(m['authorities'])}. Hosts that authenticate against "
                f"any other directory could not be assessed with credentials "
                f"regardless of their configuration, and ")
        else:
            directory_clause = (
                f"No directory accepted the credentials, so the account's own "
                f"directory is not evidenced here and the failures cannot be "
                f"attributed to directory membership; each host refused the "
                f"account against the directory it reported itself. ")
        credentialed_narrative = (
            f"Coverage determines how much of this report can be relied on. The "
            f"credentialed stage reached {m['auth_ok']} of {live} live hosts "
            f"({auth_pct}). " + directory_clause +
            f"{m['locked_out']} host(s) locked the assessment account out during "
            f"the attempt. Windows patch-level enumeration produced no data at all, "
            f"so nothing in this report reflects a comparison against the installed "
            f"hotfix list. ")
    coverage_narrative = (
        credentialed_narrative
        + ("Service CVE findings are derived from the version each service "
           "advertises and require host-level confirmation before remediation "
           "is scheduled."
           if (m.get('versions_obtained', True)
               and m.get('cve_source_present', True))
           else "No component-level CVE matching was performed either, so this "
                "report contains no service CVE findings and no CVE count in "
                "it is a measurement.")
    )

    result_summary = (
        f"{supplied} assets were scanned, {live} responded, and "
        f"{m['assets_with_findings']} carry at least one high or medium "
        f"finding, which is {pct(m['assets_with_findings'], supplied)} of the "
        f"supplied target list. {m['high']} high and {m['medium']} medium "
        f"findings were recorded. "
        + (f"They cover {m['distinct_cves']} distinct CVEs."
           if (m.get('versions_obtained', True)
               and m.get('cve_source_present', True))
           else "No component-level CVE matching was performed, so this report "
                "carries no CVE figures for any host. The zero shown against "
                "every CVE count is an absence of measurement and must not be "
                "read as an absence of vulnerabilities.")
    )

    # A CVE count is a measurement only if a CVE source actually reached the
    # generator. Version banners being present is not sufficient: see
    # kameki_model.cve_source_present.
    cve_measured = (m.get('versions_obtained', True)
                    and m.get('cve_source_present', True))
    if cve_measured:
        assessment_result_summary = (
            f"{m['material_total']} findings describe a weakness and carry a "
            f"remediation. {m['material_high']} are high risk and require "
            f"immediate attention: if exploited they can give an attacker "
            f"control of the affected system or its data. "
            f"{m['material_medium']} are medium risk, generally harder to "
            f"exploit or affecting the system only in part. "
            f"{m['material_low']} are low risk. A further "
            f"{m['inventory_total']} entries inventory the services and "
            f"operating systems that answered, and {m['coverage_total']} "
            f"state where this assessment could not reach; both are rolled up "
            f"in the coverage tables rather than counted as weaknesses, "
            f"because an attack surface an attacker would enumerate is not "
            f"itself a defect. "
            f"{m['cve_rows']} of the findings are outdated-component findings "
            f"inferred from banner versions. Each is reported once per host and "
            f"component because one upgrade clears it; behind them sit "
            f"{m['cve_instance_count']} individual CVE attributions covering "
            f"{m['distinct_cves']} distinct CVEs, listed in full in the CVE "
            f"Inventory sheet of the remediation workbook. "
            f"{m['unconfirmed_matches']} of those component findings were "
            f"matched against a release line rather than a specific build, so "
            f"their CVE counts are upper bounds pending host-level "
            f"confirmation. {m['exploit_count']} service endpoint(s) across "
            f"{m['exploit_hosts']} host(s) advertise a component for which the "
            f"vulnerability database references a publicly available exploit."
        )
    else:
        # With no version banner anywhere there are no component findings and
        # no CVE attributions, so the sentence above would be a row of zeros
        # that reads as a clean estate.
        assessment_result_summary = (
            f"{m['material_total']} findings describe a weakness and carry a "
            f"remediation. {m['material_high']} are high risk and require "
            f"immediate attention: if exploited they can give an attacker "
            f"control of the affected system or its data. "
            f"{m['material_medium']} are medium risk, generally harder to "
            f"exploit or affecting the system only in part. "
            f"{m['material_low']} are low risk. A further "
            f"{m['inventory_total']} entries inventory the services and "
            f"operating systems that answered, and {m['coverage_total']} "
            f"state where this assessment could not reach; both are rolled up "
            f"in the coverage tables rather than counted as weaknesses, "
            f"because an attack surface an attacker would enumerate is not "
            f"itself a defect. "
            f"None is an outdated-component finding. "
            + ("The service scan returned no version for any host, so there was "
               "nothing to match against a vulnerability database."
               if not m.get('versions_obtained', True) else
               "Service versions were read on many ports, but no "
               "component-level CVE matching was carried out against them, so "
               "no outdated-component finding could be produced in either "
               "direction.")
            + " The CVE Inventory sheet of the "
            f"remediation workbook is empty for the same reason. No statement "
            f"about CVE exposure, patch level or end-of-life software is "
            f"supported for any address in this scope, in either direction."
        )

    priorities = _priorities(m)
    return {
        'exec_narrative': exec_narrative,
        'coverage_narrative': coverage_narrative,
        'coverage_rows': cov,
        'result_summary': result_summary,
        'assessment_result_summary': assessment_result_summary,
        'priorities': priorities,
        'profile_name': profile['profile_name'],
        'profile_desc': profile['profile_description'],
    }


def _priorities(m):
    """Ordered so a reader acts before they read about what was not measured.

    An executive reading a numbered list treats item one as the thing to do on
    Monday. Putting the coverage gaps first therefore told a client whose
    domain controllers are coercible to go and fix their credential
    provisioning. Confirmed, exploitable findings lead; the limits of the
    assessment follow. A priority with nothing in it is omitted rather than
    printed with a zero in it.
    """
    out = []

    # ---- what was actually found, in order of consequence ---------------
    top = [t for t in m['top_vulns'] if t['severity'] == 'HIGH'][:3]
    if top:
        out.append(
            'Remediate the confirmed high-severity exposures first: '
            + '; '.join(f"{t['name']} ({t['hosts']} host(s), CVSS "
                        f"{t['risk']:.1f})" for t in top) + '.')
    if m['exploit_count']:
        out.append(
            f"Prioritise the {m['exploit_count']} service endpoint(s) on "
            f"{m['exploit_hosts']} host(s) whose component has a publicly "
            'available exploit, since those need no research effort from an '
            'attacker.')
    if m['locked_out']:
        out.append(
            f"Investigate why {m['locked_out']} host(s) locked the assessment "
            'account out. The same pattern from an attacker would be a '
            'denial-of-service against any account they choose to name.')

    # ---- then the limits of what this assessment could measure -----------
    if m['auth_ok'] == 0:
        out.append(
            'Treat this scope as unassessed at host level. Zero of the '
            f"{m['live']} live hosts accepted the supplied credentials, so "
            'every statement here rests on unauthenticated network checks. '
            'Obtain accounts in the directories that actually own these hosts '
            'and re-run the credentialed stage before acting on the results.')
    else:
        uncovered = len({h['ip'] for h in m['live_hosts']}) - m['auth_ok']
        pct_un = pct(uncovered, m['live'])
        out.append(
            f"Close the credentialed coverage gap. The credentials took "
            f"effect on {m['auth_ok']} of {m['live']} live hosts, so "
            f"{uncovered} host(s), {pct_un} of the responsive estate, carry no "
            'authenticated data at all. Provision an account with the access '
            'the host-internal checks require and re-run the credentialed '
            'stage.')
    if not m.get('versions_obtained', True):
        out.append(
            'Re-run the service enumeration from a position the scan survives. '
            'It returned no open port and no service version on any host while '
            'reporting every host up, so this report carries no software '
            'inventory, no CVE data and no end-of-life determination for any '
            'address in scope. Nothing here should be read as evidence that '
            'the estate is free of known vulnerabilities.')
    # "Blocked" asserts an obstruction that was observed. With no credential
    # supplied nothing was sent, so nothing was blocked, and a client reading
    # this opens a firewall or WMI ticket for a probe that never left the
    # scanner.
    if m.get('creds_offered', True):
        out.append(
            'Restore Windows patch-level enumeration. systeminfo collection was '
            'blocked on every host, so no finding in this report reflects the '
            'installed hotfix list. Until that is fixed the patch posture of the '
            'estate is unmeasured.')
    else:
        out.append(
            'Decide whether a credentialed assessment is wanted. None was '
            'attempted here, so patch state, configuration and local '
            'privilege are unmeasured across the whole scope -- not clean, '
            'unmeasured. An external assessment is the right shape for "what '
            'can be reached from the internet" and the wrong shape for "is '
            'this estate patched".')
    if m['unconfirmed_matches']:
        out.append(
            f"Confirm installed builds for the {m['unconfirmed_matches']} "
            'component finding(s) flagged as build-unconfirmed before '
            'scheduling work. Those were matched against a release line, so '
            'their CVE lists are upper bounds, and vendors that backport '
            'fixes without changing the advertised version will appear '
            'vulnerable here.')
    return out

def run(scope, root, kb_dir, outdir, stamp,
        raw_name='kameki-raw-<date>', expect=None,
        org=ORG, label=None):
    scope_dir = os.path.join(root, scope)
    raw_dir = os.path.join(scope_dir, raw_name)
    targets = K.read_ip_list(os.path.join(
        os.path.dirname(kb_dir), f'targets-{scope}.txt'))
    # reconcile() reports how many assertions ran, which is not the same as
    # none of them failing. With no expectations recorded for this key it runs
    # none, and the console line and the client README both used to claim a
    # pass -- and a literal twelve assertions -- in that case too.
    rec = M.reconcile(expect or scope, raw_dir, targets)
    n_assertions = rec.assertions
    kb, extras = C.load_kb(kb_dir)
    today = dt.date.today().isoformat()
    # 'the first scope' -> 'the first scope'. Any other scope name is a client engagement
    # rather than a numbered scope, so it carries its own label.
    import re as _re
    if label:
        scope_label = label
    elif _re.fullmatch(r'scope\d+', scope):
        scope_label = f'Scope {scope[len("scope"):]}'
    else:
        scope_label = scope.replace('-', ' ').title()

    m = M.build(scope_dir, raw_dir, targets, kb, A.ALIASES, A.FALLBACKS,
                extras, org, scope_label, today,
                suppress_nuclei=A.SUPPRESS_NUCLEI)

    # The scan profile is the line on page 1 that an auditor reads to establish
    # what kind of assessment this was, so it is derived from what the run did
    # and never defaulted.
    #
    # It used to be profiles.get(scope) with a hardcoded credentialed dict as
    # the fallback. That lookup could not hit: build_deliverables passes the
    # literal scope 'engagement', and scan_profile_text holds only the keys
    # 'the first scope', 'the second scope' and 'the client', which are scrub
    # artifacts rather than scope names. So the fallback was the ONLY profile
    # kameKi could emit, and it told a bank that an unauthenticated external
    # scan of three addresses was a "Full Vulnerability - Credentialed Where
    # Possible" assessment with "domain credentials applied where they were
    # accepted". No credentials existed.
    profiles = extras.get('scan_profile_text', {})
    profile = profiles.get(scope)
    if not profile:
        _auth = m.get('auth_ok') or 0
        _smb = m.get('smb_hosts') or 0
        if _auth > 0:
            profile = {
                'profile_name': 'Credentialed Assessment',
                'profile_description':
                    'Network, service and web assessment, with credentialed '
                    'collection on the %d host(s) that accepted the supplied '
                    'account.' % _auth}
        elif _smb > 0:
            profile = {
                'profile_name': 'Unauthenticated - Credentials Supplied but '
                                'Not Accepted',
                'profile_description':
                    'Network, service and web assessment. Credentialed '
                    'collection was attempted against %d host(s) and no '
                    'session was established, so every result here rests on '
                    'unauthenticated checks.' % _smb}
        else:
            profile = {
                'profile_name': 'Unauthenticated Assessment',
                'profile_description':
                    'Network, service and web assessment by unauthenticated '
                    'checks only. No credentialed collection was performed, so '
                    'nothing here reflects a host\'s configuration or its '
                    'installed updates.'}

    n = narratives(m, profile, org)
    ctx = dict(m)
    ctx.update(n)
    ctx['audited'] = m['scan_start']
    ctx['tooling'] = TOOLING.format(tools=tooling_for(raw_dir, m))
    ctx['avg_per_asset'] = (round(m['total_hm'] / m['assets_with_findings'], 1)
                            if m['assets_with_findings'] else 0.0)
    ctx['top_hosts'] = m['hosts_with_findings']
    ctx['all_hosts'] = m['live_hosts']
    ctx['unassessed_hosts'] = m['unassessed_hosts']
    # What was actually tried against them. The internal run probes ICMP
    # plus 445/3389/22; the external one sweeps the scope's own range.
    ctx['unassessed_reason'] = (
        'No response on any port in the scanned range'
        if os.path.exists(os.path.join(raw_dir, 'check-state.txt'))
        else 'No response to ICMP echo or TCP SYN on 445, 3389, 22')
    ctx['service_rows'] = [h for h in sorted(m['live_hosts'],
                                             key=lambda x: M.ipkey(x['ip']))
                           if h['ports']]
    ctx['detail_hosts'] = [h for h in m['hosts'] if h['findings']]

    os.makedirs(outdir, exist_ok=True)
    base = f'{org}-VA-{scope_label.replace(" ", "")}'
    paths = {}
    paths['executive'] = R.build_executive(
        ctx, os.path.join(outdir, f'{base}-Executive-Vrms-{stamp}.pdf'))
    paths['summary'] = R.build_summary(
        ctx, os.path.join(outdir, f'{base}-Vulnerability-Summary-{stamp}.pdf'))
    paths['assessment'] = R.build_assessment(
        ctx, os.path.join(outdir,
                          f'{base}-Vulnerability-Assessment-{stamp}.pdf'))

    hm = [f for f in m['findings'] if f['severity'] in ('HIGH', 'MEDIUM')]
    hm.sort(key=lambda f: (M.ipkey(f['ip']), M.SEV_RANK[f['severity']],
                           -(f.get('cvss_v2_score') or 0)))
    by_host_hm = {}
    for f in hm:
        by_host_hm.setdefault(f['ip'], []).append(f)
    host_meta = {h['ip']: h for h in m['hosts']}
    rt_hosts = set((m.get('retest') or {}).get('hosts') or [])
    rt_date = (m.get('retest') or {}).get('date', '')
    live_set = {h['ip'] for h in m['live_hosts']}
    assets = []
    for h in sorted(m['hosts'], key=lambda x: M.ipkey(x['ip'])):
        if h['ip'] not in live_set:
            continue
        if h['ip'] in rt_hosts:
            note = (f"Confirmed live only by the {rt_date} retest. Ports are a "
                    f"floor proven on the wire, not a full inventory; no "
                    f"service version, CVE, web or patch data was obtained."
                    if h['ports'] else
                    f"Confirmed live only by the {rt_date} retest. No port "
                    f"answered, so nothing beyond the discovery reply is "
                    f"known about this host.")
        elif not h['ports']:
            note = 'Responded to discovery; no open port observed.'
        else:
            note = ''
        assets.append({'ip': h['ip'], 'hostname': h['hostname'] or '-',
                       'ports': h['ports'], 'note': note})
    paths['remediation'] = X.build_workbook(
        os.path.join(outdir, f'{base}-Remediation-{stamp}.xlsx'),
        hm, by_host_hm, {'high': m['high'], 'medium': m['medium']},
        m['scan_start'], f'{org}-VA-{scope_label.replace(" ", "")}',
        host_meta, assets, cve_inventory=m['cve_inventory'])
    paths['readme'] = write_readme(
        os.path.join(outdir, 'README.md'), ctx, m,
        {k: os.path.basename(v) for k, v in paths.items()},
        dt.datetime.now().strftime('%a %b %d %Y %H:%M:%S'), raw_name, org,
        n_assertions=n_assertions)
    ctx['n_assertions'] = n_assertions
    return m, ctx, paths


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('scope')
    ap.add_argument('--root', required=True)
    ap.add_argument('--kb', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--stamp', required=True)
    ap.add_argument('--raw', default='kameki-raw-<date>',
                    help='raw evidence directory under <root>/<scope>')
    ap.add_argument('--expect', default=None,
                    help='reconciliation key in kameki_model.EXPECTED, '
                         'defaults to the scope name')
    ap.add_argument('--org', default=ORG,
                    help='client name as it appears on every deliverable')
    ap.add_argument('--label', default=None,
                    help='engagement label, default "Scope N" or the '
                         'title-cased scope name')
    a = ap.parse_args()
    m, ctx, paths = run(a.scope, a.root, a.kb, a.out, a.stamp,
                        raw_name=a.raw, expect=a.expect,
                        org=a.org, label=a.label)
    print(f"=== {a.scope}")
    n = ctx['n_assertions']
    if n:
        print(f'  reconciliation: {n} parsing assertions passed')
    else:
        print(f'  reconciliation: NOT RECONCILED -- no expectations '
              f'recorded under "{a.expect or a.scope}"')
    print(f"  supplied={m['supplied']} live={m['live']} "
          f"auth_ok={m['auth_ok']} findings={m['total']} "
          f"H={m['high']} M={m['medium']} L={m['low']} "
          f"avg_risk={m['avg_risk']} distinct_cves={m['distinct_cves']}")
    if m['gaps']:
        print(f"  CONTENT GAPS: {m['gaps']}")
    for k, v in paths.items():
        print(f"  {k}: {v} ({os.path.getsize(v):,} bytes)")




README = """# {org} - Vulnerability Assessment deliverables ({scope_label})

{prepared_by}
Generated on {generated} from the raw scan evidence in `{raw_name}/`.
{profile_line}

| File | Purpose |
| --- | --- |
| `{exec_name}` | Executive VRMS. Headline statistics, severity split, highest-risk assets, coverage and priorities. |
| `{summary_name}` | Vulnerability Summary. Scan information, per-host risk table, services and ports, top vulnerabilities, most affected components, coverage. |
| `{assessment_name}` | Vulnerability Assessment. Every finding in full, grouped by host, with the evidence file that produced it. |
| `{remediation_name}` | Remediation workbook. `Remediation Detail` lists every high and medium finding as one row; `Remediation` is a per-host worksheet with assignment and status columns; `Asset Summary` lists hosts and open ports; `CVE Inventory` is the flat per-CVE listing behind the component findings. |

## What was assessed

| Measure | Result |
| --- | --- |
| Addresses supplied | {supplied} |
| Responded to discovery | {live} |
| Did not respond | {no_response} |
| Exposed an SMB service | {smb_hosts} |
{credential_rows}| Web services identified | {web_hosts} |
| Findings recorded | {total} weaknesses ({high} high, {medium} medium, {low} low) |
| Also recorded | {inventory_total} attack-surface inventory entries, {coverage_total} coverage and process statements |
| Distinct CVEs | {cve_cell} |
| CVE attributions behind the component findings | {cve_inst_cell} |
| Component findings matched at release-line precision | {release_cell} |
{retest_row}

## How to read the scores

A finding's CVSS Score is the CVSS v2 base score published by the source
vulnerability database, which is the convention the external VA report used.
Where the advisory also publishes a CVSS v3.1 vector and score, both are shown
in the finding, but severity and risk follow the v2 score.
Severity follows that score: High from 7.0, Medium from 4.0, Low below 4.0.
A host's Risk Score is the highest score observed on that host on a 0-1000
scale, which is the same convention the external VA report used.

## Limits you must carry into any decision

{patch_limit}{cve_limit}3. Credentialed coverage was {auth_pct} of live hosts. {coverage_note}{noverdict_note}
4. {no_response} supplied address(es) never responded and were not assessed at
   all.{no_response_note} Confirm they are genuinely decommissioned.
{retest_limit}
## Traceability

Every finding names its source file in the Evidence field. {traceability}
"""


def write_readme(path, ctx, m, names, generated,
                 raw_name='kameki-raw-<date>', org=ORG,
                 n_assertions=0):
    auth_pct = pct(m['auth_ok'], m['live'])
    # The whole block below explains WHY a credential did not work. With none
    # supplied there is no why: the stage did not run. Saying "every attempt
    # was refused ... the account appears to be wrong, disabled, expired" of a
    # logon nobody attempted sends the client to fix an account that was never
    # used, and it is the sentence a reader trusts most because it sounds
    # diagnostic.
    if not m.get('creds_offered', True):
        note = ('No credentialed logon was attempted against any host, so '
                'this scope is unauthenticated in substance and nothing was '
                'refused. Nothing here reflects configuration, patch state '
                'or local privilege on any host. That is an absence of '
                'measurement, not a clean result, and it must not be read as '
                'the hosts having been checked and found sound.')
    elif m['auth_ok'] == 0:
        # Why nothing authenticated is only knowable when the credential's own
        # directory is known. With nothing authenticated anywhere and no UPN
        # suffix recorded, m['authorities'] is empty and a directory
        # explanation is not supportable -- on the client (17 December 2026) the
        # account was presented as corp.example\svc-scan to hosts reporting
        # corp.example and refused with STATUS_LOGON_FAILURE, which points at
        # the account, not at the directory. Blaming the directory would send
        # the client after the wrong remediation.
        if m.get('authorities'):
            note = ('No host accepted the supplied credentials, so this scope '
                    'is unauthenticated in substance. The in-scope hosts '
                    'belong to directories the supplied account does not '
                    'cover.')
        else:
            note = ('No host accepted the supplied credentials, so this scope '
                    'is unauthenticated in substance. Every attempt was '
                    'refused by the directory the host itself reported, so '
                    'the account appears to be wrong, disabled, expired or '
                    'not permitted to log on remotely. Confirm the account '
                    'state and re-run before treating any credentialed '
                    'result as measured.')
    else:
        note = (f"{m['auth_fail']} host(s) rejected the credentials and "
                f"{m['no_smb']} live host(s) exposed no SMB channel, so those "
                'are covered by unauthenticated checks only.')
    measured = (m.get('versions_obtained', True)
                and m.get('cve_source_present', True))
    cve_cell = m['distinct_cves'] if measured else 'Not assessed'
    cve_inst_cell = m['cve_instance_count'] if measured else 'Not assessed'
    release_cell = m['unconfirmed_matches'] if measured else 'Not assessed'
    if measured:
        cve_limit = (
            "2. Service CVE findings are version inferences, reported once per "
            "host and\n   component because one upgrade clears them all. nmap's "
            "vulners script\n   compares the advertised banner version against a "
            "CVE database. It does not\n   attempt exploitation and does not "
            "model vendor backported patches, so a\n   fully patched host can "
            "still appear here. Where the match was made against\n   a release "
            "line rather than a specific build, the finding says so and its\n   "
            "CVE count is an upper bound. Confirm the installed build before "
            "scheduling\n   work. The per-CVE detail is in the CVE Inventory "
            "sheet.\n")
    elif not m.get('versions_obtained', True):
        cve_limit = (
            "2. There is no CVE data in this report, and that is an absence of\n"
            "   measurement rather than a clean result. The service scan returned "
            "no\n   version for any host, so nothing could be compared against a\n"
            "   vulnerability database, and no end-of-life determination, web "
            "application\n   test or TLS review was possible either. The CVE "
            "Inventory sheet is empty\n   for the same reason. Nothing here "
            "supports a statement about this estate's\n   CVE exposure in either "
            "direction.\n")
    else:
        # Versions were read but no CVE source reached the generator. Saying
        # "returned no version" here would be a false statement about the run.
        cve_limit = (
            "2. There is no CVE data in this report, and that is an absence of\n"
            "   measurement rather than a clean result. Service versions were "
            "read on\n   many ports, but no component-level CVE matching was "
            "carried out against\n   them, so every CVE count here is zero for "
            "want of an input and not\n   because a vulnerability database was "
            "consulted and came back clean. The\n   CVE Inventory sheet is empty "
            "for the same reason. Nothing here supports a\n   statement about "
            "this estate's CVE exposure in either direction.\n")
    nv = m.get('auth_noverdict') or 0
    noverdict_note = (
        f" A further {nv} SMB-reachable host(s) produced no credential verdict "
        f"at all, so nothing is known about whether the credentials would have "
        f"been accepted there." if nv else '')
    dirs = m.get('directories') or []
    if dirs and m.get('authorities'):
        shown = ', '.join(dirs[:6]) + (', and others' if len(dirs) > 6 else '')
        note = note.replace(
            'directories the supplied account does not cover.',
            f'directories the supplied account does not cover: {shown}.')
    rt = m.get('retest')
    no_response_note = (
        f" They were also outside the {rt['date']} retest, so they are "
        f"unconfirmed rather than retested and still absent." if rt else '')
    if rt:
        retest_limit = (
            f"5. {rt['count']} of the {m['live']} live hosts answered only on "
            f"the retest of {rt['date']}, after not responding in the original\n"
            f"   window. That retest confirmed they are live and read "
            f"protocol-level facts\n"
            f"   where a Windows service answered. It obtained no service "
            f"version, so no CVE\n"
            f"   matching, script check, web sweep, TLS result or patch level "
            f"exists for any of\n"
            f"   them, and {len(rt['no_ports'])} exposed no port that could be "
            f"confirmed at all. Their low finding\n"
            f"   counts are an absence of measurement, not a clean result, and "
            f"the fall in average\n"
            f"   asset risk score is that widened denominator rather than any "
            f"remediation. The\n"
            f"   ports listed for them are a floor proven on the wire, not an "
            f"inventory: the port\n"
            f"   scan on that path was dropped in transit. Rescan them from "
            f"the same segment,\n"
            f"   with the filtering device coordinated and an account valid in "
            f"their own directory,\n"
            f"   before treating them as peers of the rest of the scope.\n"
            f"6. The {rt['count']} addresses above are listed in "
            f"`{raw_name}/retest-manifest.txt`.\n")
        retest_row = (f"| Confirmed live only by the {rt['date']} retest | "
                      f"{rt['count']} |")
    else:
        retest_limit = ''
        retest_row = ''
    with open(path, 'w', encoding='utf-8') as fh:
        offered = m.get('creds_offered', True)
        profile_line = (
            'These four files mirror the deliverable set produced by the\n'
            'credentialed internal VA, so they can be read side by side.'
            if offered else
            'This is an unauthenticated assessment: no credentialed logon was\n'
            'attempted, so it records what the estate exposes, not what is\n'
            'installed on it.')
        credential_rows = (
            '| Accepted the supplied credentials | %s |\n'
            '| Locked the assessment account out | %s |\n'
            % (m['auth_ok'], m['locked_out']) if offered else
            '| Credentialed assessment | Not assessed - no logon attempted |\n')
        patch_limit = (
            '1. Windows patch-level enumeration produced no data. systeminfo '
            'collection was\n   blocked on every host, so nothing here reflects '
            'the installed hotfix list.\n' if offered else
            '1. Patch state, configuration and local privilege are unmeasured '
            'across the\n   whole scope. No credentialed logon was attempted, so '
            'nothing was\n   collected from inside any host. That is an absence '
            'of measurement,\n   not a clean result.\n')
        fh.write(README.format(
            org=org, scope_label=ctx['scope_label'], generated=generated,
            raw_name=raw_name, profile_line=profile_line,
            credential_rows=credential_rows, patch_limit=patch_limit,
            retest_limit=retest_limit, retest_row=retest_row,
            no_response_note=no_response_note,
            cve_cell=cve_cell, cve_inst_cell=cve_inst_cell,
            release_cell=release_cell, cve_limit=cve_limit,
            noverdict_note=noverdict_note,
            exec_name=names['executive'], summary_name=names['summary'],
            assessment_name=names['assessment'],
            remediation_name=names['remediation'],
            supplied=m['supplied'], live=m['live'],
            no_response=m['no_response'], smb_hosts=m['smb_hosts'],
            auth_ok=m['auth_ok'], locked_out=m['locked_out'],
            prepared_by=(
                f"Prepared by {_pdf.FIRM}." if _pdf.FIRM and not _pdf.CONTACT_EMAIL
                else f"Prepared by {_pdf.FIRM}. {_pdf.CONTACT_LEAD}{_pdf.CONTACT_EMAIL}."
                if _pdf.FIRM else
                f"{_pdf.CONTACT_LEAD}{_pdf.CONTACT_EMAIL}." if _pdf.CONTACT_EMAIL
                else "Generated by kameKi."),
            web_hosts=m['web_hosts'],
            # Material counts, matching the PDFs. Passing m['total'] and
            # m['low'] here left the README saying 659/654 while the documents
            # beside it said 42/37.
            total=m['material_total'], high=m['material_high'],
            medium=m['material_medium'], low=m['material_low'],
            inventory_total=m['inventory_total'],
            coverage_total=m['coverage_total'],
            distinct_cves=m['distinct_cves'], auth_pct=auth_pct,
            cve_instance_count=m['cve_instance_count'],
            unconfirmed=m['unconfirmed_matches'],
            coverage_note=note,
            # This used to be the literal 12, printed whether or not a single
            # assertion had run. Reconciliation is keyed per engagement, and
            # with no key configured reconcile() returns an empty list -- so a
            # client document was told twelve checks had passed when none had
            # been attempted. That is the one thing this tool exists to stop:
            # "not assessed" reading as "assessed, nothing found".
            traceability=(_TRACEABILITY_RECONCILED % n_assertions
                          if n_assertions else _TRACEABILITY_UNRECONCILED)))
    return path


_TRACEABILITY_RECONCILED = (
    'The generator ran %d reconciliation assertions against the raw evidence '
    'before it wrote anything, covering host counts, open-port counts, '
    'vulners row counts and the distinct-CVE set. A parsing regression aborts '
    'the build rather than producing a wrong report.')

_TRACEABILITY_UNRECONCILED = (
    'No reconciliation assertions ran for this build. They compare the '
    'evidence against counts measured by hand after an earlier run of the '
    'same scope, and none were recorded for this one, so nothing here was '
    'checked against a prior expectation. The figures above are what the '
    'generator measured from the evidence on this run.')


if __name__ == '__main__':
    main()
