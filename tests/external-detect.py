#!/usr/bin/env python3
"""The external detectors, against evidence built here rather than a real scan.

Two properties matter more than any individual rule.

It must contribute NOTHING to an internal report. The module is loaded for
every run, and an internal evidence directory must come out of it unchanged.

Every id it emits must exist in the knowledge base. A detector that emits an id
no entry covers produces a finding with no summary, no impact and no solution,
which renders as an empty row rather than failing -- so it ships looking like a
finding somebody forgot to write up.
"""

import glob
import io
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'report'))
import kameki_rules_external as X                                # noqa: E402

PASS = FAIL = 0


def ok(label, extra=''):
    global PASS
    PASS += 1
    print('  PASS  %-56s %s' % (label, extra))


def no(label, want, got):
    global FAIL
    FAIL += 1
    print('  FAIL  %-56s expected %s, got %s' % (label, want, got))


def eq(label, want, got):
    ok(label, got) if want == got else no(label, want, got)


def w(d, name, text):
    p = os.path.join(d, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    io.open(p, 'w', encoding='utf-8').write(text)


def build(d):
    """One external evidence directory, with a case for each detector."""
    w(d, 'check-state.txt', '\n'.join([
        'ports\t198.51.100.9\tnot-assessed\tno port answered',
        'content\thttps://web-01.example\tnot-assessed\tcanary fell from 200 to 403',
        'tls\t198.51.100.4:443\tnot-assessed\ttestssl.sh timed out at 300',
        'scope\tedge-01.example\tnot-assessed\tcdn-or-waf-edge (203.0.113.9)',
        'credentialed\t198.51.100.2\tnot-assessed\tno credentials supplied',
        'ports\t198.51.100.1\tdone\t4 port(s)',
    ]) + '\n')
    w(d, 'ip-names.txt', '198.51.100.1\tweb-01.example\n198.51.100.2\tsrv-01.example\n')
    w(d, 'open-ports.txt', '\n'.join([
        '198.51.100.1:443', '198.51.100.1:3389', '198.51.100.1:3306',
        '198.51.100.1:23', '198.51.100.2:445', '198.51.100.2:8081',
    ]) + '\n')
    w(d, 'service-cves.txt',
      '443/tcp  open  https   nginx 1.18.0\n'
      '3389/tcp open  ms-wbt-server Microsoft Terminal Services\n'
      '3306/tcp open  mysql   MySQL 5.7.33\n'
      '23/tcp   open  telnet  Linux telnetd\n'
      '445/tcp  open  microsoft-ds Windows Server 2019\n'
      '8081/tcp open  http    Jetty 9.4\n')
    w(d, 'in-scope.txt', '198.51.100.1\n198.51.100.2\n')
    w(d, 'assets.txt', 'web-01.example\nsrv-01.example\nedge-01.example\n')
    w(d, 'third-party.txt', '203.0.113.9\tcdn-or-waf-edge\tedge-01.example\n')
    w(d, 'origin-compare.txt',
      'edge-01.example\t198.51.100.1\tcloudflare\tsame\tidentical response body\n'
      'edge-02.example\t198.51.100.2\tcloudflare\tdifferent\tbodies differ\n')
    w(d, 'takeover-candidates.txt',
      'old-01.example\tsomething.s3.amazonaws.com\tcname target does not resolve\n')
    w(d, 'tls-endpoints.txt', '198.51.100.1:443\n198.51.100.4:443\n')
    w(d, 'tls-timeout.txt', '198.51.100.4:443\n')
    w(d, 'tls/198.51.100.1_443.txt',
      ' Certificate Validity (UTC)   expired (2024-01-01 --> 2025-01-01)\n'
      ' TLS 1.0                      offered (deprecated)\n'
      ' Triple DES Ciphers / IDEA    offered\n')
    w(d, 'http-surface.txt',
      'http://198.51.100.1:8080/\t200\tAdmin\tnginx\t\t512\n'
      'https://web-01.example/\t200\tHome\tnginx\t\t900\n'
      'http://198.51.100.2/\t301\t\tnginx\t\t0\n')
    w(d, 'http-headers.txt', '\n'.join([
        'https://web-01.example/\tstrict-transport-security\tabsent',
        'https://web-01.example/\tcontent-security-policy\tabsent',
        'https://web-01.example/\tx-frame-options\tpresent',
    ]) + '\n')
    w(d, 'nuclei.json', json.dumps([
        {'template-id': 'git-config', 'host': 'https://web-01.example',
         'matched-at': 'https://web-01.example/.git/config',
         'ip': '198.51.100.1', 'info': {'severity': 'high'}},
        {'template-id': 'some-unmapped-check', 'host': 'https://web-01.example',
         'matched-at': 'https://web-01.example/x', 'ip': '198.51.100.1',
         'info': {'severity': 'medium'}},
        {'template-id': 'tech-detect', 'host': 'https://web-01.example',
         'matched-at': 'https://web-01.example/', 'ip': '198.51.100.1',
         'info': {'severity': 'info'}},
    ]))
    w(d, 'auth-ok.txt', '198.51.100.2\n')
    w(d, 'smb-hosts.txt', '198.51.100.2\n')


def main():
    kb_ids = set()
    for f in glob.glob(os.path.join(ROOT, 'report', 'kb', '*.json')):
        for e in (json.load(io.open(f, encoding='utf-8')).get('entries') or []):
            kb_ids.add(e['id'])

    d = tempfile.mkdtemp()
    try:
        build(d)
        recs = X.detect({}, {}, None, {}, 'scope', '2026-12-24', raw_dir=d)
        by = {}
        for r in recs:
            by.setdefault(r['kb_id'], []).append(r)

        print('\nit contributes nothing to an internal report')
        internal = tempfile.mkdtemp()
        try:
            w(internal, 'service-cves.txt', '443/tcp open https nginx\n')
            eq('no check-state.txt means no findings', 0,
               len(X.detect({}, {}, None, {}, 's', '2026-12-24', raw_dir=internal)))
            eq('a missing directory means no findings', 0,
               len(X.detect({}, {}, None, {}, 's', '2026-12-24',
                            raw_dir=os.path.join(internal, 'nope'))))
            eq('no raw_dir at all means no findings', 0,
               len(X.detect({}, {}, None, {}, 's', '2026-12-24')))
        finally:
            shutil.rmtree(internal, ignore_errors=True)

        print('\nevery id it emits is covered by the knowledge base')
        unknown = sorted(set(by) - kb_ids)
        eq('no finding has an id with no entry behind it', [], unknown)

        print('\nports are classified by number, not by the name nmap guessed')
        eq('3389 is a management interface', 1,
           len(by.get('management-interface-internet-exposed', [])))
        eq('3306 is a database listener', 1,
           len(by.get('database-listener-internet-exposed', [])))
        eq('23 is a cleartext service', 1,
           len(by.get('legacy-cleartext-service-internet-exposed', [])))
        eq('445 is reported on its own', 1, len(by.get('smb-internet-exposed', [])))
        eq('443 and 8081 are inventory, not findings', 2,
           len(by.get('unexpected-port-inventory', [])))

        print('\na database listener does not claim unauthenticated access')
        db = by['database-listener-internet-exposed'][0]['detection_result']
        ok('it says access was NOT tested') if 'NOT tested' in db \
            else no('it says access was NOT tested', 'present', 'absent')

        print('\nthe origin comparison is reported as what it proved')
        eq('an identical body is the bypass finding', 1,
           len(by.get('cdn-origin-directly-reachable', [])))
        bypass = by['cdn-origin-directly-reachable'][0]['detection_result']
        ok('it warns about an allowlisted source address') \
            if 'allowlisted' in bypass else \
            no('it warns about an allowlisted source address', 'present', 'absent')
        inv = ' '.join(r['detection_result'] for r
                       in by.get('asset-inventory-external-surface', []))
        ok('a differing body asserts no bypass') if 'asserts no bypass' in inv \
            else no('a differing body asserts no bypass', 'present', 'absent')

        print('\na dangling CNAME is a candidate and says so')
        tk = by.get('subdomain-takeover-candidate', [])
        eq('one candidate', 1, len(tk))
        if tk:
            t = tk[0]['detection_result']
            ok('it says CANDIDATE') if 'CANDIDATE' in t else \
                no('it says CANDIDATE', 'present', 'absent')
            ok('it declines to register the name') if 'not attempted' in t else \
                no('it declines to register the name', 'present', 'absent')

        print('\nTLS: a transcript is parsed, a timeout is not a clean result')
        eq('the expired certificate is found', 1,
           len(by.get('tls-certificate-expired', [])))
        eq('the obsolete protocol is found', 1,
           len(by.get('tls-protocol-obsolete-enabled', [])))
        eq('the weak cipher is found', 1,
           len(by.get('tls-weak-cipher-suite-offered', [])))
        to = [r for r in by.get('tls-endpoint-not-assessed-timeout', [])]
        eq('the timed-out endpoint is a coverage statement', 1, len(to))
        if to:
            ok('and it says it must not be read as clean') \
                if 'found clean' in to[0]['detection_result'] else \
                no('and it says it must not be read as clean', 'present', 'absent')

        print('\ncleartext HTTP is judged on content, not on the port number')
        pl = by.get('plaintext-http-serves-content', [])
        eq('8080 serving 200 is reported', 1, len(pl))
        if pl:
            eq('on the port it actually answered on', 8080, pl[0]['port'])

        print('\nnuclei: mapped, unmapped and informational')
        eq('a .git template maps to its own entry', 1,
           len(by.get('exposed-version-control-directory', [])))
        eq('an unmapped match is still reported', 1,
           len(by.get('nuclei-template-confirmed-vulnerability', [])))
        eq('an info template is inventory', 1,
           len(by.get('software-version-disclosed', [])))

        print('\ncoverage: every not-assessed line becomes a statement')
        eq('the host that answered nothing', 1,
           len(by.get('asset-not-assessed-no-response', [])))
        eq('the blocked content discovery', 1,
           len(by.get('content-discovery-incomplete-blocked', [])))
        eq('the third-party address', 1,
           len(by.get('asset-not-assessed-third-party', [])))
        for r in recs:
            if 'not-assessed' in r.get('evidence_file', '') or \
               r['kb_id'].startswith(('asset-not-assessed', 'content-discovery',
                                      'tls-endpoint-not-assessed')):
                if 'found clean' not in r['detection_result']:
                    no('every coverage row refuses the clean reading',
                       'present', r['kb_id'])
                    break
        else:
            ok('every coverage row refuses the clean reading')

        print('\ncredentialed access from the internet is its own finding')
        eq('the successful logon is reported', 1,
           len(by.get('credentialed-access-succeeded-from-internet', [])))
        ca = by['credentialed-access-succeeded-from-internet'][0]['detection_result']
        ok('it stands whether or not more was found') \
            if 'whether or not' in ca else \
            no('it stands whether or not more was found', 'present', 'absent')

        print('\nevery gap the scanner records reaches the report')
        # ext_state writes a line per asset per check; _coverage turns the
        # not-assessed ones into rows, but only for check names present in
        # COVERAGE_BY_CHECK -- it does `kb = COVERAGE_BY_CHECK.get(check)`
        # and then `continue`. So a stage that records a gap under a name
        # nobody mapped writes it to the evidence and the report drops it,
        # which is the write-only failure that once told a client three live
        # hosts were decommissioned. This is the check that it cannot recur.
        import re as _re
        emitted = set()
        for sh in sorted(glob.glob(os.path.join(ROOT, 'lib', '*.sh'))):
            body = io.open(sh, encoding='utf-8').read()
            for m in _re.finditer(r'ext_state\s+([a-z]+)\s+\S+\s+not-assessed',
                                  body):
                emitted.add(m.group(1))
        eq('at least one gap-recording call was found', True, len(emitted) > 0)
        unmapped = sorted(c for c in emitted if c not in X.COVERAGE_BY_CHECK)
        eq('every not-assessed check name is mapped to an entry', [], unmapped)
        unknown = sorted(set(X.COVERAGE_BY_CHECK.values()) - kb_ids)
        eq('every mapped entry exists in the knowledge base', [], unknown)

        print('\na check that did not run because its tool is absent')
        td = tempfile.mkdtemp(dir=d)
        with io.open(os.path.join(td, 'check-state.txt'), 'w',
                     encoding='utf-8') as fh:
            fh.write('tooling\tscope\tnot-assessed\tcdncheck is not installed\n')
            fh.write('tooling\tscope\tnot-assessed\tdnsx is not installed\n')
            fh.write('tooling\tscope\tdone\tthis one is not a gap\n')
        trows = X.detect({}, {}, {}, {}, 'engagement', '2026-12-26', raw_dir=td)
        tool_rows = [r for r in trows
                     if r['kb_id'] == 'check-not-run-tool-absent']
        eq('one row per absent tool', 2, len(tool_rows))
        eq('a completed check produces no gap row', 0,
           len([r for r in trows if 'not a gap' in r['detection_result']]))
        said = ' '.join(r['detection_result'] for r in tool_rows)
        eq('the row names the tool', True, 'cdncheck' in said and 'dnsx' in said)

        print('\nno credential value appears in any detection result')
        leaked = [r['kb_id'] for r in recs
                  if 'password' in r['detection_result'].lower()
                  and 'redacted' not in r['detection_result'].lower()
                  and 'password policy' not in r['detection_result'].lower()]
        eq('nothing emits a credential', [], leaked)

        print('\n  %d passed, %d failed   (%d findings from the fixture)'
              % (PASS, FAIL, len(recs)))
        return 1 if FAIL else 0
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
