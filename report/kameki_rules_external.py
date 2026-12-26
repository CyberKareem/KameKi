"""Detectors for the external assessment's evidence.

This module is loaded alongside the internal rule modules and does nothing
unless the evidence directory is an external one, which it recognises by
check-state.txt -- the per-asset record of which checks finished and which a
control cut short. An internal run has no such file and is unaffected.

Three rules govern everything here, and they are the reason the module exists
rather than the detection being folded into the internal rules.

NOTHING IS INFERRED FROM A NAME. A host called 'vcenter' is not a vCenter and a
share called 'backup' is not a backup. Every finding below rests on a port that
answered, a banner that was returned, a template that matched or a body that was
retrieved, and where the only available basis is weaker than that, the finding
says so in the text a client reads.

ABSENCE IS NOT A RESULT. check-state.txt carries three states per check and the
coverage detectors below turn every not-assessed line into a statement the
report must print. A control that blocked content discovery after fifty requests
leaves the same empty file as a host with nothing to find, and the only thing
that tells them apart is this record.

A COUNT IS NOT A FINDING. Ports that answered and versions that were disclosed
are attack surface; they are emitted under ids the generator routes to the
inventory table, so that 42 material findings are not buried in 659 rows.
"""

import json
import os
import re

# ---------------------------------------------------------------------------
#  Port classification
#
#  By NUMBER, which is what answered, never by the service name nmap guessed.
#  The guess is carried into the text as a guess.
# ---------------------------------------------------------------------------
MANAGEMENT = {
    3389: 'ms-wbt-server', 5985: 'wsman', 5986: 'wsman-tls', 22: 'ssh',
    5900: 'vnc', 5901: 'vnc', 623: 'ipmi', 664: 'ipmi-tls',
    902: 'vmware-auth', 5480: 'vami', 9443: 'vsphere-ui', 10000: 'webmin',
    2375: 'docker', 2376: 'docker-tls', 6443: 'kube-apiserver',
    8006: 'proxmox', 161: 'snmp',
}
DATABASE = {
    1433: 'ms-sql-s', 1521: 'oracle-tns', 3306: 'mysql', 5432: 'postgresql',
    27017: 'mongod', 27018: 'mongod', 6379: 'redis', 9200: 'elasticsearch',
    9300: 'elasticsearch', 11211: 'memcached', 5984: 'couchdb',
    7000: 'cassandra', 9042: 'cassandra', 2181: 'zookeeper',
}
CLEARTEXT = {
    23: 'telnet', 21: 'ftp', 512: 'exec', 513: 'login', 514: 'shell',
    110: 'pop3', 143: 'imap', 79: 'finger', 69: 'tftp', 7: 'echo',
    13: 'daytime', 19: 'chargen', 37: 'time', 512.1: 'rexec',
}
SMB_PORTS = {445: 'microsoft-ds', 139: 'netbios-ssn'}

# ---------------------------------------------------------------------------
#  nuclei template -> knowledge base entry
#
#  Ordered: the first pattern that matches a template id wins, so the specific
#  precedes the general. A template that matches nothing here still produces a
#  finding under nuclei-template-confirmed-vulnerability, because a positive
#  match that no mapping covers must not disappear.
# ---------------------------------------------------------------------------
NUCLEI_MAP = [
    (re.compile(r'default-log|-default-cred|default-password', re.I),
     'default-credentials-accepted'),
    (re.compile(r'(^|[-/])(git|svn|hg)-(config|exposure|credentials)|\.git[-/]|dot-git', re.I),
     'exposed-version-control-directory'),
    (re.compile(r'backup|\.bak|sql-dump|db-dump|env-file|dotenv|config-exposure', re.I),
     'exposed-backup-or-configuration-file'),
    (re.compile(r'dir-listing|directory-listing|listing-enabled', re.I),
     'directory-listing-enabled'),
    (re.compile(r'swagger|openapi|api-doc|graphql-detect|graphiql', re.I),
     'api-documentation-exposed'),
    (re.compile(r'\bcors\b|cors-misconfig', re.I), 'cors-policy-permissive'),
    (re.compile(r'stacktrace|error-page|debug-|trace-axd|elmah|phpinfo', re.I),
     'verbose-error-or-stack-trace-exposed'),
    (re.compile(r'login|admin-panel|-panel$|console|management-interface', re.I),
     'exposed-administrative-interface'),
]

HEADERS_REQUIRED = ('strict-transport-security', 'content-security-policy',
                    'x-frame-options', 'x-content-type-options')

# testssl.sh verdict line -> knowledge base entry. The transcript is parsed for
# the finding line, not for the absence of one: an endpoint whose transcript has
# no verdict at all was not assessed and belongs in the coverage statement.
# Every pattern that anchors with ^ carries re.M: without it the anchor binds
# to the start of the whole transcript rather than each line, and the rule
# silently never fires -- which reads as an endpoint with nothing wrong.
TLS_RULES = [
    (re.compile(r'expired', re.I), 'tls-certificate-expired',
     re.compile(r'^\s*Certificate Validity|expired', re.I | re.M)),
    (re.compile(r'does not match supplied URI|not match supplied URI|no matching|via CN only',
                re.I), 'tls-certificate-hostname-mismatch', None),
    (re.compile(r'self[- ]signed|chain of trust NOT ok|untrusted', re.I),
     'tls-certificate-self-signed-or-untrusted-chain', None),
    (re.compile(r'^\s*(SSLv2|SSLv3|TLS 1\.0|TLS 1\.1)\s+offered', re.I | re.M),
     'tls-protocol-obsolete-enabled', None),
    (re.compile(r'(NULL|anonymous|EXPORT|RC4|3DES|Triple DES|LOW).{0,40}offered', re.I),
     'tls-weak-cipher-suite-offered', None),
    (re.compile(r'(No|no) Forward Secrecy|FS is offered.{0,10}no', re.I),
     'tls-no-forward-secrecy', None),
]

# A not-assessed line in check-state.txt -> the coverage entry that reports it.
COVERAGE_BY_CHECK = {
    'scope': 'asset-not-assessed-third-party',
    'discovery': 'asset-not-assessed-third-party',
    'ports': 'asset-not-assessed-no-response',
    'tls': 'tls-endpoint-not-assessed-timeout',
    'content': 'content-discovery-incomplete-blocked',
    'nuclei': 'content-discovery-incomplete-blocked',
    'credentialed': 'credentialed-coverage-gap-external',
    'origin': 'asset-inventory-external-surface',
    'cloud': 'credentialed-coverage-gap-external',
    'http': 'asset-inventory-external-surface',
    # A check that produced nothing because its tool is not on the host. The
    # loop below drops any check name missing from this table, so a stage that
    # records a gap under an unmapped name is recorded and then discarded --
    # which is the write-only failure this whole file exists to avoid.
    'tooling': 'check-not-run-tool-absent',
}


def _read(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            return fh.read()
    except OSError:
        return ''


def _lines(path):
    return [l for l in _read(path).split('\n') if l.strip()]


def _rows(path, n=2):
    out = []
    for l in _lines(path):
        f = l.split('\t')
        if len(f) >= n:
            out.append(f)
    return out


def _rec(kb_id, ip='', hostname='', port=None, service='', version='',
         result='', evidence='', proto='tcp'):
    return {'kb_id': kb_id, 'ip': ip, 'hostname': hostname, 'port': port,
            'proto': proto, 'service': service, 'version': version,
            'detection_result': result, 'evidence_file': evidence}


def _names_for(raw_dir):
    """address -> the name(s) published for it.

    A finding is reported against the name a client publishes, not the address a
    provider happens to answer on today.
    """
    m = {}
    for f in _rows(os.path.join(raw_dir, 'ip-names.txt')):
        m[f[0]] = f[1]
    return m


# ---------------------------------------------------------------------------
#  Coverage: every not-assessed line becomes a statement the report must print
# ---------------------------------------------------------------------------
def _coverage(raw_dir, names):
    out, seen = [], set()
    for f in _rows(os.path.join(raw_dir, 'check-state.txt'), 3):
        check, asset, state = f[0], f[1], f[2]
        detail = f[3] if len(f) > 3 else ''
        if state != 'not-assessed':
            continue
        kb = COVERAGE_BY_CHECK.get(check)
        if not kb:
            continue
        key = (kb, asset, detail)
        if key in seen:
            continue
        seen.add(key)
        ip = asset if re.match(r'^[0-9.]+$', asset) else ''
        out.append(_rec(
            kb, ip=ip, hostname=names.get(asset, '' if ip else asset),
            result=('The %s check did not complete for %s: %s.\n\n'
                    'This row records what the assessment could not reach. It '
                    'is not a weakness in the estate, and it must not be read '
                    'as the asset having been checked and found clean.'
                    % (check, asset, detail or 'no reason recorded')),
            evidence='check-state.txt'))
    return out


# ---------------------------------------------------------------------------
#  Network services answering from the internet
# ---------------------------------------------------------------------------
def _network(raw_dir, names):
    out = []
    svc_text = _read(os.path.join(raw_dir, 'service-cves.txt'))
    for line in _lines(os.path.join(raw_dir, 'open-ports.txt')):
        if ':' not in line:
            continue
        ip, _, p = line.partition(':')
        try:
            port = int(p)
        except ValueError:
            continue
        host = names.get(ip, '')
        # The service nmap named for this port, where it named one. Carried as
        # nmap's own string so the reader can see what it is based on.
        m = re.search(r'^%d/tcp\s+open\s+(\S+)\s*(.*)$' % port, svc_text, re.M)
        service = m.group(1) if m else ''
        version = (m.group(2).strip() if m else '')
        base = ('Port %d/tcp answered from the internet on %s%s.\n\n'
                '  %-8s %s %s\n\n'
                % (port, ip, ' (%s)' % host if host else '',
                   '%d/tcp' % port, service or 'unidentified', version))
        evidence = 'open-ports.txt, service-cves.txt'
        if port in SMB_PORTS:
            out.append(_rec('smb-internet-exposed', ip, host, port,
                            service or SMB_PORTS[port], version,
                            base + 'SMB is reachable from any address on the '
                            'internet.', evidence))
        elif port in MANAGEMENT:
            out.append(_rec('management-interface-internet-exposed', ip, host,
                            port, service or MANAGEMENT[port], version,
                            base + 'This port carries a management or console '
                            'protocol. The identification is from the port '
                            'number and, where present, the service banner '
                            'above; no attempt was made to authenticate.',
                            evidence))
        elif port in DATABASE:
            out.append(_rec('database-listener-internet-exposed', ip, host,
                            port, service or DATABASE[port], version,
                            base + 'This port carries a database listener. '
                            'That the listener is reachable is established; '
                            'whether it accepts an unauthenticated connection '
                            'was NOT tested and must not be inferred from '
                            'this row.', evidence))
        elif port in CLEARTEXT:
            out.append(_rec('legacy-cleartext-service-internet-exposed', ip,
                            host, port, service or CLEARTEXT[port], version,
                            base + 'This protocol carries its authentication '
                            'exchange without transport encryption.', evidence))
        else:
            out.append(_rec('unexpected-port-inventory', ip, host, port,
                            service, version,
                            base + 'Recorded as attack surface. No weakness is '
                            'asserted by this row.', evidence))
    return out


# ---------------------------------------------------------------------------
#  Attribution
# ---------------------------------------------------------------------------
def _attribution(raw_dir, names):
    out = []
    for f in _rows(os.path.join(raw_dir, 'origin-compare.txt'), 4):
        name, ip, provider, verdict = f[0], f[1], f[2], f[3]
        detail = f[4] if len(f) > 4 else ''
        if verdict == 'same':
            out.append(_rec(
                'cdn-origin-directly-reachable', ip, name, 443, 'https', '',
                'The name %s is delegated to %s. A request to %s carrying '
                '\'Host: %s\' returned a response body identical to the one '
                'the provider edge serves.\n\n'
                '  name      %s\n  provider  %s\n  origin    %s:443\n'
                '  identity  %s\n\n'
                'What this establishes: the application answers on %s without '
                'passing through the edge, so controls applied at the edge can '
                'be skipped by addressing %s directly.\n\n'
                'What this does not establish: no edge policy was enumerated '
                'and none was evaded. Confirm before closing that the '
                'assessment source address was NOT allowlisted at the origin '
                'for this engagement -- that arrangement is routine and '
                'produces this same result without a bypass existing.'
                % (name, provider, ip, name, name, provider, ip, detail, ip, ip),
                'origin-compare.txt, cdn-fronted.txt'))
        elif verdict == 'different':
            out.append(_rec(
                'asset-inventory-external-surface', ip, name, 443, 'https', '',
                'The name %s is delegated to %s and the address %s also '
                'answers on 443, with a different response body. A web server '
                'is listening; this row asserts no bypass.'
                % (name, provider, ip), 'origin-compare.txt'))
    for f in _rows(os.path.join(raw_dir, 'takeover-candidates.txt'), 2):
        name, target = f[0], f[1]
        out.append(_rec(
            'subdomain-takeover-candidate', '', name, None, 'dns', '',
            'The in-scope name %s is a CNAME to %s, and %s did not resolve at '
            'the time of the assessment.\n\n'
            'This is a CANDIDATE. Confirming a takeover means registering the '
            'unclaimed name at the third-party service, which is a change to '
            'somebody else\'s account and not an assessment activity, so it '
            'was not attempted. A single resolution failure also cannot '
            'distinguish an unregistered name from a transient server failure '
            'or a refusal, so re-check before acting.'
            % (name, target, target), 'takeover-candidates.txt'))
    assets = len(_lines(os.path.join(raw_dir, 'assets.txt')))
    inscope = len(_lines(os.path.join(raw_dir, 'in-scope.txt')))
    third = len(_lines(os.path.join(raw_dir, 'third-party.txt')))
    if assets:
        out.append(_rec(
            'asset-inventory-external-surface', '', '', None, '', '',
            'Attack surface published for the scope: %d name(s), resolving to '
            '%d address(es) inside the authorised scope. %d address(es) '
            'resolved outside it and were deliberately not probed.'
            % (assets, inscope, third),
            'assets.txt, in-scope.txt, third-party.txt'))
    return out


# ---------------------------------------------------------------------------
#  Transport security
# ---------------------------------------------------------------------------
def _tls(raw_dir, names):
    out = []
    timed_out = set(_lines(os.path.join(raw_dir, 'tls-timeout.txt')))
    for endpoint in _lines(os.path.join(raw_dir, 'tls-endpoints.txt')):
        if endpoint in timed_out:
            continue            # the coverage detector reports it
        host, _, p = endpoint.rpartition(':')
        try:
            port = int(p)
        except ValueError:
            continue
        path = os.path.join(raw_dir, 'tls',
                            endpoint.replace(':', '_') + '.txt')
        text = _read(path)
        if not text.strip():
            continue            # no transcript: not assessed, not clean
        name = names.get(host, '')
        for pat, kb, _extra in TLS_RULES:
            m = pat.search(text)
            if not m:
                continue
            line = ''
            for l in text.split('\n'):
                if pat.search(l):
                    line = ' '.join(l.split())
                    break
            out.append(_rec(
                kb, host if re.match(r'^[0-9.]+$', host) else '', name, port,
                'https' if port in (443, 8443, 9443) else 'tls', '',
                'The TLS endpoint %s was assessed with testssl.sh. The verdict '
                'line below is quoted from its transcript:\n\n  %s\n\n'
                'The full transcript is retained at tls/%s.txt.'
                % (endpoint, line or m.group(0), endpoint.replace(':', '_')),
                'tls/%s.txt' % endpoint.replace(':', '_')))
    # Cleartext HTTP that serves content rather than redirecting. Checked on
    # every port the surface answered on, not only 80: 8080, 8000 and 8888
    # carry externally exposed management interfaces routinely.
    for f in _rows(os.path.join(raw_dir, 'http-surface.txt'), 2):
        url, status = f[0], f[1]
        if not url.startswith('http://'):
            continue
        if status.startswith('3'):
            continue
        if status not in ('200', '401', '403'):
            continue
        hostport = url[len('http://'):].split('/')[0]
        host, _, p = hostport.partition(':')
        port = int(p) if p.isdigit() else 80
        out.append(_rec(
            'plaintext-http-serves-content',
            host if re.match(r'^[0-9.]+$', host) else '', names.get(host, host),
            port, 'http', '',
            'A request to %s returned status %s rather than a redirect to TLS. '
            'Credentials and session cookies submitted to this endpoint are '
            'carried without transport encryption.' % (url, status),
            'http-surface.txt'))
    return out


# ---------------------------------------------------------------------------
#  Web surface
# ---------------------------------------------------------------------------
def _as_nuclei_json(r):
    """One shape for a template match, whichever producer it came from.

    Returns nuclei's own JSON spelling. A record already in that spelling is
    passed through; parse_nuclei's underscored shape is translated. Anything
    else is handed back untouched so the caller's isinstance check still
    governs.
    """
    if not isinstance(r, dict):
        return r
    if 'template-id' in r or 'templateID' in r:
        return r
    if 'template_id' not in r:
        return r
    cls = {}
    if r.get('cve'):
        cls['cve-id'] = [r['cve']]
    if r.get('cwe'):
        cls['cwe-id'] = [r['cwe']]
    # parse_nuclei resolves the match to an address and stores it under
    # 'host'; 'raw_host' keeps the URL it was reached by. Reading 'ip' here
    # found nothing, and a finding with no address is filed against no host --
    # it renders in the totals and in no per-host table.
    addr = r.get('ip') or ''
    if not addr and re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', str(r.get('host') or '')):
        addr = r['host']
    return {
        'template-id': r.get('template_id', ''),
        'host': r.get('raw_host') or r.get('host') or '',
        'matched-at': r.get('matched_at') or r.get('url') or '',
        'ip': addr,
        'matcher-name': r.get('matcher_name') or '',
        'info': {'name': r.get('name', ''),
                 'severity': r.get('severity', ''),
                 'classification': cls},
    }


def _web(raw_dir, nuclei, names):
    out = []
    # Template matches. An unmapped match still produces a finding: a positive
    # result that no mapping covers must not disappear.
    # kameki_model passes kameki_parse.parse_nuclei's output, whose keys are
    # underscored -- template_id, matched_at, severity at the top level. This
    # block read them as nuclei's own JSON, with template-id and info.severity,
    # so tid came out empty and sev came out ''. Every match then missed
    # NUCLEI_MAP, missed the info-level demotion, and landed on the generic
    # entry whose summary opens "A nuclei template carrying a CVE identifier
    # matched this service" -- which was false for all three matches on the
    # engagement that exposed this, and which also swallowed a HIGH: a
    # git-config exposure reported as a medium with an invented CVE claim.
    records = [_as_nuclei_json(r) for r in nuclei] if isinstance(nuclei, list) else []
    if not records:
        # JSONL, one object per line, which is what nuclei writes and what
        # report/kameki_parse.py reads. Tolerate a single-line array too, since
        # an earlier revision of the external stage produced one.
        text = _read(os.path.join(raw_dir, 'nuclei.json')).strip()
        if text.startswith('['):
            try:
                records = json.loads(text)
            except ValueError:
                records = []
        else:
            for line in text.split('\n'):
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except ValueError:
                    pass
    for r in records:
        if not isinstance(r, dict):
            continue
        tid = str(r.get('template-id') or r.get('templateID') or '')
        host = str(r.get('host') or '')
        matched = str(r.get('matched-at') or r.get('matched') or host)
        info = r.get('info') or {}
        sev = str(info.get('severity') or '').lower()
        kb = 'nuclei-template-confirmed-vulnerability'
        for pat, mapped in NUCLEI_MAP:
            if pat.search(tid):
                kb = mapped
                break
        if sev == 'info' and kb == 'nuclei-template-confirmed-vulnerability':
            kb = 'software-version-disclosed'
        ip = str(r.get('ip') or '')
        out.append(_rec(
            kb, ip if re.match(r'^[0-9.]+$', ip) else '',
            names.get(ip, ''), None, 'http', '',
            'The nuclei template %s matched at %s.\n\n'
            '  template  %s\n  severity  %s\n  matcher   %s\n  matched   %s\n\n'
            'This is a positive check against the live endpoint, not a version '
            'inference. The template id above records exactly what was tested.'
            % (tid or '(unnamed)', matched, tid or '(unnamed)',
               sev or 'unrated', r.get('matcher-name') or '(none)', matched),
            'nuclei.json'))
    # Response headers, from what httpx recorded rather than from an assumption.
    absent = {}
    for f in _rows(os.path.join(raw_dir, 'http-headers.txt'), 3):
        url, header, state = f[0], f[1], f[2]
        if state == 'absent' and header in HEADERS_REQUIRED:
            absent.setdefault(url, []).append(header)
    for url, missing in sorted(absent.items()):
        out.append(_rec(
            'security-response-headers-missing', '', '', None, 'http', '',
            'The response from %s carried none of the following headers:\n\n'
            '%s\n\nThese are hardening measures. Their absence is not itself an '
            'exploitable weakness, and no exploitation of it was attempted or '
            'is claimed.'
            % (url, '\n'.join('  %s' % h for h in missing)),
            'http-headers.txt'))
    return out


# ---------------------------------------------------------------------------
#  Credentialed collection, and the statement to make when there was none
# ---------------------------------------------------------------------------
def _credentialed(raw_dir, names):
    out = []
    auth_ok = _lines(os.path.join(raw_dir, 'auth-ok.txt'))
    for ip in auth_ok:
        out.append(_rec(
            'credentialed-access-succeeded-from-internet', ip,
            names.get(ip, ''), None, 'smb', '',
            'The supplied credentials authenticated to %s from the internet. '
            'The successful logon line is recorded in auth-status.txt with the '
            'credential redacted.\n\n'
            'This row reports the fact of the logon. Whatever the session then '
            'revealed is reported separately, and an estate in which a domain '
            'account authenticates from outside the perimeter is a finding '
            'whether or not anything further was found.' % ip,
            'auth-status.txt, auth-ok.txt'))
    # The patch-level statement is about EVERY live host, not only the ones
    # answering a protocol credentials could have been used against. Gating it
    # on smb-hosts.txt meant an estate exposing only web and DNS -- which is
    # most external estates -- got no statement at all, and the entry's own
    # insight calls this the most important honesty statement an
    # unauthenticated external report makes. Found on the first real run, where
    # a host answering port 53 produced no statement about its patch state.
    live = _lines(os.path.join(raw_dir, 'live.txt'))
    if live and not auth_ok:
        smb_hosts = _lines(os.path.join(raw_dir, 'smb-hosts.txt'))
        reach = ('%d of them answering SMB, WinRM or SSH' % len(smb_hosts)
                 if smb_hosts else
                 'none of them answering a protocol these credentials could be '
                 'used against')
        out.append(_rec(
            'patch-level-not-assessed-unauthenticated', '', '', None, '', '',
            'No patch state or configuration data was collected for any of the '
            '%d host(s) that answered, %s.\n\n'
            'Nothing in this report establishes the patch level of any host. '
            'Where a finding rests on a version string it is an inference from '
            'a banner, and vendor backporting means a fully patched host often '
            'still advertises an old version. The absence of a patch finding '
            'for a host is not evidence that the host is patched.'
            % (len(live), reach),
            'live.txt, auth-status.txt'))
    return out


def detect(svc, banners, nuclei, smbsec, scope, today, raw_dir=None):
    """Return findings for an external evidence directory, or nothing.

    The guard is check-state.txt. An internal run never writes one, so this
    module contributes nothing to an internal report and cannot change it.
    """
    if not raw_dir or not os.path.isdir(raw_dir):
        return []
    if not os.path.exists(os.path.join(raw_dir, 'check-state.txt')):
        return []
    names = _names_for(raw_dir)
    out = []
    out += _coverage(raw_dir, names)
    out += _network(raw_dir, names)
    out += _attribution(raw_dir, names)
    out += _tls(raw_dir, names)
    out += _web(raw_dir, nuclei, names)
    out += _credentialed(raw_dir, names)
    return out
