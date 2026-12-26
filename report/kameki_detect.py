"""Detectors: turn parsed kameKi evidence into normalised finding records.

Each detector emits dicts with a stable ``kb_id``. Narrative content
(summary / impact / solution / insight / references / CVSS) is supplied by the
knowledge base and merged in by kameki_content.apply_kb().

A finding record:
  ip, hostname, os, port, proto, port_label, service, version,
  kb_id, name, severity, cvss_v2_score, cvss_v3_score, cve, cwe,
  detection_result, evidence_file
"""
import collections
import os
import re
from collections import defaultdict

# Shares Windows and its roles create, with default permissions that are
# correct by design. CertEnroll is published read-only to the domain by
# Certificate Services because clients must fetch the CA certificate and CRL
# from it; reporting it as a weak-permission exposure asserts a fault where
# the configuration is right.
ADMIN_SHARES = {'ADMIN$', 'C$', 'D$', 'E$', 'F$', 'G$', 'IPC$', 'PRINT$',
                'NETLOGON', 'SYSVOL', 'CERTENROLL'}
BROAD_PRINCIPALS = {
    'domain users', 'authenticated users', 'everyone', 'domain computers',
    'users', 'interactive', 'domain guests', 'guests',
}
WEB_PORTS = {80, 443, 8000, 8080, 8443, 9443, 8161, 9090, 9080, 8111}


def sev_from_score(score):
    if score is None:
        return 'LOW'
    if score >= 7.0:
        return 'HIGH'
    if score >= 4.0:
        return 'MEDIUM'
    return 'LOW'


def _f(**kw):
    base = {
        'ip': '', 'hostname': '', 'os': '', 'port': None, 'proto': 'tcp',
        'service': '', 'version': '', 'kb_id': '', 'name': '',
        # Left unset so the knowledge-base entry supplies them. A detector that
        # derives its own score (service CVEs, nuclei) passes them explicitly.
        'severity': None, 'cvss_v2_score': None, 'cvss_v3_score': None,
        'cve': 'NOCVE', 'cwe': '', 'detection_result': '',
        'evidence_file': '', 'exploit_available': False, 'epss': None,
    }
    explicit = kw.get('port_label')
    base.update(kw)
    if explicit:
        base['port_label'] = explicit
    elif base.get('port'):
        base['port_label'] = f"{base['port']}/{base['proto']}"
    else:
        base['port_label'] = base.get('port_label') or 'general/tcp'
    return base


# --------------------------------------------------------------------------
CVE_VER = re.compile(r'^\d+(?:\.\d+)*(?:[a-z]+\d*)?$', re.I)


def cpe_version(cpe):
    """Version component of a CPE, or '' when absent."""
    if not cpe:
        return ''
    parts = cpe.split(':')
    return parts[4].strip() if len(parts) > 4 else ''


def cpe_is_precise(cpe):
    """True when the CPE pins a build, not just a product line.

    'cpe:/a:samba:samba:4' and 'cpe:/a:microsoft:sql_server:2019' name a whole
    release line, so a match against them pulls in that line's entire CVE
    history. 'cpe:/a:apache:tomcat:9.0.91' and 'cpe:/a:openbsd:openssh:9.6p1'
    pin an actual build.
    """
    v = cpe_version(cpe)
    if not v:
        return False
    if re.search(r'p\d+$', v, re.I):          # OpenSSH-style patch level
        return True
    return v.count('.') >= 2                  # major.minor.patch or finer


def banner_version(text):
    """Most precise dotted version in a service banner, or ''."""
    best = ''
    for m in re.finditer(r'\d+(?:\.\d+)+', text or ''):
        if m.group(0).count('.') > best.count('.'):
            best = m.group(0)
    return best


def cve_findings(svc_hosts, hostname_of, os_of):
    """One finding per (host, component).

    nmap's vulners script emits one row per CVE attributed to a component's
    advertised version. Reporting each row as its own finding overstates the
    workload by an order of magnitude: the remediation unit is the component,
    not the CVE. Every CVE is retained inside the finding and, in full detail,
    in the CVE inventory produced by cve_instances().
    """
    out = []
    for ip, h in svc_hosts.items():
        groups = {}
        for (port, proto), p in sorted(h['ports'].items()):
            for v in p['vulns']:
                if not v['is_cve']:
                    continue
                cpe = v.get('cpe') or ''
                key = cpe or f"{p['service']} {p['version']}".strip() or p['service']
                g = groups.setdefault(key, {
                    'ports': set(), 'cves': {}, 'cpe': cpe,
                    'service': p['service'], 'version': p['version']})
                g['ports'].add((port, proto))
                g['version'] = g['version'] or p['version']
                prev = g['cves'].get(v['cve'])
                if prev is None or v['score'] > prev['score']:
                    g['cves'][v['cve']] = v

        for key, g in groups.items():
            cves = sorted(g['cves'].values(), key=lambda v: (-v['score'], v['cve']))
            top = cves[0]
            product = _product_from_cpe(g['cpe']) or (
                f"{g['service']} {g['version']}".strip() or g['service'])
            ports = ', '.join(f'{pt}/{pr}' for pt, pr in sorted(g['ports']))
            banner = f"{g['service']} {g['version']}".strip()
            exploit = any(v['exploit'] for v in cves)
            hi = [v for v in cves if v['score'] >= 7.0]
            md = [v for v in cves if 4.0 <= v['score'] < 7.0]
            lo = [v for v in cves if v['score'] < 4.0]

            def band(label, items):
                if not items:
                    return ''
                body = ', '.join(
                    f"{v['cve']} ({v['score']:.1f}"
                    + ('*' if v['exploit'] else '') + ')' for v in items)
                return f"\n{label} [{len(items)}]: {body}"

            precise = cpe_is_precise(g['cpe'])
            bver = banner_version(banner)
            cver = cpe_version(g['cpe'])
            caveat = ''
            if not precise:
                caveat = (
                    "\nCONFIDENCE: the vulnerability database matched this "
                    f"component at \"{g['cpe'] or banner}\", which identifies a "
                    "release line rather than a build. Every CVE ever issued "
                    "against that line is therefore listed, including any "
                    "already fixed in the build actually installed.")
                if bver and bver != cver and bver.count('.') > cver.count('.'):
                    caveat += (
                        f" The service did report a more precise version "
                        f"(\"{bver}\"), which the match did not use. "
                        "Confirm the installed build before acting on this "
                        "finding.")
                else:
                    caveat += (
                        " The service did not report a build number, so the "
                        "installed patch level must be confirmed on the host.")

            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip),
                port=sorted(g['ports'])[0][0], proto=sorted(g['ports'])[0][1],
                service=g['service'], version=g['version'],
                kb_id='service-cve' if precise else 'service-cve-unconfirmed',
                name=(f"{product}: {len(cves)} known CVE(s), highest CVSS "
                      f"{top['score']:.1f}"),
                severity=sev_from_score(top['score']),
                cvss_v2_score=top['score'], cvss_v3_score=None,
                cve=top['cve'], cwe='',
                detection_result=(
                    f"Detected on {ip} at {ports} from the service banner "
                    f"\"{banner}\".\n"
                    f"Matched CPE: {g['cpe'] or 'not reported'}\n"
                    f"{len(cves)} CVE(s) scoring 5.0 or above are listed "
                    f"against this component: {len(hi)} high, {len(md)} medium"
                    + (f", {len(lo)} low" if lo else '') + ".\n"
                    f"Highest: {top['cve']} at {top['score']:.1f} "
                    f"({top['url']})."
                    + ("\nA publicly available exploit is referenced for at "
                       "least one of these entries; those are marked with an "
                       "asterisk below." if exploit else '')
                    + caveat
                    + band('High', hi) + band('Medium', md) + band('Low', lo)),
                evidence_file='service-cves.txt',
                exploit_available=exploit,
                cpe=g['cpe'], advisory=top['url'], product=product,
                product_base=_product_from_cpe(g['cpe'], with_version=False)
                or g['service'],
                cve_list=[v['cve'] for v in cves],
                cve_count=len(cves),
                port_label=ports,
                match_precise=precise,
            ))
    return out


def cve_instances(svc_hosts, hostname_of):
    """Flat per-CVE inventory: one record per (host, port, CVE)."""
    rows = []
    for ip, h in svc_hosts.items():
        for (port, proto), p in sorted(h['ports'].items()):
            seen = set()
            for v in p['vulns']:
                if not v['is_cve'] or v['cve'] in seen:
                    continue
                seen.add(v['cve'])
                rows.append({
                    'ip': ip, 'hostname': hostname_of(ip),
                    'port': f'{port}/{proto}',
                    'service': p['service'], 'version': p['version'],
                    'cpe': v.get('cpe') or '', 'cve': v['cve'],
                    'score': v['score'],
                    'severity': sev_from_score(v['score']),
                    'exploit': 'yes' if v['exploit'] else '',
                    'match_precise': 'yes' if cpe_is_precise(v.get('cpe')) else 'no',
                    'advisory': v['url'],
                })
    return rows


def exploit_flagged_hosts(svc_hosts):
    """(ip, port) pairs whose vulners block references a public exploit."""
    out = defaultdict(list)
    for ip, h in svc_hosts.items():
        for (port, proto), p in h['ports'].items():
            for v in p['vulns']:
                if v['exploit']:
                    out[ip].append((port, proto, v['id'], v['score']))
    return dict(out)


# Vendor/product pairs observed in this estate, mapped to the name the vendor
# actually uses. Title-casing the CPE alone yields "Openbsd Openssh".
CPE_LABELS = {
    'apache:http_server': 'Apache HTTP Server',
    'apache:tomcat': 'Apache Tomcat',
    'cisco:ios': 'Cisco IOS',
    'hp:data_protector': 'HP Data Protector',
    'ibm:aix': 'IBM AIX',
    'linux:linux_kernel': 'Linux Kernel',
    'microsoft:internet_information_services': 'Microsoft IIS',
    'microsoft:sql_server': 'Microsoft SQL Server',
    'microsoft:windows': 'Microsoft Windows',
    'netatalk:netatalk': 'Netatalk',
    'openbsd:openssh': 'OpenSSH',
    'postgresql:postgresql': 'PostgreSQL',
    'python:python': 'Python',
    'samba:samba': 'Samba',
}


def _product_from_cpe(cpe, with_version=True):
    if not cpe:
        return ''
    parts = cpe.split(':')
    if len(parts) >= 4:
        vendor, product = parts[2], parts[3]
        ver = parts[4] if len(parts) > 4 and parts[4] else ''
        label = CPE_LABELS.get(f'{vendor.lower()}:{product.lower()}')
        if label is None:
            if vendor.lower() == product.lower():
                label = product.replace('_', ' ').title()
            else:
                label = f'{vendor} {product}'.replace('_', ' ').title()
        if not with_version:
            return label
        return f'{label} {ver}'.strip()
    return cpe


# --------------------------------------------------------------------------
def nuclei_findings(records, hostname_of, os_of, suppress=()):
    """One finding per (template, host, port).

    nuclei can emit the same template against the same endpoint more than once
    (observed: smtp-user-enum twice on 198.51.100.10:25). Those are one finding.
    Severity and score are left unset so the reviewed knowledge-base entry
    decides them; nuclei's own rating is kept only as a fallback.
    """
    out = []
    seen = set()
    for r in records:
        if r['template_id'] in suppress:
            continue
        ip = r['host'] or r['raw_host']
        key = (r['template_id'], ip, str(r['port']))
        if key in seen:
            continue
        seen.add(key)
        score = r['cvss_score']
        sev = (r['severity'] or '').upper()
        if sev not in ('HIGH', 'MEDIUM', 'LOW'):
            sev = {'critical': 'HIGH', 'info': 'LOW', 'unknown': 'LOW'}.get(
                (r['severity'] or '').lower(), 'LOW')
        try:
            port = int(r['port']) if r['port'] else None
        except ValueError:
            port = None
        ev = ', '.join(str(x) for x in r['extracted']) if r['extracted'] else ''
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=port,
            service=r['type'], kb_id=f"nuclei:{r['template_id']}",
            name=r['name'], severity=None,
            cvss_v2_score=None, cvss_v3_score=None,
            nuclei_severity=sev, nuclei_cvss=score,
            cve=r['cve'] or 'NOCVE', cwe=r['cwe'],
            detection_result=(
                f"nuclei template {r['template_id']} matched at "
                f"{r['matched_at'] or r['url'] or ip}."
                + (f"\nExtracted: {ev}" if ev else '')),
            evidence_file='nuclei.json',
            epss=r['epss'], cvss_v3_vector=r['cvss_vector'],
            nuclei_description=r['description'],
            nuclei_impact=r['impact'], nuclei_remediation=r['remediation'],
            nuclei_references=r['references'],
        ))
    return out


# --------------------------------------------------------------------------
def smb_findings(banners, smbsec, shares, hostname_of, os_of, auth_ok=None,
                 null_outcomes=None):
    out = []
    for ip, b in banners.items():
        sm = smbsec.get(ip, {})
        signing_nmap = (sm.get('security_mode', {}).get('message_signing') or '')
        dialects = sm.get('dialects', [])
        smb2 = ' '.join(sm.get('smb2_signing', []))
        # Only cite the nmap SMB script output for a host it actually covers.
        # A host added by a later retest has an SMB banner but no nmap smb
        # script run, and naming a file that does not contain the host sends
        # the reader to evidence that is not there.
        ev = 'auth-status.txt; smb-security.txt' if sm else 'auth-status.txt'

        if b.get('signing') == 'False':
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='smb-signing-not-required',
                name='SMB Message Signing Not Required',
                detection_result=(
                    f"Authenticated SMB negotiation with {ip}:445 reported "
                    f"signing:False.\n"
                    f"nmap smb-security-mode message_signing: "
                    f"{signing_nmap or 'not reported'}\n"
                    f"nmap smb2-security-mode: {smb2 or 'not reported'}"),
                evidence_file=ev))

        v1 = b.get('SMBv1') == 'True'
        v1_dialect = any('NT LM 0.12' in d for d in dialects)
        if v1 or v1_dialect:
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='smbv1-enabled',
                name='SMBv1 (NT LM 0.12) Protocol Enabled',
                detection_result=(
                    f"SMB negotiation with {ip}:445 reported SMBv1:"
                    f"{b.get('SMBv1', 'not reported')}.\n"
                    f"Dialects offered: "
                    f"{', '.join(dialects) if dialects else 'not reported'}"),
                evidence_file=ev))

        if b.get('Null Auth') == 'True':
            # The published Medium carries a partial confidentiality impact.
            # That is right when the anonymous session actually yielded
            # something, and wrong when enumeration through it returned
            # nothing. Decided per host from this run's own evidence, because
            # putting it in the knowledge-base entry re-scored every other
            # engagement on evidence never examined for them.
            # Three states, not two. Shares present means the session
            # yielded something. Shares absent means either that it yielded
            # nothing, or that enumeration never ran -- and with no credential
            # working anywhere, nothing was enumerable regardless of this
            # host's configuration. the second scope's null-session evidence is a wall
            # of "Error enumerating shares: NETBIOS connection timed out",
            # which is not a finding about the host. Only downgrade when a
            # credential worked somewhere, so enumeration was genuinely
            # possible and this host still yielded nothing.
            # Anonymous enumeration needs no credential, so the sweep's own
            # per-host answer settles this without reference to auth_ok. A
            # host that replied STATUS_ACCESS_DENIED through the null session
            # has stated its anonymous policy: the session is accepted, and
            # nothing is reachable through it. On the client (17 December 2026)
            # that was true of both domain controllers and the jump server,
            # while only the Samba host enumerated -- and it returned print$
            # and IPC$, the two default administrative shares, and no data.
            # Reporting all four at the full Medium overstated three of them.
            #
            # A transport failure is NOT such an answer. the second scope's evidence is
            # a wall of "Error occurs while reading from remote" and NETBIOS
            # timeouts, which say nothing about the host's configuration, so
            # those fall back to the auth_ok test below.
            verdict = (null_outcomes or {}).get(ip)
            if verdict == 'enumerated':
                yielded = True
            elif verdict == 'denied':
                yielded = False
            else:
                looked = bool(auth_ok)
                yielded = bool(shares.get(ip)) or not looked
            nullf = _f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='smb-null-session',
                name='SMB Anonymous / Null Session Permitted',
                detection_result=(
                    f"SMB negotiation with {ip}:445 reported Null Auth:True, "
                    f"so a session was established without credentials.\n"
                    f"nmap smb-security-mode account_used: "
                    f"{sm.get('security_mode', {}).get('account_used', 'not reported')}"
                    + ("" if yielded else
                       "\n\nEnumeration through that anonymous session was "
                       "then attempted and returned nothing: no shares, no "
                       "users, no password policy. What is established is "
                       "that the session is accepted, not that anything was "
                       "disclosed through it, and the score follows the "
                       "latter. The configuration is still worth correcting. "
                       "If a later assessment does enumerate through the same "
                       "session, the disclosure is real and this becomes a "
                       "Medium.")),
                evidence_file=ev)
            if not yielded:
                nullf.update({'severity': 'LOW', 'cvss_v2_score': 2.6,
                              'cvss_v2_vector': 'AV:N/AC:H/Au:N/C:P/I:N/A:N',
                              'cvss_v3_score': 3.7,
                              'cvss_v3_vector':
                                  'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N'})
            out.append(nullf)

    for ip, items in shares.items():
        readable, writable = [], []
        for s in items:
            name = (s['share'] or '').strip()
            perms = (s['perms'] or '').upper()
            if not name or name.upper() in ADMIN_SHARES:
                continue
            if 'WRITE' in perms:
                writable.append(s)
            elif 'READ' in perms:
                readable.append(s)
        if writable:
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='smb-share-writable',
                name='SMB Share Writable by a Standard Domain Account',
                detection_result=(
                    "The credentialed scan account obtained WRITE access to "
                    "non-administrative share(s):\n"
                    + '\n'.join(
                        f"  {s['share']}  [{s['perms']}]"
                        + (f"  {s['remark']}" if s['remark'] else '')
                        for s in writable)),
                evidence_file='shares.txt'))
        if readable:
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='smb-share-readable',
                name='SMB Share Readable by a Standard Domain Account',
                detection_result=(
                    "The credentialed scan account obtained READ access to "
                    "non-administrative share(s):\n"
                    + '\n'.join(
                        f"  {s['share']}  [{s['perms']}]"
                        + (f"  {s['remark']}" if s['remark'] else '')
                        for s in readable)),
                evidence_file='shares.txt'))
    return out


# --------------------------------------------------------------------------
def policy_findings(pol, hostname_of, os_of):
    out = []
    for ip, p in pol.items():
        def g(*names):
            for n in names:
                if n in p:
                    return p[n]
            return None

        cleartext = g('Domain Password Store Cleartext')
        if cleartext and cleartext.strip() == '1':
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='ad-reversible-password-storage',
                name='Passwords Stored Using Reversible Encryption',
                detection_result=(
                    f"Domain password policy read from {ip} reports "
                    f"'Domain Password Store Cleartext: 1'.\n"
                    f"Password Complexity Flags: "
                    f"{g('Password Complexity Flags') or 'not reported'}"),
                evidence_file='password-policy.txt'))

        lock = g('Account Lockout Threshold')
        if lock is not None:
            v = lock.strip()
            disabled = v.lower() in ('none', '0', 'disabled')
            try:
                n = int(v)
            except ValueError:
                n = None
            if disabled or (n is not None and n > 10):
                out.append(_f(
                    ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                    service='microsoft-ds', kb_id='ad-weak-lockout-threshold',
                    name='Account Lockout Threshold Absent or Permissive',
                    detection_result=(
                        f"Account Lockout Threshold on {ip}: {v}\n"
                        f"Reset Account Lockout Counter: "
                        f"{g('Reset Account Lockout Counter') or 'not reported'}"),
                    evidence_file='password-policy.txt'))

        minage = g('Minimum password age')
        if minage and minage.strip().lower() in ('none', '0'):
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='ad-minimum-password-age-none',
                name='Minimum Password Age Not Enforced',
                detection_result=(
                    f"Minimum password age on {ip}: {minage.strip()}\n"
                    f"Password history length: "
                    f"{g('Password history length') or 'not reported'}"),
                evidence_file='password-policy.txt'))

        minlen = g('Minimum password length')
        if minlen:
            try:
                n = int(re.sub(r'\D', '', minlen) or -1)
            except ValueError:
                n = -1
            if 0 <= n < 12:
                out.append(_f(
                    ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                    service='microsoft-ds', kb_id='ad-short-minimum-password-length',
                    name='Minimum Password Length Below Benchmark',
                    detection_result=(
                        f"Minimum password length on {ip}: {n} characters."),
                    evidence_file='password-policy.txt'))
    return out


def local_admin_findings(la, hostname_of, os_of):
    out = []
    for ip, d in la.items():
        broad = [m for m in d['members']
                 if m.split('\\')[-1].strip().lower() in BROAD_PRINCIPALS]
        if broad:
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='excessive-local-administrators',
                name='Broad Principal in the Local Administrators Group',
                detection_result=(
                    f"Local Administrators on {ip} includes: "
                    f"{', '.join(broad)}.\nFull membership: "
                    f"{', '.join(d['members'])}"),
                evidence_file='local-admins.txt'))
    return out


def pwned_findings(pwned, hostname_of, os_of):
    return [_f(
        ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
        service='microsoft-ds', kb_id='domain-credential-local-admin',
        name='Standard Domain Credential Grants Local Administrator Access',
        detection_result=(
            f"The single domain account supplied for the assessment "
            f"authenticated to {ip}:445 with local administrator rights "
            f"(reported as Pwn3d!). Credential value: [REDACTED:password]"),
        evidence_file='auth-status.txt') for ip in sorted(pwned)]


# --------------------------------------------------------------------------
CLEARTEXT_SERVICES = {
    'telnet': ('cleartext-telnet', 'Telnet Service Permits Cleartext Login'),
    'ftp': ('cleartext-ftp', 'FTP Service Permits Cleartext Login'),
    'rlogin': ('cleartext-rservices', 'Berkeley r-services Exposed'),
    'rsh': ('cleartext-rservices', 'Berkeley r-services Exposed'),
    'exec': ('cleartext-rservices', 'Berkeley r-services Exposed'),
}
LEGACY_SIMPLE = {'daytime', 'time', 'echo', 'chargen', 'discard', 'qotd'}
EXPOSURE_SERVICES = {
    'ms-wbt-server': ('rdp-exposed', 'Microsoft Remote Desktop Service Reachable'),
    'vnc': ('vnc-exposed', 'VNC Remote Control Service Reachable'),
    'snmp': ('snmp-exposed', 'SNMP Agent Reachable'),
    'rpcbind': ('rpcbind-exposed', 'RPC Portmapper / rpcbind Reachable'),
    'mongodb': ('datastore-exposed', 'Database Service Reachable From the Network'),
    'ms-sql-s': ('datastore-exposed', 'Database Service Reachable From the Network'),
    'mysql': ('datastore-exposed', 'Database Service Reachable From the Network'),
    'postgresql': ('datastore-exposed', 'Database Service Reachable From the Network'),
    'oracle-tns': ('datastore-exposed', 'Database Service Reachable From the Network'),
    'redis': ('datastore-exposed', 'Database Service Reachable From the Network'),
    'memcached': ('datastore-exposed', 'Database Service Reachable From the Network'),
}


def service_hygiene_findings(svc_hosts, hostname_of, os_of):
    out = []
    for ip, h in svc_hosts.items():
        legacy = []
        for (port, proto), p in sorted(h['ports'].items()):
            svc = (p['service'] or '').lower()
            ver = p['version'] or ''
            if svc in CLEARTEXT_SERVICES:
                kb, name = CLEARTEXT_SERVICES[svc]
                out.append(_f(
                    ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=port,
                    proto=proto, service=p['service'], version=ver,
                    kb_id=kb, name=name,
                    detection_result=(
                        f"{p['service']} listening on {ip}:{port}/{proto}"
                        + (f" ({ver})" if ver else '') + '.'),
                    evidence_file='service-cves.txt'))
            if svc in LEGACY_SIMPLE:
                legacy.append(f"{port}/{proto} {p['service']}")
            if svc in EXPOSURE_SERVICES:
                kb, name = EXPOSURE_SERVICES[svc]
                out.append(_f(
                    ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=port,
                    proto=proto, service=p['service'], version=ver,
                    kb_id=kb, name=name,
                    detection_result=(
                        f"{p['service']} listening on {ip}:{port}/{proto}"
                        + (f" ({ver})" if ver else '') + '.'),
                    evidence_file='service-cves.txt'))
        if legacy:
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip),
                kb_id='legacy-simple-tcp-services',
                name='Legacy Simple TCP/IP Services Enabled',
                detection_result=(
                    f"Legacy simple services listening on {ip}: "
                    + ', '.join(legacy)),
                evidence_file='service-cves.txt'))
    return out


def eol_findings(svc_hosts, banners, eol_table, today, hostname_of, os_of):
    """eol_table entries: {match(regex), product, release, eol_date|None, scope}"""
    out = []
    compiled = []
    for e in eol_table:
        try:
            compiled.append((re.compile(e['match'], re.I), e))
        except re.error:
            continue

    def emit(ip, port, proto, banner, e, source):
        eol = e.get('eol_date') or e.get('extended_eol_date')
        past = bool(eol and eol <= today)
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=port,
            proto=proto, service='', version=banner,
            kb_id='eol-software' if past else 'eol-software-unconfirmed',
            name=(f"{e['product']} {e.get('release', '')}".strip()
                  + (' End Of Life' if past else ' Support Status Unconfirmed')),
            detection_result=(
                f"Detected banner: {banner}\n"
                f"Identified release: {e['product']} {e.get('release', '')}\n"
                f"Vendor end-of-support date: {eol or 'not established'}\n"
                f"Assessment date: {today}\n"
                f"Source: {source}"),
            evidence_file=source,
            product=e['product'], release=e.get('release', ''),
            eol_date=eol or ''))

    for ip, h in svc_hosts.items():
        for (port, proto), p in sorted(h['ports'].items()):
            banner = f"{p['service']} {p['version']}".strip()
            if not p['version']:
                continue
            for rx, e in compiled:
                if e.get('scope', 'service') != 'service':
                    continue
                if rx.search(banner):
                    emit(ip, port, proto, banner, e, 'service-cves.txt')
                    break
    for ip, b in banners.items():
        osname = b.get('os', '')
        if not osname:
            continue
        for rx, e in compiled:
            if e.get('scope') != 'os':
                continue
            if rx.search(osname):
                emit(ip, 445, 'tcp', osname, e, 'auth-status.txt')
                break
    return out


# --------------------------------------------------------------------------
def coverage_findings(ctx, hostname_of, os_of):
    out = []
    for ip in ctx['auth_fail']:
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
            service='microsoft-ds', kb_id='auth-failed-no-patch-data',
            name='Credentialed Check Failed - Host Not Assessed at Patch Level',
            detection_result=(
                f"SMB authentication to {ip}:445 with the supplied assessment "
                f"credentials did not succeed, so no local patch, hotfix or "
                f"configuration data could be collected from this host."),
            evidence_file='auth-fail.txt; auth-status.txt'))
    for ip in ctx['no_response']:
        out.append(_f(
            ip=ip, hostname='-', os='-', kb_id='target-no-response',
            name='Supplied Target Did Not Respond - Not Assessed',
            detection_result=(
                f"{ip} was supplied in the agreed target list but did not "
                f"respond to host discovery (ICMP echo plus TCP SYN to "
                f"445, 3389 and 22), so it was not scanned."),
            evidence_file='no-response.txt'))
    return out


def estate_findings(ctx):
    """Scope-wide findings recorded once, anchored to the scan itself."""
    out = [_f(
        ip=ctx['anchor_ip'], hostname='-', os='-',
        kb_id='no-windows-patch-level-data',
        name='Windows Patch-Level Enumeration Unavailable Across the Estate',
        detection_result=(
            f"systeminfo collection returned no data on any of the "
            f"{ctx['live']} responsive hosts, so WES-NG produced no "
            f"patch-level findings (windows-cves.csv is empty). "
            f"Patch-level coverage for this scope is 0%."),
        evidence_file='windows-cves.csv'),
        _f(ip=ctx['anchor_ip'], hostname='-', os='-',
           kb_id='version-inference-limitation',
           name='Service CVE Findings Derived From Banner Version Only',
           detection_result=(
               f"All {ctx['cve_rows']} service CVE findings in this report were "
               f"produced by matching the advertised service banner version "
               f"against the vulners database at a minimum CVSS of 5.0. No "
               f"exploitation was attempted and vendor backported patches are "
               f"not modelled."),
           evidence_file='service-cves.txt')]
    if ctx['auth_ok'] == 0:
        out.append(_f(
            ip=ctx['anchor_ip'], hostname='-', os='-',
            kb_id='scope-unauthenticated',
            name='Assessment Ran Without Authentication on This Scope',
            detection_result=(
                f"Zero of {ctx['live']} responsive hosts accepted the supplied "
                f"assessment credentials over SMB. The engagement was "
                f"commissioned as an authenticated assessment; the results for "
                f"this scope are unauthenticated in substance."),
            evidence_file='auth-ok.txt; auth-fail.txt'))
    return out


def retest_depth_findings(raw_dir, svc, hostname_of, os_of):
    """Findings for hosts that only answered on a later retest.

    An evidence directory that merges a retest carries retest-manifest.txt
    naming the addresses and the date. Without that file this returns
    nothing, so a single-run directory is unaffected.
    """
    path = os.path.join(raw_dir, 'retest-manifest.txt')
    if not os.path.exists(path):
        return []
    date, hosts = '', []
    with open(path, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            line = line.strip()
            if line.startswith('date='):
                date = line.split('=', 1)[1]
            elif line and not line.startswith('#') and '=' not in line:
                hosts.append(line)
    out = []
    for ip in hosts:
        ports = sorted(p for p, _pr in (svc.get(ip, {}).get('ports') or {}))
        if ports:
            detail = (f"{len(ports)} port(s) were confirmed by a completed "
                      f"protocol handshake "
                      f"({', '.join(str(p) for p in ports)}).")
        else:
            detail = ("No port responded, so nothing beyond liveness is "
                      "known about it.")
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip),
            kb_id='retest-depth-gap',
            name=('Host Confirmed Live on a Later Retest - Service and Patch '
                  'Enumeration Not Achieved'),
            detection_result=(
                f"{ip} ({hostname_of(ip) or '-'}) did not respond on the "
                f"original scan date and answered on the retest of {date}. "
                f"{detail} Service version enumeration returned nothing for "
                f"this host, so no service-CVE matching, NSE script check, "
                f"web sweep or TLS probe produced a result for it, and no "
                f"patch level was read."),
            evidence_file=('retest-manifest.txt; service-cves.txt; '
                           'discovery.gnmap')))
    return out


# --------------------------------------------------------------------------
#  NetExec exploit-module and Active Directory findings
#
#  These read the per-check files a kameKi run writes under mods/ and ad/.
#  Two rules govern every detector here, both learned from a summary that
#  reported findings it did not have:
#
#   * a count of lines matching a word is not a finding. Each detector looks
#     for the specific string the tool prints when it has an actual result.
#   * a check whose output is a usage error, a progress bar or nothing did
#     not run, and must be reported as not performed rather than as zero.
# --------------------------------------------------------------------------
NXC_ROW = re.compile(
    r'^(?P<proto>[A-Z][A-Z0-9_.]*)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+'
    r'(?P<port>\d+)\s+(?P<host>\S+)\s+(?P<rest>.*)$')
NXC_USAGE_ERROR = re.compile(r'^(?:usage: nxc|nxc: error:)', re.M)
# The modules whose VULNERABLE line names a real, separately exploitable flaw.
MODULE_TITLES = {
    'coerce_plus':     'Authentication Coercion Available on This Host',
    'ms17-010':        'MS17-010 SMB Remote Code Execution',
    'zerologon':       'Zerologon Netlogon Privilege Escalation (CVE-2020-1472)',
    'printnightmare':  'PrintNightmare Print Spooler Remote Code Execution',
    'smbghost':        'SMBGhost SMBv3 Compression Flaw (CVE-2020-0796)',
    'nopac':           'noPac sAMAccountName Spoofing',
    'petitpotam':      'PetitPotam EFSRPC Authentication Coercion',
    'webdav':          'WebClient Service Running, WebDAV Coercion Possible',
    'spooler':         'Print Spooler Service Reachable',
}


def _read(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            return fh.read()
    except OSError:
        return ''


def _not_executed(text):
    """True when the file records a tool that never produced a result."""
    if not text.strip():
        return True
    if NXC_USAGE_ERROR.search(text):
        return True
    # a progress bar and nothing else
    body = [l for l in text.splitlines()
            if l.strip() and 'Running nxc against' not in l]
    return not body


def service_enumeration_gap(svc, anchor, hostname_of, os_of):
    """One finding when no service anywhere announced a version.

    Without a version there is nothing for CVE matching to compare against,
    so every CVE figure in the report is an absence of measurement. That has
    to be said once, plainly, rather than left for the reader to infer from a
    row of zeros.
    """
    if not anchor:
        return []
    ports = [p for h in svc.values() for p in h['ports'].values()]
    if any((p.get('version') or '').strip() for p in ports):
        return []
    hosts_with = sum(1 for h in svc.values() if h['ports'])
    return [_f(
        ip=anchor, hostname=hostname_of(anchor), os=os_of(anchor),
        kb_id='service-enumeration-not-achieved',
        name=('Service Enumeration Did Not Run - No Port, Version or CVE '
              'Data Exists'),
        detection_result=(
            f"Across {len(svc)} live host(s) the scan returned {len(ports)} "
            f"open port(s) on {hosts_with} host(s) and not one service "
            f"version. Every port recorded in this report was proven by a "
            f"completed connection rather than read from the scan, so the "
            f"inventory is a floor. No CVE, end-of-life or web finding could "
            f"be derived for any host."),
        evidence_file='service-cves.txt; services.txt; ports/map.txt')]


def ad_module_findings(raw_dir, hostname_of, os_of, anchor=None):
    out = []
    mods = os.path.join(raw_dir, 'mods')
    ad = os.path.join(raw_dir, 'ad')

    # ---- exploit modules reporting VULNERABLE ----------------------------
    for mod, title in MODULE_TITLES.items():
        text = _read(os.path.join(mods, mod + '.txt'))
        if not text:
            continue
        per_host = {}
        for line in text.splitlines():
            if 'VULNERABLE' not in line.upper():
                continue
            m = NXC_ROW.match(line)
            if not m:
                continue
            detail = m.group('rest').strip()
            per_host.setdefault(m.group('ip'), []).append(detail)
        for ip, details in per_host.items():
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='nxc-module-' + mod,
                name=title,
                detection_result=(
                    f"The {mod} check reported this host vulnerable "
                    f"{len(details)} time(s):\n" + "\n".join(
                        '  ' + d for d in details)),
                evidence_file=f'mods/{mod}.txt'))

    # ---- machine account quota -------------------------------------------
    text = _read(os.path.join(ad, 'machine-quota.txt'))
    for line in text.splitlines():
        m = NXC_ROW.match(line)
        if not m:
            continue
        q = re.search(r'MachineAccountQuota:\s*(\d+)', m.group('rest'))
        if not q or int(q.group(1)) <= 0:
            continue
        out.append(_f(
            ip=m.group('ip'), hostname=hostname_of(m.group('ip')),
            os=os_of(m.group('ip')), port=389, service='ldap',
            kb_id='ad-machine-account-quota',
            name='Any Authenticated User Can Join Machines to the Domain',
            detection_result=(
                f"MachineAccountQuota on this domain controller is "
                f"{q.group(1)}. Every authenticated domain account may create "
                f"that many computer objects."),
            evidence_file='ad/machine-quota.txt'))

    # ---- accounts flagged password-not-required --------------------------
    text = _read(os.path.join(ad, 'pwd-not-required.txt'))
    per_dc = {}
    for line in text.splitlines():
        m = NXC_ROW.match(line)
        if not m:
            continue
        u = re.match(r'User:\s*(\S+)\s+Status:\s*enabled\b', m.group('rest'))
        if u:
            per_dc.setdefault(m.group('ip'), []).append(u.group(1))
    for ip, users in per_dc.items():
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=389,
            service='ldap', kb_id='ad-password-not-required',
            name='Enabled Accounts Carry the PASSWD_NOTREQD Flag',
            detection_result=(
                f"{len(users)} enabled account(s) in this directory are "
                f"flagged PASSWD_NOTREQD, so a password is not required for "
                f"them: " + ', '.join(sorted(users)) + ". Disabled accounts "
                f"carrying the flag were not counted."),
            evidence_file='ad/pwd-not-required.txt'))

    # ---- LDAP channel binding -------------------------------------------
    # Only the channel-binding half. Signing is read from the same banner and
    # is reported separately precisely because a summary once conflated them.
    text = _read(os.path.join(ad, 'ldap-signing.txt'))
    seen = set()
    for line in text.splitlines():
        m = NXC_ROW.match(line)
        if not m or 'channel binding:No TLS cert' not in m.group('rest'):
            continue
        ip = m.group('ip')
        if ip in seen:
            continue
        seen.add(ip)
        signing = re.search(r'\(signing:([^)]*)\)', m.group('rest'))
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=389,
            service='ldap', kb_id='ldap-channel-binding-unavailable',
            name='LDAP Channel Binding Cannot Be Enforced, No TLS Certificate',
            detection_result=(
                f"The directory service on {ip}:389 reports "
                f"'channel binding:No TLS cert'. Signing on this host is "
                f"{signing.group(1) if signing else 'not reported'}."),
            evidence_file='ad/ldap-signing.txt'))

    # ---- certificate authority present, templates not assessed -----------
    text = _read(os.path.join(ad, 'adcs.txt'))
    seen = set()
    for line in text.splitlines():
        m = NXC_ROW.match(line)
        if not m or 'Found PKI Enrollment Server' not in m.group('rest'):
            continue
        ip = m.group('ip')
        if ip in seen:
            continue
        seen.add(ip)
        ca = re.findall(r'Found CN:\s*(\S+)', text)
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=389,
            service='ldap', kb_id='adcs-present-not-assessed',
            name='Certificate Authority Present, Templates Not Assessed',
            detection_result=(
                f"An Active Directory Certificate Services enrolment server "
                f"was found on this host"
                + (f", CA {ca[0]}" if ca else "") +
                ". The assessment confirmed it exists; it did not enumerate "
                "the certificate templates, so the ESC misconfigurations are "
                "neither confirmed nor ruled out."),
            evidence_file='ad/adcs.txt'))

    # ---- SQL Server transport encryption ---------------------------------
    text = _read(os.path.join(raw_dir, 'auth-mssql.txt'))
    seen = set()
    for line in text.splitlines():
        m = NXC_ROW.match(line)
        if not m or 'EncryptionReq:False' not in m.group('rest'):
            continue
        ip = m.group('ip')
        if ip in seen:
            continue
        seen.add(ip)
        ver = re.search(r'\((\d{4}\s+[\d.]+)\)', m.group('rest'))
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip),
            port=int(m.group('port')), service='ms-sql-s',
            kb_id='mssql-transport-encryption-not-required',
            name='SQL Server Does Not Require Transport Encryption',
            detection_result=(
                f"The instance reports EncryptionReq:False in its pre-login "
                f"response"
                + (f", running SQL Server {ver.group(1)}" if ver else "") +
                ". A client that does not request TLS is accepted."),
            evidence_file='auth-mssql.txt'))

    # ---- modules that connected but returned no verdict ------------------
    # A module that identifies a host and then says nothing has not cleared
    # it. Counting that as "not vulnerable" is the single most consequential
    # error available here, so it is reported as the unknown it is.
    silent = []
    for mod in sorted(MODULE_TITLES):
        path = os.path.join(mods, mod + '.txt')
        text = _read(path)
        if not text or _not_executed(text):
            continue
        if re.search(r'VULNERABLE|NOT VULNERABLE|not vulnerable', text, re.I):
            continue
        hosts_seen = {m.group('ip') for m in
                      (NXC_ROW.match(l) for l in text.splitlines()) if m}
        silent.append((mod, len(hosts_seen)))
    if silent and anchor:
        out.append(_f(
            ip=anchor, hostname=hostname_of(anchor), os=os_of(anchor),
            kb_id='nxc-module-no-verdict',
            name=('Exploit Module Returned No Verdict - Host Neither '
                  'Vulnerable Nor Clear'),
            detection_result=(
                f"{len(silent)} of {len(MODULE_TITLES)} exploit modules "
                f"connected to hosts and returned no verdict line:\n"
                + "\n".join(f"  {m} - contacted {n} host(s), no verdict"
                             for m, n in silent)),
            evidence_file='mods/'))

    # ---- checks that never ran ------------------------------------------
    for sub, label in (('ad', 'Active Directory'), ('mods', 'exploit module')):
        d = os.path.join(raw_dir, sub)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith('.txt'):
                continue
            text = _read(os.path.join(d, fn))
            if not NXC_USAGE_ERROR.search(text):
                continue
            err = next((l.strip() for l in text.splitlines()
                        if l.startswith('nxc: error:')), 'the tool reported a usage error')
            # argparse puts its entire valid-choices list on the same line as
            # the error, so quoting the line verbatim rendered 136 nxc module
            # names into the client's report as evidence. The name that was
            # rejected is the whole diagnostic; the catalogue is not.
            err = re.sub(r'\s*\(choose from .*$', '', err).rstrip(' .')
            out.append(_f(
                ip=anchor, hostname=hostname_of(anchor) if anchor else '-',
                os=os_of(anchor) if anchor else '-',
                kb_id='ad-check-not-executed',
                name=f'{label.title()} Check Did Not Execute',
                detection_result=(
                    f"The check written to {sub}/{fn} did not run. "
                    f"{err}. Its result is unknown, not clean."),
                evidence_file=f'{sub}/{fn}'))
    return out


# --------------------------------------------------------------------------
INFO_OVERLAYS = [
    ({139, 445}, 'smb-cifs-detection', 'SMB/CIFS Server Detection'),
    ({135}, 'msrpc-enumeration', 'DCE/RPC and MSRPC Service Enumeration'),
    ({3389}, 'rdp-detection', 'Microsoft Remote Desktop Protocol Detection'),
    ({5985, 5986, 47001}, 'winrm-detection', 'Windows Remote Management Detection'),
    ({22}, 'ssh-detection', 'SSH Server Detection'),
]


def informational_findings(svc_hosts, web_hosts, auth_ok, auth_fail,
                           hostname_of, os_of):
    out = []
    auth_ok = set(auth_ok)
    auth_fail = set(auth_fail)
    for ip, h in svc_hosts.items():
        hn, osn = hostname_of(ip), os_of(ip)
        webports = {p for p, _pr, _s in
                    [(p, pr, s) for p, pr, s in web_hosts.get(ip, {}).get('ports', [])]}
        for (port, proto), p in sorted(h['ports'].items()):
            svc, ver = p['service'], p['version']
            out.append(_f(
                ip=ip, hostname=hn, os=osn, port=port, proto=proto,
                service=svc, version=ver, kb_id='service-detection',
                name='Service Detection',
                detection_result=(
                    f"A {svc} service is listening on {ip}:{port}/{proto}."
                    + (f"\nIdentified as: {ver}" if ver else
                       "\nThe service did not return a version banner.")
                    + (f"\nCPE: {', '.join(p['cpes'])}" if p['cpes'] else '')),
                evidence_file='service-cves.txt'))
            for ports, kb, name in INFO_OVERLAYS:
                if port in ports:
                    out.append(_f(
                        ip=ip, hostname=hn, os=osn, port=port, proto=proto,
                        service=svc, version=ver, kb_id=kb, name=name,
                        detection_result=(
                            f"{name} confirmed on {ip}:{port}/{proto}."
                            + (f"\nBanner: {ver}" if ver else '')),
                        evidence_file='service-cves.txt'))
            if port in WEB_PORTS or port in webports or 'http' in svc.lower():
                hdr = p['scripts'].get('http-server-header', '')
                out.append(_f(
                    ip=ip, hostname=hn, os=osn, port=port, proto=proto,
                    service=svc, version=ver, kb_id='web-server-detection',
                    name='Web Server Detection',
                    detection_result=(
                        f"An HTTP service is reachable at {ip}:{port}/{proto}."
                        + (f"\nServer header: {hdr}" if hdr else '')
                        + (f"\nIdentified as: {ver}" if ver else '')),
                    evidence_file='service-cves.txt; web.gnmap'))
        if ip in auth_ok:
            out.append(_f(
                ip=ip, hostname=hn, os=osn, port=445, proto='tcp',
                service='microsoft-ds', kb_id='smb-authorisation-check',
                name='SMB Authorisation Check Succeeded',
                detection_result=(
                    f"The supplied domain credentials authenticated to "
                    f"{ip}:445, so authenticated checks were enabled for "
                    f"this host."),
                evidence_file='auth-ok.txt'))
        elif ip in auth_fail:
            out.append(_f(
                ip=ip, hostname=hn, os=osn, port=445, proto='tcp',
                service='microsoft-ds', kb_id='smb-authorisation-check-failed',
                name='SMB Authorisation Check Did Not Succeed',
                detection_result=(
                    f"It was not possible to log in to {ip}:445 with the "
                    f"supplied credentials, so authenticated checks were not "
                    f"enabled for this host."),
                evidence_file='auth-fail.txt'))
    return out


# --------------------------------------------------------------------------
# SMB reports the lockout as STATUS_ACCOUNT_LOCKED_OUT, LDAP as a bare
# USER_ACCOUNT_LOCKED. Both are the same event on the same account.
LOCKOUT = 'STATUS_ACCOUNT_LOCKED_OUT'
LOCKOUT_STATUSES = frozenset({'STATUS_ACCOUNT_LOCKED_OUT',
                              'USER_ACCOUNT_LOCKED'})


def is_locked(statuses):
    return bool(LOCKOUT_STATUSES & set(statuses))
TRUST_STATUSES = {'STATUS_TRUSTED_RELATIONSHIP_FAILURE',
                  'STATUS_NO_LOGON_SERVERS', 'STATUS_NETLOGON_NOT_STARTED'}
TRUST_MEANING = {
    'STATUS_TRUSTED_RELATIONSHIP_FAILURE':
        'the computer account secure channel to the domain is broken, which '
        'usually means an out-of-sync machine account password',
    'STATUS_NO_LOGON_SERVERS':
        'the host could not reach a domain controller to validate the logon',
    'STATUS_NETLOGON_NOT_STARTED':
        'the Netlogon service was not running on the host',
}


def auth_outcome_findings(outcomes, intended_authorities, auth_fail_set,
                          hostname_of, os_of):
    """Lockouts, broken secure channels and credential/directory mismatches."""
    out = []
    locked = sorted([ip for ip, r in outcomes.items() if is_locked(r['statuses'])],
                    key=lambda x: tuple(int(i) for i in x.split('.')))
    for ip in locked:
        r = outcomes[ip]
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
            service='microsoft-ds', kb_id='assessment-account-locked-out-during-scan',
            name='Assessment Account Locked Out During the Credentialed Stage',
            detection_result=(
                f"Credentialed SMB authentication to {ip}:445 returned "
                f"{', '.join(sorted(r['statuses']))}.\n"
                f"Principal(s) presented: "
                f"{', '.join(sorted(r['principals'])) or 'not recorded'} "
                f"(credential value [REDACTED:password]).\n"
                f"{len(locked)} host(s) in this scope returned a lockout status, "
                f"so the credentialed coverage reported here understates what "
                f"the account was entitled to reach."),
            evidence_file='auth-status.txt'))

    for ip, r in sorted(outcomes.items(),
                        key=lambda kv: tuple(int(i) for i in kv[0].split('.'))):
        hit = r['statuses'] & TRUST_STATUSES
        if not hit:
            continue
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
            service='microsoft-ds',
            kb_id='domain-secure-channel-or-netlogon-failure',
            name='Domain Secure Channel or Netlogon Failure on the Host',
            detection_result=(
                f"Credentialed SMB authentication to {ip}:445 returned "
                f"{', '.join(sorted(hit))}.\n"
                + '\n'.join(f"{s}: {TRUST_MEANING[s]}." for s in sorted(hit))
                + f"\nDomain reported by the host: {r['domain'] or 'not reported'}"),
            evidence_file='auth-status.txt'))

    # A directory mismatch is only claimable against a KNOWN home directory for
    # the credential. intended_authorities() learns one from a UPN suffix or
    # from a directory where authentication succeeded; when neither exists the
    # set is empty, and an empty set makes _authority_matches() false for every
    # host, so every failed host would be blamed on the directory.
    #
    # That fired on the client (17 December 2026): nothing authenticated anywhere,
    # so the set was empty, and all 17 domain-joined hosts were reported as
    # belonging to a directory the credentials do not cover -- while the
    # evidence showed the credential was presented as corp.example\\svc-scan to
    # hosts reporting corp.example and refused with STATUS_LOGON_FAILURE. The
    # account was simply wrong, disabled or expired. Telling the client to
    # supply an account in another directory would have sent them after the
    # wrong fix.
    #
    # Note the prefix of the presented principal is NOT a substitute: kameKi
    # derives the domain per host from that host's own banner, so IST saw
    # `other.example\\svc-scan` presented to other.example hosts. Harvesting it would make
    # every host self-matching and silence the genuine mismatch IST had.
    if not intended_authorities:
        return out

    for ip, r in sorted(outcomes.items(),
                        key=lambda kv: tuple(int(i) for i in kv[0].split('.'))):
        dom = (r['domain'] or '').strip()
        if not dom or ip not in auth_fail_set:
            continue
        if _authority_matches(dom, intended_authorities):
            continue
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
            service='microsoft-ds',
            kb_id='credential-scope-directory-mismatch',
            name='Host Belongs to a Directory the Supplied Credentials Do Not '
                 'Cover',
            detection_result=(
                f"{ip} reports its authentication authority as '{dom}'. The "
                f"credentials supplied for this assessment belong to "
                f"{', '.join(sorted(intended_authorities)) or 'an unrecorded authority'}. "
                f"No account in the host's own directory was provided, so the "
                f"credentialed stage could not succeed here regardless of the "
                f"host's configuration. "
                f"Observed status: {', '.join(sorted(r['statuses'])) or 'none recorded'}."),
            evidence_file='auth-status.txt; auth-fail.txt'))
    return out


def _authority_matches(domain, authorities):
    d = domain.strip().lower()
    for a in authorities:
        a = a.strip().lower()
        if not a:
            continue
        if d == a or d.startswith(a + '.') or a.startswith(d + '.'):
            return True
        if d.split('.')[0] == a.split('.')[0]:
            return True
    return False


def directory_coverage_finding(outcomes, auth_ok, intended_authorities,
                               anchor_ip):
    """One estate-level finding describing directory coverage of the scope."""
    from collections import Counter
    # Same guard as auth_outcome_findings(): with no known home directory for
    # the credential every authority in scope looks uncovered, which states a
    # directory problem the evidence cannot support. A run where nothing
    # authenticated anywhere is already described by 'scope-unauthenticated'.
    if not intended_authorities:
        return []
    doms = Counter((r['domain'] or 'workgroup / standalone')
                   for r in outcomes.values())
    ok_doms = sorted({outcomes[i]['domain'] for i in auth_ok
                      if i in outcomes and outcomes[i]['domain']})
    uncovered = sorted(d for d in doms
                       if d != 'workgroup / standalone'
                       and not _authority_matches(d, intended_authorities))
    if not uncovered:
        return []
    listing = '\n'.join(f"  {d}: {n} host(s)" for d, n in
                         sorted(doms.items(), key=lambda kv: -kv[1]))
    return [_f(
        ip=anchor_ip, hostname='-', os='-',
        kb_id='directory-coverage-incomplete',
        name='Supplied Credentials Do Not Cover Every Directory in Scope',
        detection_result=(
            f"SMB-reachable hosts in this scope report {len(doms)} distinct "
            f"authentication authorities:\n{listing}\n"
            f"The credentials supplied for the assessment belong to "
            f"{', '.join(sorted(intended_authorities)) or 'an unrecorded authority'}.\n"
            f"Authentication succeeded only against: "
            f"{', '.join(ok_doms) if ok_doms else 'no directory'}.\n"
            f"Directories with no supplied account: {', '.join(uncovered)}."),
        evidence_file='auth-status.txt; auth-ok.txt; auth-fail.txt')]


def no_smb_channel_findings(live, smb_hosts, hostname_of, os_of, svc=None):
    missing = sorted(set(live) - set(smb_hosts),
                     key=lambda x: tuple(int(i) for i in x.split('.')))
    svc = svc or {}
    out = []
    for ip in missing:
        # "covered by unauthenticated checks only" is true of a host whose
        # ports were enumerated. It is false of one where nothing answered at
        # all: there the unauthenticated checks had no service to run against,
        # so the host is not covered by anything beyond a discovery reply.
        scanned = bool((svc.get(ip) or {}).get('ports'))
        if scanned:
            tail = (f"{len(missing)} of {len(live)} live hosts in this scope "
                    f"are in this position and are covered by unauthenticated "
                    f"checks only.")
        else:
            tail = (f"No port on this host answered either, so the "
                    f"unauthenticated checks had no service to run against "
                    f"and nothing beyond the discovery reply is known about "
                    f"it. {len(missing)} of {len(live)} live hosts in this "
                    f"scope exposed no SMB service.")
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip),
            kb_id='no-smb-channel-for-credentialed-assessment',
            name=('Live Host Exposed No SMB Service - Outside Credentialed '
                  'Coverage'),
            detection_result=(
                f"{ip} responded to discovery but presented no SMB service, "
                f"so it could not be reached by the credentialed stage of the "
                f"assessment. {tail}"),
            evidence_file='live.txt; auth-status.txt'))
    return out


def no_open_port_findings(live, svc, hostname_of, os_of):
    """One finding per live host that produced no port data at all.

    Separate from no_smb_channel_findings, which is about SMB. A host can
    expose web and RDP and still have no SMB; this is about a host that
    returned nothing anywhere, where the absence of findings is not a result.
    """
    out = []
    svc = svc or {}
    live = list(live or [])
    def _key(ip):
        try: return tuple(int(x) for x in ip.split('.'))
        except (ValueError, AttributeError): return (999, 999, 999, 999)
    blank = sorted((ip for ip in live if not (svc.get(ip, {}) or {}).get('ports')),
                   key=_key)
    if not blank:
        return out
    share = (100 * len(blank)) // len(live) if live else 0
    # Cluster by /24, because a genuinely hardened estate does not harden
    # along routing boundaries and a filtered path usually does.
    nets = collections.Counter('.'.join(ip.split('.')[:3]) + '.0/24'
                               for ip in blank)
    top = ', '.join('%s (%d)' % (n, c) for n, c in nets.most_common(4))
    for ip in blank:
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip),
            kb_id='live-host-no-open-port',
            name=('Live Host Returned No Open Port - Service Exposure '
                  'Unknown'),
            detection_result=(
                f"{ip} replied to host discovery and no port in the scanned "
                f"range returned an open state, so nothing is known about what "
                f"it exposes. {len(blank)} of {len(live)} live hosts in this "
                f"scope ({share}%) returned no open port. The affected "
                f"addresses group by subnet as {top}. A host counted here "
                f"produced no finding because it produced no data, which is "
                f"not the same as producing no findings."),
            evidence_file='live.txt; service-cves.txt'))
    return out


def intended_authorities(outcomes, auth_ok):
    """Authorities the supplied credentials actually belong to.

    Derived from the UPN suffix netexec recorded on each attempt
    (user@suffix) plus any directory where authentication succeeded.
    Never includes a credential value.
    """
    out = set()
    for ip, r in outcomes.items():
        for p in r['principals']:
            user = p.split('\\', 1)[-1]
            if '@' in user:
                out.add(user.split('@', 1)[1].strip())
    for ip in auth_ok:
        d = outcomes.get(ip, {}).get('domain')
        if d:
            out.add(d.strip())
    return {a for a in out if a}


# --------------------------------------------------------------------------
def extra_smb_findings(banners, smbsec, la, pol, hostname_of, os_of):
    """Guest negotiation, DC profile, enumeration denial, policy baseline."""
    out = []
    for ip, sm in smbsec.items():
        mode = sm.get('security_mode', {})
        if (mode.get('account_used') or '').strip().lower() == 'guest':
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds',
                kb_id='smb-guest-account-negotiation-accepted',
                name='SMB Negotiation Accepted Under the Guest Account',
                detection_result=(
                    f"nmap smb-security-mode against {ip}:445 completed using "
                    f"account_used: guest.\n"
                    f"authentication_level: "
                    f"{mode.get('authentication_level', 'not reported')}\n"
                    f"challenge_response: "
                    f"{mode.get('challenge_response', 'not reported')}"),
                evidence_file='smb-security.txt'))
        if sm.get('dialects'):
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds', kb_id='kameki-smb-dialect-detection',
                name='SMB Dialect Detection',
                detection_result=(
                    f"{ip}:445 offered the following SMB dialects:\n  "
                    + '\n  '.join(sm['dialects'])),
                evidence_file='smb-security.txt'))

    for ip, b in banners.items():
        if b.get('DC') == 'True':
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds',
                kb_id='smb-domain-controller-exposure-profile',
                name='Domain Controller Exposure Profile',
                detection_result=(
                    f"{ip} identified itself as a domain controller for "
                    f"{b.get('domain', 'an unreported domain')}.\n"
                    f"Operating system: {b.get('os', 'not reported')}\n"
                    f"SMB signing required: {b.get('signing', 'not reported')}; "
                    f"SMBv1 enabled: {b.get('SMBv1', 'not reported')}; "
                    f"null session: {b.get('Null Auth', 'not reported')}"),
                evidence_file='auth-status.txt'))
        if b.get('os'):
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds',
                kb_id='kameki-os-detection-consolidation',
                name='Operating System Detection',
                detection_result=(
                    f"{ip} reported operating system \"{b['os']}\" over SMB.\n"
                    f"NetBIOS name: {b.get('netbios') or b.get('name', '-')}; "
                    f"domain: {b.get('domain', '-')}"),
                evidence_file='auth-status.txt'))
        if b.get('domain'):
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds',
                kb_id='kameki-smb-domain-workgroup-detection',
                name='SMB Domain / Workgroup Detection',
                detection_result=(
                    f"{ip} reported its SMB authentication authority as "
                    f"\"{b['domain']}\"."),
                evidence_file='auth-status.txt'))

    for ip, d in la.items():
        if d.get('error'):
            out.append(_f(
                ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
                service='microsoft-ds',
                kb_id='local-group-enumeration-access-denied',
                name='Local Group Enumeration Denied',
                detection_result=(
                    f"Enumeration of the local Administrators group on {ip} "
                    f"was refused: {d['error']}. Local privilege membership on "
                    f"this host was therefore not assessed."),
                evidence_file='local-admins.txt'))

    for ip, p in pol.items():
        if not p:
            continue
        lines = '\n'.join(f'  {k}: {v}' for k, v in sorted(p.items()))
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip), port=445,
            service='microsoft-ds',
            kb_id='windows-password-policy-baseline-enumerated',
            name='Windows Password Policy Baseline Enumerated',
            detection_result=(
                f"Password policy read from {ip} over SMB:\n{lines}"),
            evidence_file='password-policy.txt'))
    return out


def host_alive_findings(live, disc_hosts, hostname_of, os_of,
                        probe_known=True):
    out = []
    for ip in live:
        d = disc_hosts.get(ip, {})
        out.append(_f(
            ip=ip, hostname=hostname_of(ip), os=os_of(ip),
            kb_id='kameki-host-alive-detection', name='Host Alive Detection',
            detection_result=(
                f"{ip} responded to host discovery." + (
                    " The probe was ICMP echo plus TCP SYN to 445, 3389 and "
                    "22." if probe_known else "")
                + (f"\nReverse name: {d.get('hostname')}"
                   if d.get('hostname') else '')),
            # discovery.gnmap is the internal run's file. An external run
            # proves liveness from its own port sweep and writes no such file,
            # so citing it sent the reader to evidence that was not there --
            # in a report that promises every finding names the file behind it.
            evidence_file=('discovery.gnmap; live.txt' if probe_known
                           else 'live.txt; open-ports.txt')))
    return out


def web_cve_gap_finding(nuclei_count, anchor_ip):
    if nuclei_count <= 0:
        return []
    return [_f(
        ip=anchor_ip, hostname='-', os='-',
        kb_id='web-application-cve-list-not-populated',
        name='Web Application CVE Results Not Collated',
        detection_result=(
            f"web-cve-list.txt is empty for this scope while nuclei.json "
            f"contains {nuclei_count} finding(s). The web CVE roll-up was not "
            f"produced, so the CVE Summary count for web applications reads "
            f"zero even though web findings exist. The nuclei findings "
            f"themselves are reported in full in this document."),
        evidence_file='web-cve-list.txt; nuclei.json')]


# A rule module may set these when THIS host's evidence does not support the
# knowledge-base baseline. They were previously dropped here, so a rule could
# not express an evidence-based score at all: _berkeley_r correctly returned
# LOW 2.6 for a service nmap had not identified, make_finding discarded it,
# and apply_kb then filled the published HIGH 7.5 because the field was empty.
# Overriding in the knowledge-base entry instead is not an option -- the entry
# is shared, so it re-scores every other engagement on evidence never examined
# for them.
_RULE_OVERRIDES = ('severity', 'cvss_v2_score', 'cvss_v2_vector',
                   'cvss_v3_score', 'cvss_v3_vector')


def make_finding(rec, hostname_of, os_of):
    """Adapt a rule-module record into the standard finding shape."""
    ip = rec['ip']
    f = _f(
        ip=ip, hostname=hostname_of(ip), os=os_of(ip),
        port=rec.get('port'), proto=rec.get('proto') or 'tcp',
        service=rec.get('service') or '', version=rec.get('version') or '',
        kb_id=rec['kb_id'], name=rec.get('name') or rec['kb_id'],
        detection_result=rec.get('detection_result') or '',
        evidence_file=rec.get('evidence_file') or '')
    for k in _RULE_OVERRIDES:
        if rec.get(k) not in (None, ''):
            f[k] = rec[k]
    return f
