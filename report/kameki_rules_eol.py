"""End-of-life / lifecycle rule family for kameKi.

Implements every entry in ``kb/eol-software.json`` (17 entries, 76 eol_table
rows) as a single public function::

    detect(svc_hosts, banners, nuclei, smbsec, scope, today) -> [finding, ...]

The knowledge base is the single source of truth for the lifecycle tables, so
the tables are read from the JSON fragment rather than duplicated here. Only
the *routing* decisions live in this module: which rows are matched against a
SERVICE BANNER (the "<service> <version>" column of a port line in
service-cves.txt) and which are matched against an OPERATING SYSTEM string
(the ``os`` value parsed out of auth-status.txt).

Two classes of entry exist and they use different emit rules:

  * confirmed end-of-life  -- emit when the row's EFFECTIVE end-of-support date
    (``extended_eol_date`` when present, otherwise ``eol_date``) is non-null AND
    already in the past. A release whose extended/ESU date is still in the
    future is *supported* and must not be reported, no matter how old its
    mainstream date is. This is why Windows Server 2016/2019/2022 and SQL
    Server 2019/2022 produce nothing.
  * "*-lifecycle-unconfirmed" -- emit when the row carries no dates at all and
    ``status == 'unconfirmed'``. These say the support status could not be
    established remotely; they never assert end-of-life.

Findings carry no severity or CVSS: those come from the knowledge base entry
addressed by ``kb_id``.
"""
import json
import os
import re

FAMILY = 'eol-software'
SCAN_DATE = '2026-09-23'

# Parser self-test values stated by every entry's detection_logic.
_KB_CACHE = {}


# --------------------------------------------------------------------------
# knowledge-base access
# --------------------------------------------------------------------------
def _kb_path():
    env = os.environ.get('KAMEKI_KB_DIR')
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(env, 'eol-software.json') if env else None,
                 os.path.join(here, '..', 'kb', 'eol-software.json'),
                 os.path.join(here, 'kb', 'eol-software.json'),
                 os.path.join(os.getcwd(), 'kb', 'eol-software.json')):
        if cand and os.path.exists(cand):
            return os.path.normpath(cand)
    raise IOError('kb/eol-software.json not found; set KAMEKI_KB_DIR')


def load_kb(path=None):
    """Return {entry_id: entry} for the eol-software fragment (cached)."""
    path = path or _kb_path()
    if path not in _KB_CACHE:
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
        _KB_CACHE[path] = {e['id']: e for e in data.get('entries', [])}
    return _KB_CACHE[path]


def _rows(kb_id):
    return load_kb()[kb_id].get('eol_table', [])


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
def _ipkey(ip):
    try:
        return tuple(int(x) for x in ip.split('.'))
    except (ValueError, AttributeError):
        return (999, 999, 999, 999)


def _records(svc_hosts):
    """Flatten parse_service_cves() into ordered port records."""
    out = []
    for ip, h in svc_hosts.items():
        for (port, proto), p in h['ports'].items():
            out.append({
                'ip': ip,
                'port': port,
                'proto': proto,
                'service': p.get('service') or '',
                'version': (p.get('version') or '').strip(),
                'host': h,
            })
    out.sort(key=lambda r: (_ipkey(r['ip']), r['port'], r['proto']))
    return out


def _is_http(service):
    return service.startswith('http') or service.startswith('ssl/http')


def _match_row(rows, text):
    """First row whose 'match' regex hits `text`; None when nothing matches."""
    if not text:
        return None
    for row in rows:
        try:
            if re.search(row['match'], text):
                return row
        except re.error:
            continue
    return None


def _effective(row):
    """End of vendor security updates: extended/ESU date when given, else EOL."""
    return row.get('extended_eol_date') or row.get('eol_date')


def _is_past_eol(row, today):
    eff = _effective(row)
    return bool(eff) and eff < today


def _lifecycle_sentence(row):
    prod = ' '.join(x for x in (row.get('product'), row.get('release')) if x)
    eol, ext = row.get('eol_date'), row.get('extended_eol_date')
    if eol and ext:
        return ('%s left mainstream support on %s and Extended Support on %s.'
                % (prod, eol, ext))
    if eol:
        return '%s reached end of life on %s.' % (prod, eol)
    return '%s has no published end-of-life date.' % prod


def _note(row):
    return row.get('note') or _lifecycle_sentence(row)


def _finding(kb_id, ip, port, proto, service, version, text, evidence):
    return {
        'kb_id': kb_id,
        'ip': ip,
        'port': port,
        'proto': proto,
        'service': service,
        'version': version,
        'detection_result': text,
        'evidence_file': evidence,
    }


# --------------------------------------------------------------------------
# 1. mssql-server-end-of-life                                (service banner)
# --------------------------------------------------------------------------
def _mssql(recs, today):
    kb_id = 'mssql-server-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        # ms-sql-s is also served on 1434/tcp and 5000/tcp here: never filter
        # on port 1433.
        if r['service'] != 'ms-sql-s':
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        detail = ('%s %s (Extended Support ended %s, mainstream support ended %s)'
                  % (row['product'], row['release'],
                     row.get('extended_eol_date'), row.get('eol_date')))
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The SQL Server instance listening on %s:%d/%s identified itself as "
            "'%s'. That build corresponds to %s. As of the scan date (%s) this "
            "release is outside Microsoft's Extended Support window and no "
            "longer receives security updates."
            % (r['ip'], r['port'], r['proto'], r['version'], detail, SCAN_DATE),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 2. windows-os-end-of-life                                   (OS string)
# --------------------------------------------------------------------------
def _windows_os(svc_hosts, banners, today):
    """Rows here are OS rows: build numbers matched against auth-status.txt.

    service-cves.txt's 445/tcp fingerprint 'Microsoft Windows Server 2008 R2 -
    2012 microsoft-ds' is an nmap *range* and is contradicted by netexec on the
    same hosts, so the OS VERDICT never uses it. ``svc_hosts`` is consulted for
    one thing only: the service LABEL nmap actually recorded on 445/tcp, so the
    finding does not assert a cleaner fingerprint than the scan produced. Three
    of these hosts are 'microsoft-ds?' -- a tentative match -- and reporting
    them as a confirmed 'microsoft-ds' would be evidence the raw files do not
    contain. Port 445 itself is sourced from the netexec line ('SMB <ip> 445').

    The narrative is the knowledge-base note and nothing else: the note already
    carries the authoritative dates for every emitting row, and a generated
    both-dates sentence cannot be used here because 'eol_date' does not mean
    'end of mainstream support' on the Windows Server 2008 R2 row -- there it
    is the 2013-04-09 RTM servicing cut-off (mainstream support for 2008 R2 ran
    to 2015-01-13).
    """
    kb_id = 'windows-os-end-of-life'
    rows, out = _rows(kb_id), []
    for ip in sorted(banners, key=_ipkey):
        b = banners[ip]
        os_str = (b.get('os') or '').strip()
        row = _match_row(rows, os_str)
        if not row or not _is_past_eol(row, today):
            continue
        netbios = b.get('netbios') or b.get('name') or ''
        port_rec = ((svc_hosts.get(ip) or {}).get('ports') or {}).get((445, 'tcp'))
        service = (port_rec or {}).get('service') or 'microsoft-ds'
        out.append(_finding(
            kb_id, ip, 445, 'tcp', service, os_str,
            "The SMB service on %s:445/tcp (NetBIOS name %s) reported its "
            "operating system as '%s'. %s"
            % (ip, netbios, os_str, _note(row)),
            'auth-status.txt'))
    return out


# --------------------------------------------------------------------------
# 3. apache-httpd-22-end-of-life                             (service banner)
# --------------------------------------------------------------------------
def _apache_httpd(recs, today):
    kb_id = 'apache-httpd-22-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        if not _is_http(r['service']):
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        hdr = (r['host']['ports'][(r['port'], r['proto'])]['scripts']
               .get('http-server-header', '')).strip()
        corr = (" The '|_http-server-header: %s' line on the same port "
                "corroborates the banner." % hdr) if hdr else ''
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The HTTP service on %s:%d/%s returned the server banner '%s'. "
            "The Apache HTTP Server %s branch reached end of life on %s and has "
            "received no security updates since.%s"
            % (r['ip'], r['port'], r['proto'], r['version'], row['release'],
               _effective(row), corr),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 4. oracle-weblogic-end-of-life                             (service banner)
# --------------------------------------------------------------------------
def _weblogic_eol(recs, today):
    """No service filter: the 198.51.100.10 banner appears on service 'http'."""
    kb_id = 'oracle-weblogic-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The service on %s:%d/%s identified itself as '%s'. Oracle WebLogic "
            "Server 198.51.100.10 (11gR1) left Premier Support on %s and Extended "
            "Support on %s, and now receives Sustaining Support only, which "
            "does not include security patches or Critical Patch Updates."
            % (r['ip'], r['port'], r['proto'], r['version'],
               row.get('eol_date'), row.get('extended_eol_date')),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 5. oracle-database-end-of-life                             (service banner)
# --------------------------------------------------------------------------
def _oracle_db(recs, today):
    kb_id = 'oracle-database-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        if r['service'] != 'oracle-tns':
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The Oracle TNS listener on %s:%d/%s reported '%s'. %s"
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 6. postgresql-end-of-life                                  (service banner)
# --------------------------------------------------------------------------
def _postgresql(recs, today):
    kb_id = 'postgresql-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        if r['service'] != 'postgresql':
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The PostgreSQL service on %s:%d/%s was fingerprinted as '%s'. %s"
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 7. python-runtime-end-of-life                              (service banner)
# --------------------------------------------------------------------------
def _python_runtime(recs, today):
    kb_id = 'python-runtime-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        if not _is_http(r['service']):
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The HTTP service on %s:%d/%s returned the banner '%s', disclosing "
            "the underlying Python interpreter version. %s"
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 8. microsoft-iis-end-of-life                               (service banner)
# --------------------------------------------------------------------------
def _iis(recs, today):
    kb_id = 'microsoft-iis-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        if not _is_http(r['service']):
            continue
        # 'Microsoft HTTPAPI httpd 2.0' is http.sys / WinRM, not IIS; none of
        # the rows can match it, so it is suppressed by construction.
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        if row['release'].startswith('8.5'):
            tail = ("IIS 8.5 ships exclusively with Windows Server 2012 R2, "
                    "which left Extended Support on %s; the web server is "
                    "therefore unsupported together with its operating system."
                    % row.get('extended_eol_date'))
        else:
            tail = ("IIS %s left mainstream support on %s and Extended Support "
                    "on %s, together with the Windows Server release it ships "
                    "with." % (row['release'], row.get('eol_date'),
                               row.get('extended_eol_date')))
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The HTTP service on %s:%d/%s returned the server banner '%s'. %s"
            % (r['ip'], r['port'], r['proto'], r['version'], tail),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 9. microsoft-exchange-end-of-life          (service banner AND OS string)
# --------------------------------------------------------------------------
def _exchange(recs, banners, today):
    """Compound rule: the SMTP banner carries no version, so the Windows
    Server 2012 R2 platform constraint is what bounds the Exchange release."""
    kb_id = 'microsoft-exchange-end-of-life'
    rows, out = _rows(kb_id), []
    row = next((x for x in rows if x['match'] == 'Microsoft Exchange smtpd'), None)
    if row is None or not _is_past_eol(row, today):
        return out
    for r in recs:
        if 'Microsoft Exchange smtpd' not in r['version']:
            continue
        b = banners.get(r['ip']) or {}
        os_str = (b.get('os') or '')
        if not re.search(r'Windows Server 2012 R2', os_str):
            continue
        netbios = b.get('netbios') or b.get('name') or ''
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The SMTP service on %s:%d/%s returned the banner '%s', and "
            "auth-status.txt reports the operating system of %s (%s) as '%s'. "
            "Exchange Server 2019 and Exchange Server SE require Windows Server "
            "2019 or later, so the installed product is at most Exchange Server "
            "2016, which left support on %s. The Exchange installation is "
            "therefore end-of-life regardless of which of the two possible "
            "versions is present (Exchange Server 2013 left support on "
            "2023-04-11)."
            % (r['ip'], r['port'], r['proto'], r['version'], r['ip'], netbios,
               os_str, row.get('eol_date')),
            'service-cves.txt; auth-status.txt'))
    return out


# --------------------------------------------------------------------------
# 10. apache-tomcat-legacy-line-end-of-life                  (service banner)
# --------------------------------------------------------------------------
def _tomcat(recs, today):
    kb_id = 'apache-tomcat-legacy-line-end-of-life'
    rows, out = _rows(kb_id), []
    for r in recs:
        if not _is_http(r['service']):
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_past_eol(row, today):
            continue
        if row['match'].startswith('Apache Tomcat/Coyote'):
            tail = ("The Apache-Coyote/1.1 Server header is emitted by default "
                    "only by Apache Tomcat 8.0.x and earlier; the newest release "
                    "line consistent with this banner (8.0.x) reached end of "
                    "life on %s. Candidate lines and their end-of-life dates: "
                    "8.0.x 2018-06-30, 7.0.x 2021-03-31, 6.0.x 2016-12-31, "
                    "5.5.x 2012-09-30, so the finding holds whichever line is "
                    "installed." % row.get('eol_date'))
        else:
            tail = ('The Apache Tomcat %s line reached end of life on %s.'
                    % (row['release'], row.get('eol_date')))
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The HTTP service on %s:%d/%s returned the server banner '%s'. %s"
            % (r['ip'], r['port'], r['proto'], r['version'], tail),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# unconfirmed-lifecycle emit rule
# --------------------------------------------------------------------------
def _is_unconfirmed(row, require_extended_null=False):
    if row.get('status') != 'unconfirmed':
        return False
    if row.get('eol_date') is not None:
        return False
    if require_extended_null and row.get('extended_eol_date') is not None:
        return False
    return True


# --------------------------------------------------------------------------
# 11. openssh-release-lifecycle-unconfirmed                  (service banner)
# --------------------------------------------------------------------------
def _openssh(recs):
    kb_id = 'openssh-release-lifecycle-unconfirmed'
    rows, out = _rows(kb_id), []
    for r in recs:
        if r['service'] != 'ssh':
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_unconfirmed(row, require_extended_null=True):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The SSH service on %s:%d/%s advertised '%s'. %s Because OpenSSH "
            "publishes no end-of-life dates and distribution vendors backport "
            "fixes without changing the advertised version, the support and "
            "patch status of this service cannot be determined remotely and its "
            "support status requires vendor confirmation against the operating-"
            "system vendor's package records."
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 12. nginx-release-lifecycle-unconfirmed                    (service banner)
# --------------------------------------------------------------------------
def _nginx(recs):
    kb_id = 'nginx-release-lifecycle-unconfirmed'
    rows, out = _rows(kb_id), []
    for r in recs:
        if not _is_http(r['service']):
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_unconfirmed(row):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The HTTP service on %s:%d/%s returned the server banner '%s'. %s "
            "nginx publishes no per-branch end-of-life dates, so the support "
            "status of this installation requires vendor confirmation."
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 13. samba-release-lifecycle-unconfirmed                    (service banner)
# --------------------------------------------------------------------------
def _samba(recs, banners):
    """One finding per host, reported on the lowest matching port: these hosts
    expose Samba on both 139/tcp and 445/tcp."""
    kb_id = 'samba-release-lifecycle-unconfirmed'
    rows, out = _rows(kb_id), []
    seen = set()
    for r in recs:                       # recs are already ordered by ip, port
        if not re.search(r'Samba smbd', r['version']):
            continue
        if r['ip'] in seen:
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_unconfirmed(row):
            continue
        seen.add(r['ip'])
        os_str = ((banners.get(r['ip']) or {}).get('os') or '')
        corr = (" netexec independently reports the operating system of this "
                "host as '%s'." % os_str) if 'Samba' in os_str else ''
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The SMB service on %s:%d/%s was fingerprinted as '%s'. %s The exact "
            "Samba release is not disclosed, so the support status of this host "
            "requires vendor confirmation on the system itself.%s"
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row), corr),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 14. aix-release-lifecycle-unconfirmed                      (host-level)
# --------------------------------------------------------------------------
_AIX_BANNER = re.compile(r'AIX telnetd|AIX \(kerberized\?\) rshd|AIX rexecd')


def _aix(svc_hosts):
    kb_id = 'aix-release-lifecycle-unconfirmed'
    rows, out = _rows(kb_id), []
    row = next((x for x in rows if x.get('status') == 'unconfirmed'), None)
    if row is None:
        return out
    for ip in sorted(svc_hosts, key=_ipkey):
        h = svc_hosts[ip]
        si = h.get('service_info') or ''
        hits = [(port, proto, p) for (port, proto), p in sorted(h['ports'].items())
                if _AIX_BANNER.search(p.get('version') or '')]
        # 'HP-UX or AIX ftpd 4.2' is ambiguous and never identifies a host on
        # its own; it is only ever corroboration.
        if 'cpe:/o:ibm:aix' not in si and not hits:
            continue
        if hits:
            port, proto, p = hits[0]
            service, version = p.get('service') or '', (p.get('version') or '')
        else:
            (port, proto), p = sorted(h['ports'].items())[0]
            service, version = p.get('service') or '', (p.get('version') or '')
        banner_list = ', '.join("%s on %d/%s" % ((q.get('version') or ''), pt, pr)
                                for pt, pr, q in hits) or si
        hm = re.search(r'Host:\s*([^;]+)', si)
        hostname = (hm.group(1).strip() if hm else (h.get('hostname') or ''))
        out.append(_finding(
            kb_id, ip, port, proto, service, version,
            "Host %s (%s) was identified as IBM AIX from its service "
            "fingerprints (%s). No AIX version, technology level or service "
            "pack is disclosed by any listening service, so the operating "
            "system's support status cannot be determined remotely and requires "
            "vendor confirmation against IBM's AIX support lifecycle."
            % (ip, hostname, banner_list),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 15. oracle-weblogic-12c-lifecycle-unconfirmed              (service banner)
# --------------------------------------------------------------------------
def _weblogic_12c(recs):
    kb_id = 'oracle-weblogic-12c-lifecycle-unconfirmed'
    rows, out = _rows(kb_id), []
    for r in recs:
        if not re.search(r'WebLogic', r['version']):
            continue
        # The 198.51.100.10 row carries status 'eol_elsewhere' and the 14.1.x row
        # 'supported', so neither can emit from here: no double-reporting.
        row = _match_row(rows, r['version'])
        if not row or not _is_unconfirmed(row):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The service on %s:%d/%s identified itself as '%s'. %s The support "
            "status of this patch set requires vendor confirmation against "
            "Oracle's Lifetime Support Policy for Oracle Fusion Middleware and "
            "against the organisation's Oracle support contract."
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 16. java-middleware-lifecycle-unconfirmed                  (service banner)
# --------------------------------------------------------------------------
def _java_middleware(recs):
    kb_id = 'java-middleware-lifecycle-unconfirmed'
    rows, out = _rows(kb_id), []
    for r in recs:
        if not (_is_http(r['service']) or r['service'] == 'unknown'):
            continue
        row = _match_row(rows, r['version'])
        if not row or not _is_unconfirmed(row, require_extended_null=True):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The HTTP service on %s:%d/%s returned the server banner '%s'. %s "
            "No formal end-of-life date is published for this release line, so "
            "the support status requires vendor confirmation."
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# 17. vendor-product-lifecycle-unconfirmed                   (service banner)
# --------------------------------------------------------------------------
def _vendor_product(recs):
    kb_id = 'vendor-product-lifecycle-unconfirmed'
    rows, out = _rows(kb_id), []
    for r in recs:
        row = _match_row(rows, r['version'])
        if not row or not _is_unconfirmed(row):
            continue
        out.append(_finding(
            kb_id, r['ip'], r['port'], r['proto'], r['service'], r['version'],
            "The service on %s:%d/%s was identified as '%s'. %s The support "
            "status of this product requires vendor confirmation."
            % (r['ip'], r['port'], r['proto'], r['version'], _note(row)),
            'service-cves.txt'))
    return out


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------
# Order matters only for the duplicate guard: confirmed end-of-life entries are
# evaluated before the "unconfirmed" variants so that, if a product ever were
# routable to both, the definite finding is the one that survives.
_ORDER = [
    'mssql-server-end-of-life',
    'windows-os-end-of-life',
    'apache-httpd-22-end-of-life',
    'oracle-weblogic-end-of-life',
    'oracle-database-end-of-life',
    'postgresql-end-of-life',
    'python-runtime-end-of-life',
    'microsoft-iis-end-of-life',
    'microsoft-exchange-end-of-life',
    'apache-tomcat-legacy-line-end-of-life',
    'openssh-release-lifecycle-unconfirmed',
    'nginx-release-lifecycle-unconfirmed',
    'samba-release-lifecycle-unconfirmed',
    'aix-release-lifecycle-unconfirmed',
    'oracle-weblogic-12c-lifecycle-unconfirmed',
    'java-middleware-lifecycle-unconfirmed',
    'vendor-product-lifecycle-unconfirmed',
]

# Product family claimed by each entry, used only by the duplicate guard.
_PRODUCT = {
    'mssql-server-end-of-life': 'mssql',
    'windows-os-end-of-life': 'windows-os',
    'apache-httpd-22-end-of-life': 'apache-httpd',
    'oracle-weblogic-end-of-life': 'weblogic',
    'oracle-weblogic-12c-lifecycle-unconfirmed': 'weblogic',
    'oracle-database-end-of-life': 'oracle-db',
    'postgresql-end-of-life': 'postgresql',
    'python-runtime-end-of-life': 'python',
    'microsoft-iis-end-of-life': 'iis',
    'microsoft-exchange-end-of-life': 'exchange',
    'apache-tomcat-legacy-line-end-of-life': 'tomcat',
    'openssh-release-lifecycle-unconfirmed': 'openssh',
    'nginx-release-lifecycle-unconfirmed': 'nginx',
    'samba-release-lifecycle-unconfirmed': 'samba',
    'aix-release-lifecycle-unconfirmed': 'aix',
    'java-middleware-lifecycle-unconfirmed': 'java-middleware',
    'vendor-product-lifecycle-unconfirmed': 'vendor-product',
}


def detect(svc_hosts, banners, nuclei, smbsec, scope, today):
    """Return the end-of-life / lifecycle findings for one scope.

    ``nuclei`` and ``smbsec`` are part of the shared rule-module signature; no
    entry in this family draws evidence from them.
    """
    recs = _records(svc_hosts)

    produced = {
        'mssql-server-end-of-life': _mssql(recs, today),
        'windows-os-end-of-life': _windows_os(svc_hosts, banners, today),
        'apache-httpd-22-end-of-life': _apache_httpd(recs, today),
        'oracle-weblogic-end-of-life': _weblogic_eol(recs, today),
        'oracle-database-end-of-life': _oracle_db(recs, today),
        'postgresql-end-of-life': _postgresql(recs, today),
        'python-runtime-end-of-life': _python_runtime(recs, today),
        'microsoft-iis-end-of-life': _iis(recs, today),
        'microsoft-exchange-end-of-life': _exchange(recs, banners, today),
        'apache-tomcat-legacy-line-end-of-life': _tomcat(recs, today),
        'openssh-release-lifecycle-unconfirmed': _openssh(recs),
        'nginx-release-lifecycle-unconfirmed': _nginx(recs),
        'samba-release-lifecycle-unconfirmed': _samba(recs, banners),
        'aix-release-lifecycle-unconfirmed': _aix(svc_hosts),
        'oracle-weblogic-12c-lifecycle-unconfirmed': _weblogic_12c(recs),
        'java-middleware-lifecycle-unconfirmed': _java_middleware(recs),
        'vendor-product-lifecycle-unconfirmed': _vendor_product(recs),
    }

    out, claimed = [], set()
    for kb_id in _ORDER:
        for f in produced[kb_id]:
            # never report the same host twice for the same product on the
            # same port, whichever entry got there first
            guard = (f['ip'], f['port'], f['proto'], _PRODUCT[kb_id])
            if guard in claimed:
                continue
            claimed.add(guard)
            out.append(f)
    return out


# --------------------------------------------------------------------------
if __name__ == '__main__':
    import sys
    from collections import Counter

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import kameki_parse as K
    import kameki_selftest as S

    # Where the evidence is, the date it was assessed, and the record and
    # banner totals asserted below are one engagement measured on one date.
    # They load from KAMEKI_EXPECTED; see report/kameki_selftest.py.
    cfg = S.load('records', 'os_banners')
    SCOPES = tuple(cfg['scopes'])
    TODAY = cfg['today']
    COL = 12

    results = {}
    for scope in SCOPES:
        raw = cfg['root'] % scope
        svc = K.parse_service_cves(raw + '/service-cves.txt')
        ban, _rows_ = K.parse_nxc(raw + '/auth-status.txt')
        nuc = K.parse_nuclei(raw + '/nuclei.json')
        ssec = K.parse_smb_security(raw + '/smb-security.txt')

        nrec = sum(len(h['ports']) for h in svc.values())
        assert nrec == cfg['records'][scope], (scope, nrec)
        assert len(ban) == cfg['os_banners'][scope], (scope, len(ban))

        results[scope] = detect(svc, ban, nuc, ssec, scope, TODAY)

    counts = {s: Counter(f['kb_id'] for f in results[s]) for s in SCOPES}
    hosts = {s: {k: len({f['ip'] for f in results[s] if f['kb_id'] == k})
                 for k in counts[s]} for s in SCOPES}

    rule = '-' * (46 + COL * len(SCOPES))
    print('%-46s%s' % ('kb_id', ''.join('%*s' % (COL, s[:COL - 1])
                                        for s in SCOPES)))
    print(rule)
    for kb_id in _ORDER:
        cells = ''
        for scope in SCOPES:
            n = counts[scope].get(kb_id, 0)
            cells += '%*s' % (COL, '%d/%dh' % (n, hosts[scope].get(kb_id, 0))
                              if n else '0')
        print('%-46s%s' % (kb_id, cells))
    print(rule)
    print('%-46s%s' % ('TOTAL findings',
                       ''.join('%*d' % (COL, len(results[s]))
                               for s in SCOPES)))

    if '-v' in sys.argv:
        for scope in SCOPES:
            print('\n' + '=' * 70 + '\n' + scope)
            for f in results[scope]:
                print('  [%s] %s:%s/%s %s' % (f['kb_id'], f['ip'], f['port'],
                                              f['proto'], f['service']))
                print('      ' + f['detection_result'])
