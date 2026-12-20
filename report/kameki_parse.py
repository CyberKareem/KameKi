"""Deterministic parsers for kameKi raw scan evidence.

Every function reads one raw artefact and returns plain data structures.
Nothing here infers, scores or embellishes -- that happens in kameki_findings.
"""
import json
import os
import re
from collections import defaultdict

IP_RE = r'\d{1,3}(?:\.\d{1,3}){3}'


# --------------------------------------------------------------------------
# simple line lists
# --------------------------------------------------------------------------
PLACEHOLDER_HOSTNAMES = {'none', 'null', 'unknown', '-', '', 'n/a'}


def clean_hostname(name):
    """Return a usable host name, or None when the tool had none to give.

    NetExec prints NONE for a host that answered SMB with an empty computer
    name. Carried through to an asset table that reads as a data error, and a
    reader cannot tell it apart from a host genuinely called NONE.
    """
    if name is None:
        return None
    n = str(name).strip()
    return None if n.lower() in PLACEHOLDER_HOSTNAMES else n


def read_ip_list(path):
    """One IP per line; blank lines and duplicates dropped, order preserved."""
    out, seen = [], set()
    if not os.path.exists(path):
        return out
    for line in open(path, encoding='utf-8', errors='replace'):
        ip = line.strip()
        if re.fullmatch(IP_RE, ip) and ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def read_lines(path):
    if not os.path.exists(path):
        return []
    return [l.rstrip('\n') for l in open(path, encoding='utf-8', errors='replace')]


# --------------------------------------------------------------------------
# nmap greppable output
# --------------------------------------------------------------------------
GNMAP_HOST = re.compile(r'^Host:\s+(' + IP_RE + r')\s+\(([^)]*)\)\s+(.*)$')


def parse_gnmap(path):
    """Return {ip: {'hostname': str|None, 'ports': [(port, proto, service)]}}."""
    hosts = {}
    for line in read_lines(path):
        m = GNMAP_HOST.match(line)
        if not m:
            continue
        ip, name, rest = m.group(1), m.group(2).strip(), m.group(3)
        h = hosts.setdefault(ip, {'hostname': None, 'ports': []})
        if name:
            h['hostname'] = name
        pm = re.search(r'Ports:\s*(.*?)(?:\s+Ignored State:|$)', rest)
        if pm:
            for chunk in pm.group(1).split(','):
                parts = chunk.strip().split('/')
                if len(parts) >= 5 and parts[1] == 'open':
                    h['ports'].append((int(parts[0]), parts[2], parts[4]))
    return hosts


# --------------------------------------------------------------------------
# service-cves.txt  (nmap -sV --script vulners)
# --------------------------------------------------------------------------
NMAP_REPORT = re.compile(
    r'^Nmap scan report for (?:(\S+) \((' + IP_RE + r')\)|(' + IP_RE + r'))\s*$')
PORT_LINE = re.compile(
    r'^(\d{1,5})/(tcp|udp)\s+(open|open\|filtered)\s+(\S+)(?:\s+(.*?))?\s*$')
CPE_LINE = re.compile(r'^\|\s+(cpe:/[aoh]:[^\s]+?):?\s*$')
VULN_ROW = re.compile(
    r'^\|[_\s]*\s+(\S+)\t(\d+\.\d+)\thttps?://\S+(\t\*EXPLOIT\*)?\s*$')
SERVICE_INFO = re.compile(r'^Service Info:\s*(.*)$')
NOT_SHOWN = re.compile(r'^Not shown:\s+(\d+)\s+(.*)$')

CVE_ID = re.compile(r'^CVE-\d{4}-\d{4,}$')
# vulners also emits vendor-prefixed advisory ids that embed a CVE, e.g.
# "POSTGRESQL:CVE-2016-2193". kameKi's own service-cve-list.txt counts those,
# so we extract the embedded CVE and keep the original advisory id alongside.
EMBEDDED_CVE = re.compile(r'^[A-Za-z0-9_.\-]+:(CVE-\d{4}-\d{4,})$')


def normalise_vuln_id(vid):
    """Return (cve_or_empty, is_cve) for a raw vulners identifier."""
    if CVE_ID.match(vid):
        return vid, True
    m = EMBEDDED_CVE.match(vid)
    if m:
        return m.group(1), True
    return '', False


def parse_service_cves(path):
    """Parse the nmap -sV vulners report.

    Returns {ip: {
        'hostname': str|None,
        'up': bool,
        'not_shown': str|None,
        'service_info': str|None,
        'ports': {(port, proto): {'service': str, 'version': str,
                                  'cpes': [str], 'scripts': {name: text},
                                  'vulns': [{'id','score','url','exploit','cpe'}]}},
    }}
    """
    hosts = {}
    ip = None
    key = None            # current (port, proto)
    cur_cpe = None
    in_vulners = False
    in_hostscript = False

    for raw in read_lines(path):
        line = raw.rstrip()
        if not line or line.startswith('#'):
            continue

        m = NMAP_REPORT.match(line)
        if m:
            hostname = m.group(1)
            ip = m.group(2) or m.group(3)
            hosts.setdefault(ip, {'hostname': None, 'up': False, 'not_shown': None,
                                  'service_info': None, 'ports': {}})
            if hostname:
                hosts[ip]['hostname'] = hostname
            key = None
            cur_cpe = None
            in_vulners = False
            in_hostscript = False
            continue

        if ip is None:
            continue
        h = hosts[ip]

        if line.startswith('Host is up'):
            h['up'] = True
            continue
        m = NOT_SHOWN.match(line)
        if m:
            h['not_shown'] = line[len('Not shown: '):]
            continue
        if line.startswith('PORT') and 'STATE' in line:
            key = None
            continue
        if line.startswith('Host script results:'):
            key = None
            in_hostscript = True
            in_vulners = False
            continue
        m = SERVICE_INFO.match(line)
        if m:
            h['service_info'] = m.group(1)
            key = None
            in_vulners = False
            continue

        m = PORT_LINE.match(line)
        if m and not line.startswith('|'):
            port, proto = int(m.group(1)), m.group(2)
            key = (port, proto)
            h['ports'][key] = {
                'service': m.group(4),
                'version': (m.group(5) or '').strip(),
                'state': m.group(3),
                'cpes': [],
                'scripts': {},
                'vulns': [],
            }
            cur_cpe = None
            in_vulners = False
            in_hostscript = False
            continue

        if line.startswith('|'):
            body = line[1:]
            stripped = body.lstrip('_').strip()

            # start of a named script block, e.g. "| vulners:" / "|_http-server-header: X"
            sm = re.match(r'^\s*([a-zA-Z0-9][\w.\-]*):\s*(.*)$', body.lstrip('_'))
            if sm and not stripped.startswith('cpe:') and '\t' not in body:
                name, rest = sm.group(1), sm.group(2)
                lead = len(body) - len(body.lstrip(' _'))
                if lead <= 1:                      # top-level script name
                    in_vulners = (name == 'vulners')
                    cur_cpe = None
                    if key and not in_vulners:
                        h['ports'][key]['scripts'][name] = rest
                    continue

            if in_vulners and key:
                cm = CPE_LINE.match(line)
                if cm:
                    cur_cpe = cm.group(1)
                    if cur_cpe not in h['ports'][key]['cpes']:
                        h['ports'][key]['cpes'].append(cur_cpe)
                    continue
                vm = VULN_ROW.match(line)
                if vm:
                    vid, score, expl = vm.group(1), float(vm.group(2)), bool(vm.group(3))
                    url = re.search(r'(https?://\S+)', line).group(1)
                    cve, is_cve = normalise_vuln_id(vid)
                    h['ports'][key]['vulns'].append({
                        'id': vid, 'cve': cve, 'score': score, 'url': url,
                        'exploit': expl, 'cpe': cur_cpe, 'is_cve': is_cve,
                    })
                    continue
            continue

    return hosts


# --------------------------------------------------------------------------
# netexec / crackmapexec SMB output
# --------------------------------------------------------------------------
NXC = re.compile(
    r'^SMB\s+(' + IP_RE + r')\s+(\d+)\s+(\S+)\s+(.*)$')
BANNER = re.compile(r'^\[\*\]\s*(.*)$')


def _parse_banner(text):
    """'[*] Windows Server 2019 Standard 17763 x64 (name:X) (domain:Y) (signing:True) ...'"""
    d = {}
    os_part = re.split(r'\s*\(', text, 1)[0].strip()
    d['os'] = os_part
    for k, v in re.findall(r'\(([^:()]+):([^()]*)\)', text):
        d[k.strip()] = v.strip()
    return d


def parse_nxc(path):
    """Return (banners, rows).

    banners: {ip: {'netbios','os','name','domain','signing','SMBv1','Null Auth','DC'}}
    rows:    [(ip, netbios, payload_text)] for every non-banner line, in order.
    """
    banners, rows = {}, []
    for line in read_lines(path):
        m = NXC.match(line)
        if not m:
            continue
        ip, _port, nb, rest = m.group(1), m.group(2), m.group(3), m.group(4).rstrip()
        bm = BANNER.match(rest)
        if bm:
            d = _parse_banner(bm.group(1))
            d['netbios'] = nb
            prev = banners.get(ip, {})
            prev.update({k: v for k, v in d.items() if v not in (None, '')})
            banners[ip] = prev
        else:
            rows.append((ip, nb, rest))
    return banners, rows


PERM_TOKEN = re.compile(
    r'(?<=\s)(READ,WRITE|READ|WRITE)(\s*\(ACL\))?(?=\s|$)')


def parse_shares(path):
    """Return {ip: [{'share','perms','remark'}]} from netexec --shares output.

    The table is nominally fixed width, but a share name longer than the column
    pushes the permission field right, and permissions may carry an "(ACL)"
    suffix. Splitting on whitespace runs or slicing at fixed offsets both lose
    rows, so the permission token itself is located and used as the anchor:
    everything before it is the share name, everything after is the remark.
    """
    shares = defaultdict(list)
    name_col = None
    for line in read_lines(path):
        m = NXC.match(line)
        if not m:
            continue
        ip, text = m.group(1), m.group(4).rstrip()
        if 'Share' in text and 'Permissions' in text and 'Remark' in text:
            name_col = m.start(4) + text.index('Share')
            continue
        t = text.strip()
        if not t or t.startswith('[') or t.startswith('-'):
            continue
        pm = PERM_TOKEN.search(' ' + text)
        if pm:
            cut = pm.start() - 1          # compensate for the prepended space
            name = text[:cut].strip()
            perms = pm.group(1) + (' (ACL)' if pm.group(2) else '')
            remark = (' ' + text)[pm.end():].strip()
        else:
            parts = re.split(r'\s{2,}', t)
            name = parts[0].strip() if parts else ''
            perms = ''
            remark = ' '.join(x.strip() for x in parts[1:]).strip()
        if name_col is not None and len(line) > name_col and not name:
            name = line[name_col:].strip().split('  ')[0].strip()
        if not name or name.lower() == 'share':
            continue
        shares[ip].append({'share': name, 'perms': perms, 'remark': remark})
    return dict(shares)


def parse_pass_pol(path):
    """Return {ip: {key: value}} from netexec --pass-pol output."""
    _b, rows = parse_nxc(path)
    pol = defaultdict(dict)
    for ip, _nb, text in rows:
        t = text.strip()
        if not t or t.startswith('[+]') or t.startswith('[-]') or t.startswith('[*]'):
            continue
        if ':' in t:
            k, v = t.split(':', 1)
            pol[ip][k.strip()] = v.strip()
    return dict(pol)


def parse_local_admins(path):
    """Return {ip: {'members': [name], 'error': str|None}}."""
    _b, rows = parse_nxc(path)
    out = defaultdict(lambda: {'members': [], 'error': None})
    for ip, _nb, text in rows:
        t = text.strip()
        m = re.match(r'^S-1-[\d\-]+\s+-\s+(.+)$', t)
        if m:
            name = m.group(1).strip()
            if name not in out[ip]['members']:
                out[ip]['members'].append(name)
            continue
        if t.startswith('[-]') and 'local group' in t.lower():
            out[ip]['error'] = t[3:].strip()
    return {k: v for k, v in out.items()}


def parse_pwned(path):
    """Return set of IPs where a credential produced admin access ('Pwn3d!')."""
    pwned = set()
    for line in read_lines(path):
        m = NXC.match(line)
        if m and 'Pwn3d!' in line:
            pwned.add(m.group(1))
    return pwned


# --------------------------------------------------------------------------
# smb-security.txt (nmap smb-protocols / smb-security-mode / smb2-security-mode)
# --------------------------------------------------------------------------
def parse_smb_security(path):
    """Return {ip: {'dialects':[str], 'security_mode':{k:v}, 'smb2_signing':[str]}}."""
    out = {}
    ip = None
    section = None
    for raw in read_lines(path):
        line = raw.rstrip()
        m = NMAP_REPORT.match(line)
        if m:
            ip = m.group(2) or m.group(3)
            out.setdefault(ip, {'dialects': [], 'security_mode': {}, 'smb2_signing': []})
            section = None
            continue
        if ip is None or not line.startswith('|'):
            continue
        body = line[1:].lstrip('_')
        head = re.match(r'^\s*(smb-protocols|smb-security-mode|smb2-security-mode):\s*$', body)
        if head:
            section = head.group(1)
            continue
        text = body.strip()
        if not text:
            continue
        if section == 'smb-protocols':
            if text != 'dialects:' and not text.endswith(':'):
                out[ip]['dialects'].append(text)
        elif section == 'smb-security-mode':
            if ':' in text:
                k, v = text.split(':', 1)
                out[ip]['security_mode'][k.strip()] = v.strip()
        elif section == 'smb2-security-mode':
            if not text.endswith(':'):
                out[ip]['smb2_signing'].append(text)
    return out


# --------------------------------------------------------------------------
# nuclei JSONL
# --------------------------------------------------------------------------
def parse_nuclei(path):
    out = []
    if not os.path.exists(path):
        return out
    for line in open(path, encoding='utf-8', errors='replace'):
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = d.get('info', {})
        cls = info.get('classification') or {}
        port = d.get('port')
        if not port:
            m = re.search(r':(\d+)(?:/|$)', d.get('matched-at', '') or d.get('url', '') or '')
            port = m.group(1) if m else ''
        cves = cls.get('cve-id') or []
        out.append({
            'template_id': d.get('template-id', ''),
            'name': info.get('name', ''),
            'severity': (info.get('severity') or '').lower(),
            'description': (info.get('description') or '').strip(),
            'impact': (info.get('impact') or '').strip(),
            'remediation': (info.get('remediation') or '').strip(),
            'references': info.get('reference') or [],
            'tags': info.get('tags') or [],
            'cve': (cves[0].upper() if cves else ''),
            'cwe': ((cls.get('cwe-id') or [''])[0] or '').upper(),
            'cvss_vector': cls.get('cvss-metrics', '') or '',
            'cvss_score': cls.get('cvss-score'),
            'epss': cls.get('epss-score'),
            'host': d.get('ip') or d.get('host', ''),
            'raw_host': d.get('host', ''),
            'port': str(port),
            'url': d.get('url', ''),
            'matched_at': d.get('matched-at', ''),
            'extracted': d.get('extracted-results') or [],
            'timestamp': d.get('timestamp', ''),
            'type': d.get('type', ''),
            'response': d.get('response', '') or '',
            'request': d.get('request', '') or '',
        })
    return out


# --------------------------------------------------------------------------
# auth-status.txt credential-attempt outcomes
# --------------------------------------------------------------------------
# NetExec spells the lockout differently per protocol: SMB returns
# STATUS_ACCOUNT_LOCKED_OUT, LDAP returns a bare USER_ACCOUNT_LOCKED.
# Both are the same event and both must be counted.
STATUS_RE = re.compile(r'STATUS_[A-Z_]+|USER_ACCOUNT_LOCKED[A-Z_]*')
CRED_RE = re.compile(r'\[-\]\s+([^\\:]+)\\([^:]+):')


# Credential outcomes are recorded by every protocol NetExec speaks, not just
# SMB. A lockout returned over RDP or LDAP is the same lockout, so outcomes are
# read from all of them. Banner facts stay SMB-only, because the dialect,
# signing and domain-controller flags are read off the SMB negotiation.
NXC_ANY = re.compile(
    r'^(?:SMB|RDP|WINRM|LDAP|MSSQL|SSH|FTP|VNC|WMI)\s+(' + IP_RE +
    r')\s+(\d+)\s+(\S+)\s+(.*)$')


def parse_auth_outcomes(path):
    """Return {ip: {'netbios','statuses':set,'principals':set,'domain':str}}.

    Credential VALUES are never retained -- only the authority and username.
    """
    out = defaultdict(lambda: {'netbios': '', 'statuses': set(),
                               'principals': set(), 'domain': ''})
    for line in read_lines(path):
        m = NXC_ANY.match(line)
        if not m:
            continue
        ip, nb, rest = m.group(1), m.group(3), m.group(4)
        rec = out[ip]
        rec['netbios'] = rec['netbios'] or nb
        dm = re.search(r'\(domain:([^)]*)\)', rest)
        if dm:
            rec['domain'] = dm.group(1).strip()
        for st in STATUS_RE.findall(rest):
            rec['statuses'].add(st)
        cm = CRED_RE.search(rest)
        if cm:
            rec['principals'].add(f'{cm.group(1)}\\{cm.group(2)}')
    return dict(out)


def smb_reachable_hosts(path):
    """Set of IPs that produced any SMB line in auth-status.txt."""
    return {m.group(1) for m in
            (NXC.match(l) for l in read_lines(path)) if m}


# NetExec's anonymous sweep answers a different question from the credentialed
# one, and the two must not be conflated. Enumeration through a null session
# needs no credential, so a host that answers STATUS_ACCESS_DENIED has made a
# statement about its own configuration regardless of whether any credential
# worked anywhere in the estate. A transport failure has not: a NETBIOS timeout
# or a reset connection says nothing about the host's anonymous policy.
_NULL_OK = re.compile(r'\[\*\]\s*Enumerated shares')
_NULL_DENIED = re.compile(r'Error enumerating shares:\s*STATUS_ACCESS_DENIED')
_NULL_TRANSPORT = re.compile(
    r'Error enumerating shares:\s*(?:Error occurs while reading from remote'
    r'|STATUS_USER_SESSION_DELETED|The NETBIOS connection)', re.I)


def parse_null_session_outcomes(path):
    """Per-host verdict on anonymous SMB enumeration.

    Returns {ip: 'enumerated' | 'denied' | 'unreachable'}. A host appears only
    if the sweep reached a conclusion about it. 'enumerated' wins over
    'denied', which wins over 'unreachable', because NetExec may try more than
    once per host and the strongest observed outcome is the true one.
    """
    rank = {'unreachable': 0, 'denied': 1, 'enumerated': 2}
    out = {}
    try:
        fh = open(path, encoding='utf-8', errors='replace')
    except OSError:
        return out
    with fh:
        for line in fh:
            f = line.split()
            if len(f) < 2 or f[0] != 'SMB':
                continue
            ip = f[1]
            if _NULL_OK.search(line):
                verdict = 'enumerated'
            elif _NULL_DENIED.search(line):
                verdict = 'denied'
            elif _NULL_TRANSPORT.search(line):
                verdict = 'unreachable'
            else:
                continue
            if rank[verdict] > rank.get(out.get(ip, 'unreachable'), -1) \
                    or ip not in out:
                out[ip] = verdict
    return out
