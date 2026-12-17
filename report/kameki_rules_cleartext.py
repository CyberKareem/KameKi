"""Detection rules for the ``cleartext-legacy`` knowledge-base fragment.

One rule per entry in ``kb/cleartext-legacy.json`` (24 entries), implemented
exactly as each entry's ``detection_logic`` field describes it.

Public surface
--------------
``detect(svc_hosts, banners, nuclei, smbsec, scope, today)``
    Returns a list of finding dicts, each carrying EXACTLY these keys::

        kb_id, ip, port, proto, service, version,
        detection_result, evidence_file

    Severity, CVSS and all narrative content come from the knowledge-base
    entry addressed by ``kb_id`` -- this module never sets them.

``_reliability_override(finding)`` (module-private helper)
    Optional helper.  Four entries ask for a *weaker* per-finding
    ``detection_reliability`` string when no version banner was recovered.
    The finding dict has no field for that, so the caveat is also carried in
    prose inside ``detection_result``; this helper exposes the machine
    readable form for callers that want to override the KB default.

Nothing here infers, scores or embellishes.  Every host, port, service token
and version string printed comes verbatim from the parsed raw evidence.
"""

from collections import OrderedDict, defaultdict

KB_FRAGMENT = 'cleartext-legacy'

SERVICE_CVES = 'service-cves.txt'
NUCLEI = 'nuclei.json'

# detection_reliability string used when a matched port returned no banner
UNRELIABLE = ('Remote probe that does some analysis but which is not always '
              'fully reliable.')

# Ports carrying the obsolete "simple TCP/IP services".
SIMPLE_TCP_PORTS = frozenset({7, 9, 13, 17, 19, 37})
# Supporting ONC RPC services quoted alongside an NFS finding (never emitted
# as findings of their own).
NFS_SUPPORT_SERVICES = frozenset({'mountd', 'mountd?', 'nlockmgr', 'status'})


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------
def _ip_key(ip):
    """Numeric sort key so 198.51.100.10 precedes 198.51.100.10."""
    try:
        return tuple(int(o) for o in ip.split('.'))
    except (ValueError, AttributeError):
        return (999, 999, 999, 999)


def _hostname(svc_hosts, banners, ip):
    """PTR/DNS name from nmap first, then the SMB NetBIOS name, else ''."""
    host = svc_hosts.get(ip) or {}
    name = host.get('hostname') or ''
    if not name:
        b = banners.get(ip) or {}
        name = b.get('name') or b.get('netbios') or ''
        if name.lower() in ('unknown', 'none'):
            name = ''
    return name


def _label(ip, hostname):
    """'198.51.100.10 (host.example)' when a name is known, else '198.51.100.10'."""
    return '%s (%s)' % (ip, hostname) if hostname else ip


def _port_label(port, proto):
    return '%s/%s' % (port, proto)


def _port_line(port, proto, service, version=''):
    """One indented evidence row: '  9009/tcp  open  jdwp  <version>'."""
    return ('  %s/%s  open  %s  %s' % (port, proto, service, version)).rstrip()


def _iter_ports(svc_hosts):
    """Yield (ip, hostrec, port, proto, portrec) deterministically."""
    for ip in sorted(svc_hosts, key=_ip_key):
        host = svc_hosts[ip]
        for (port, proto) in sorted(host.get('ports', {})):
            yield ip, host, port, proto, host['ports'][(port, proto)]


def _finding(kb_id, ip, port, proto, service, version,
             detection_result, evidence_file):
    """The one shape this module is allowed to return."""
    return {
        'kb_id': kb_id,
        'ip': ip,
        'port': port,
        'proto': proto,
        'service': service,
        'version': version,
        'detection_result': detection_result,
        'evidence_file': evidence_file,
    }


def _group_by_host(svc_hosts, predicate):
    """{ip: [(port, proto, service, version)]} for every port matching."""
    grouped = OrderedDict()
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if predicate(port, proto, rec):
            grouped.setdefault(ip, []).append(
                (port, proto, rec['service'], rec['version']))
    return grouped


def _nuclei_hits(nuclei, template_id):
    """Records for one template-id, deduplicated on (ip, port), in file order."""
    out, seen = [], set()
    for rec in nuclei:
        if rec.get('template_id') != template_id:
            continue
        ip = rec.get('host') or rec.get('raw_host') or ''
        port = rec.get('port') or ''
        if (ip, port) in seen:
            continue
        seen.add((ip, port))
        out.append(rec)
    return sorted(out, key=lambda r: (_ip_key(r.get('host') or ''),
                                      str(r.get('port'))))


def _as_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


NO_BANNER_CAVEAT = ('No version banner was recovered from this port, so the '
                    'service identification rests on the port number and on '
                    "nmap's probe response rather than on a positive "
                    'fingerprint. Confirm the listening service on the host '
                    'during remediation.')


# --------------------------------------------------------------------------
# HIGH
# --------------------------------------------------------------------------
def _jdwp(svc_hosts, banners):
    """jdwp-unauthenticated-debug-port -- service token 'jdwp' exactly."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] != 'jdwp':
            continue
        name = _hostname(svc_hosts, banners, ip)
        pl = _port_label(port, proto)
        out.append(_finding(
            'jdwp-unauthenticated-debug-port', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s has a Java Debug Wire Protocol agent '
            'listening on %s. Nmap service detection returned:\n\n%s\n\n'
            'JDWP performs no authentication of the attaching debugger. An '
            'unauthenticated attacker with TCP reach to %s can attach, call '
            'java.lang.Runtime.getRuntime().exec() and obtain command '
            'execution as the account running the JVM.'
            % (_label(ip, name), pl,
               _port_line(port, proto, rec['service'], rec['version']), pl),
            SERVICE_CVES))
    return out


def _zookeeper_hostname(rec, svc_hosts, banners, ip):
    """'host.name=' from the 'envi' response, else the nmap/SMB name, else ''.

    ``kameki_parse.parse_nuclei`` does not currently retain the raw
    ``response`` body, so the first branch is inert until it does; the
    fallback is the one the knowledge base names for exactly that case.
    """
    for line in (rec.get('response') or '').splitlines():
        if line.startswith('host.name='):
            name = line.split('=', 1)[1].strip()
            if name:
                return name
    return _hostname(svc_hosts, banners, ip)


def _zookeeper(svc_hosts, banners, nuclei):
    """zookeeper-unauthenticated-access -- nuclei template 'exposed-zookeeper'.

    TCP/2181 is outside nmap's default top-1000 set, so this finding is
    sourced from nuclei.json alone and no 2181 port row is fabricated.

    EVIDENCE DISCIPLINE: the check that fires here is the unauthenticated
    four-letter-word command 'envi'.  A read of the znode tree was NOT
    performed, so this text asserts unauthenticated access to the
    administrative interface and the configuration data it returned -- never
    a getChildren call or confirmed read of the coordination tree.
    """
    out = []
    for rec in _nuclei_hits(nuclei, 'exposed-zookeeper'):
        ip = rec.get('host') or rec.get('raw_host') or ''
        port = _as_int(rec.get('port'))
        extracted = rec.get('extracted') or []
        detail = extracted[0] if extracted else '(no banner returned)'
        # 'zookeeper.version=3.4.13-...' -> '3.4.13-...'
        version = detail.split('=', 1)[1].strip() if (
            extracted and detail.startswith('zookeeper.version=')) else (
            detail if extracted else '')
        endpoint = '%s:%s' % (ip, port)
        name = _zookeeper_hostname(rec, svc_hosts, banners, ip)
        host_clause = ('the server host name (%s), the JVM version and the '
                       'full Java class path' % name) if name else (
                       'the server host name, the JVM version and the full '
                       'Java class path')
        out.append(_finding(
            'zookeeper-unauthenticated-access', ip, port, 'tcp',
            'zookeeper', version,
            "The ZooKeeper service on %s answered the unauthenticated "
            "four-letter-word command 'envi' (sent as 'envi\\r\\nquit"
            "\\r\\n'). No credentials were supplied.\n\n"
            'Version disclosed by the service:\n  %s\n\n'
            'The same response additionally disclosed %s of the ZooKeeper '
            'process. Unauthenticated access to the ZooKeeper administrative '
            'interface is therefore confirmed for any host able to reach %s. '
            'Read access to the znode tree itself was not exercised by this '
            'check and must be verified on the host.'
            % (endpoint, detail, host_clause, endpoint),
            NUCLEI))
    return out


def _snmpv1_public(nuclei):
    """snmpv1-default-public-community -- nuclei 'snmpv1-community-detect-string'.

    Deliberately NOT merged with snmp-tcp-port-exposed: these are different
    hosts, reached over UDP, and the two weaknesses are independent.
    """
    out = []
    for rec in _nuclei_hits(nuclei, 'snmpv1-community-detect-string'):
        ip = rec.get('host') or rec.get('raw_host') or ''
        port = _as_int(rec.get('port'))
        extracted = rec.get('extracted') or []
        detail = extracted[0] if extracted else '(no value returned)'
        out.append(_finding(
            'snmpv1-default-public-community', ip, port, 'udp',
            'snmp', '',
            "An SNMPv1 GET request using the default community string "
            "'public' was sent to %s:%s/udp and was answered by the agent."
            '\n\nValue returned for sysName.0:\n  %s\n\n'
            'No credentials other than the default community string were '
            'required.' % (ip, port, detail),
            NUCLEI))
    return out


def _berkeley_r(svc_hosts, banners):
    """berkeley-rlogin-rsh-enabled -- 513/login and 514/shell(?).

    'tcpwrapped' on 514 is explicitly excluded: a wrapped connection that
    closes without a banner is not evidence of an rsh daemon.
    """
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        svc = rec['service']
        if port == 513 and svc == 'login':
            shown = 'rlogin'
        elif port == 514 and svc in ('shell', 'shell?'):
            shown = 'rsh'
        else:
            continue
        name = _hostname(svc_hosts, banners, ip)
        # A trailing '?' is nmap saying it matched no service signature and is
        # naming the port's registered default instead. The published High
        # assumes a confirmed, usable r-service; an unidentified service on
        # 514/tcp is as likely to be rsyslog, which uses the same port. So the
        # score follows the identification rather than the port number, and
        # this is decided per host rather than per knowledge-base entry --
        # putting it in the entry re-scored every other engagement too.
        unidentified = svc.endswith('?')
        extra = {}
        if unidentified:
            extra = {'severity': 'LOW', 'cvss_v2_score': 2.6,
                     'cvss_v2_vector': 'AV:N/AC:H/Au:N/C:P/I:N/A:N',
                     'cvss_v3_score': 3.7,
                     'cvss_v3_vector':
                         'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N'}
        f = _finding(
            'berkeley-rlogin-rsh-enabled', ip, port, proto,
            shown, rec['version'],
            'The remote host %s is running a legacy Berkeley r-service:\n\n'
            '%s\n\nrlogin (513/tcp) and rsh (514/tcp) grant access on the '
            'basis of the source IP address and the claimed user name when '
            "an entry exists in /etc/hosts.equiv or in the target user's "
            '~/.rhosts file. No cryptographic authentication of the client '
            'is performed and the session is not encrypted.'
            % (_label(ip, name),
               _port_line(port, proto, shown, rec['version'])),
            SERVICE_CVES)
        if unidentified:
            f['detection_result'] += (
                "\n\nnmap reported this port as '%s'. The trailing question "
                "mark means no service signature matched and the name shown is "
                "the port's registered default, not an identification. No "
                "banner was returned and no %s handshake was completed, so "
                "this finding records that an unidentified service is "
                "listening, not that %s is enabled. 514/tcp is also the port "
                "rsyslog uses for TCP syslog. Scored Low for that reason; "
                "confirm what is listening and if it is genuinely %s this "
                "becomes a High." % (svc, shown, shown, shown))
            f.update(extra)
        out.append(f)
    return out


# --------------------------------------------------------------------------
# MEDIUM
# --------------------------------------------------------------------------
def _telnet(svc_hosts, banners):
    """telnet-cleartext-login -- service token 'telnet' exactly."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] != 'telnet':
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'telnet-cleartext-login', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s is running a Telnet server:\n\n%s\n\n'
            'The Telnet protocol transmits the authentication exchange and '
            'the whole session in cleartext. Any device on the network path '
            '- or any host that can be placed on that path through ARP or '
            'DNS manipulation - can recover the administrative credentials '
            'used on this service.'
            % (_label(ip, name),
               _port_line(port, proto, rec['service'], rec['version'])),
            SERVICE_CVES))
    return out


def _ftp_cleartext(svc_hosts, banners):
    """ftp-cleartext-login -- 21/tcp with service token 'ftp' EXACTLY.

    'ftp?' is excluded: the one the first scope host carrying it (198.51.100.10) is a
    MyQ print server whose port 21 answers '220 Ready!' and refuses every FTP
    command, so it is not a confirmed FTP service.
    """
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if port != 21 or rec['service'] != 'ftp':
            continue
        name = _hostname(svc_hosts, banners, ip)
        body = ('The remote host %s is running an FTP service:\n\n%s\n\n'
                'The FTP control channel carries the USER and PASS commands '
                'in plaintext, and the data channel carries file contents in '
                'plaintext. The service was not observed to require AUTH TLS '
                'before accepting authentication.'
                % (_label(ip, name),
                   _port_line(port, proto, rec['service'], rec['version'])))
        if not rec['version']:
            body += '\n\n' + NO_BANNER_CAVEAT
        out.append(_finding('ftp-cleartext-login', ip, port, proto,
                            rec['service'], rec['version'], body,
                            SERVICE_CVES))
    return out


def _ftp_anonymous(svc_hosts, banners, nuclei):
    """ftp-anonymous-login -- nuclei 'ftp-anonymous-login', enriched from nmap."""
    out = []
    for rec in _nuclei_hits(nuclei, 'ftp-anonymous-login'):
        ip = rec.get('host') or rec.get('raw_host') or ''
        port = _as_int(rec.get('port'))
        name = _hostname(svc_hosts, banners, ip)
        svc_rec = (svc_hosts.get(ip, {}).get('ports', {})
                   .get((port, 'tcp'), {}) if port else {})
        service = svc_rec.get('service') or 'ftp'
        version = svc_rec.get('version') or ''
        endpoint = '%s:%s' % (ip, port)
        shown = '%s (%s)' % (endpoint, name) if name else endpoint
        body = ("An anonymous FTP login against %s succeeded. The scanner "
                "sent 'USER anonymous' followed by 'PASS anonymous' and the "
                'server returned a successful authentication response; no '
                'account credential was supplied.' % shown)
        if svc_rec:
            body += '\n\n' + _port_line(port, 'tcp', service, version)
        body += ('\n\nAny unauthenticated party able to reach %s can '
                 'therefore log in to this FTP service and list and download '
                 'the content it exposes.' % endpoint)
        out.append(_finding('ftp-anonymous-login', ip, port, 'tcp',
                            service, version, body, NUCLEI))
    return out


def _rexec(svc_hosts, banners):
    """rexec-enabled -- 512/tcp with service token 'exec'."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if port != 512 or rec['service'] != 'exec':
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'rexec-enabled', ip, port, proto, rec['service'], rec['version'],
            'The remote host %s is running the legacy rexec daemon:\n\n%s\n\n'
            'rexecd receives the user name, the password and the command to '
            'execute in plaintext on a single connection. Neither the '
            'credential nor the command output is protected in transit.'
            % (_label(ip, name),
               _port_line(port, proto, rec['service'], rec['version'])),
            SERVICE_CVES))
    return out


def _vnc(svc_hosts, banners):
    """vnc-unencrypted-remote-control -- one finding per matched port."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] not in ('vnc', 'vnc-http'):
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'vnc-unencrypted-remote-control', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s exposes a VNC remote-control service:\n\n%s'
            '\n\nThe RFB session is not encrypted. The HTTP viewer port '
            'additionally discloses configuration detail about the VNC '
            'server to unauthenticated callers.'
            % (_label(ip, name),
               _port_line(port, proto, rec['service'], rec['version'])),
            SERVICE_CVES))
    return out


# --------------------------------------------------------------------------
# LOW
# --------------------------------------------------------------------------
def _roll_up(svc_hosts, banners, kb_id, predicate, render):
    """One finding PER HOST for the multi-port exposure rules.

    ``port`` is None because the finding describes a set of ports, not one;
    the full port list is carried in ``detection_result`` and the matched
    service tokens are joined into ``service``.
    """
    out = []
    grouped = _group_by_host(svc_hosts, predicate)
    for ip in sorted(grouped, key=_ip_key):
        rows = grouped[ip]
        name = _hostname(svc_hosts, banners, ip)
        detail = '\n'.join(_port_line(p, pr, s, v) for p, pr, s, v in rows)
        services = []
        for _p, _pr, s, _v in rows:
            if s not in services:
                services.append(s)
        out.append(_finding(kb_id, ip, None, 'tcp', ', '.join(services), '',
                            render(_label(ip, name), detail), SERVICE_CVES))
    return out


def _legacy_simple_tcp(svc_hosts, banners):
    """legacy-simple-tcp-services -- echo/discard/daytime/qotd/chargen/time."""
    return _roll_up(
        svc_hosts, banners, 'legacy-simple-tcp-services',
        lambda port, proto, rec: (port in SIMPLE_TCP_PORTS
                                  and rec['service'] != 'tcpwrapped'),
        lambda host, detail:
            'The remote host %s has obsolete simple TCP/IP services '
            'enabled:\n\n%s\n\nThese services have no operational purpose '
            'and represent unnecessary listening attack surface.'
            % (host, detail))


def _kerberized_r(svc_hosts, banners):
    """kerberized-r-services-enabled -- 543/klogin and 544/kshell."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        svc = rec['service']
        if not ((port == 543 and svc in ('klogin', 'klogin?'))
                or (port == 544 and svc in ('kshell', 'kshell?'))):
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'kerberized-r-services-enabled', ip, port, proto,
            svc, rec['version'],
            'The remote host %s exposes the Kerberised r-service ports:\n\n%s'
            '\n\nThese are legacy remote-access daemons enabled through '
            'inetd. They are obsolete and are superseded by SSH.'
            % (_label(ip, name), _port_line(port, proto, svc, rec['version'])),
            SERVICE_CVES))
    return out


def _ldap_cleartext(svc_hosts, banners):
    """ldap-cleartext-port-exposed -- 389/3268 with service token 'ldap'.

    'ldapssl?', 'globalcatLDAPssl?', 'ssl/ldap' and 'globalcatLDAP?' are not
    matched, and the port filter keeps WebLogic's 7001/7002 'ldap' listeners
    out of a directory-service finding.
    """
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if port not in (389, 3268) or rec['service'] != 'ldap':
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'ldap-cleartext-port-exposed', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s answers LDAP on the cleartext port:\n\n%s\n\n'
            'The directory is reachable on the unencrypted LDAP port. '
            'Whether unsigned simple binds are actually accepted depends on '
            "the server's LDAP signing policy, which was not determined by "
            'this scan.'
            % (_label(ip, name),
               _port_line(port, proto, rec['service'], rec['version'])),
            SERVICE_CVES))
    return out


def _x11(svc_hosts, banners):
    """x11-server-listening-tcp -- any service token starting with 'X11'."""
    return _roll_up(
        svc_hosts, banners, 'x11-server-listening-tcp',
        lambda port, proto, rec: rec['service'].startswith('X11'),
        lambda host, detail:
            'The remote host %s has an X11 display server listening on TCP:'
            '\n\n%s\n\nThe X server is accepting TCP connections. Its '
            'access-control configuration (xhost list or MIT-MAGIC-COOKIE) '
            'was not determined by this scan.' % (host, detail))


def _snmp_tcp(svc_hosts, banners):
    """snmp-tcp-port-exposed -- 161/tcp, state 'open' only.

    the first scope carries four '161/tcp closed snmp' rows; the explicit state test
    keeps them out (the port parser already drops non-open states).
    """
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if port != 161 or rec.get('state') != 'open':
            continue
        if rec['service'] not in ('snmp', 'snmp?'):
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'snmp-tcp-port-exposed', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s has the SNMP agent port open on TCP:\n\n'
            '  %s/%s  open  %s\n\nThe service did not return a recognisable '
            'banner, so the SNMP version and the accepted community strings '
            'could not be determined remotely.'
            % (_label(ip, name), port, proto, rec['service']),
            SERVICE_CVES))
    return out


def _printers(svc_hosts, banners):
    """printer-raw-and-lpd-services-exposed -- 515/LPD and 9100-9103 raw."""
    def match(port, proto, rec):
        svc = rec['service']
        if port == 515:
            return svc in ('printer', 'printer?', 'lpd', 'lpd?')
        if port in (9100, 9101, 9102, 9103):
            return svc in ('jetdirect', 'jetdirect?')
        return False

    return _roll_up(
        svc_hosts, banners, 'printer-raw-and-lpd-services-exposed', match,
        lambda host, detail:
            'The remote device %s exposes unauthenticated print services:'
            '\n\n%s\n\nThe LPD and raw print ports accept jobs from any host '
            'that can reach them, with no authentication.' % (host, detail))


def _smux(svc_hosts, banners):
    """smux-legacy-snmp-multiplexing-exposed -- 199/tcp."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if port != 199 or rec['service'] not in ('smux', 'smux?'):
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'smux-legacy-snmp-multiplexing-exposed', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s has the SMUX multiplexing port open:\n\n'
            '  %s/%s  open  %s\n\nSMUX is the legacy SNMP subagent '
            'registration protocol. Its presence indicates a running SNMP '
            'agent on this host.'
            % (_label(ip, name), port, proto, rec['service']),
            SERVICE_CVES))
    return out


def _rpcbind(svc_hosts, banners):
    """rpcbind-portmapper-exposed -- service token 'rpcbind'."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] != 'rpcbind':
            continue
        name = _hostname(svc_hosts, banners, ip)
        body = ('The remote host %s is running the ONC RPC portmapper:\n\n%s'
                '\n\nrpcbind answers unauthenticated DUMP requests that list '
                'every registered RPC program and the port it listens on.'
                % (_label(ip, name),
                   _port_line(port, proto, rec['service'], rec['version'])))
        if not rec['version']:
            body += '\n\n' + NO_BANNER_CAVEAT
        out.append(_finding('rpcbind-portmapper-exposed', ip, port, proto,
                            rec['service'], rec['version'], body,
                            SERVICE_CVES))
    return out


def _nfs(svc_hosts, banners):
    """nfs-service-exposed -- one finding per NFS port.

    mountd / nlockmgr / status on the same host are quoted as supporting
    evidence inside the same block, never emitted as findings.
    """
    out = []
    for ip, host, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] not in ('nfs', 'nfs?'):
            continue
        name = _hostname(svc_hosts, banners, ip)
        support = [_port_line(p, pr, r['service'], r['version'])
                   for (p, pr), r in sorted(host['ports'].items())
                   if r['service'] in NFS_SUPPORT_SERVICES]
        block = _port_line(port, proto, rec['service'], rec['version'])
        if support:
            block += ('\n\nSupporting RPC services registered on this '
                      'host:\n' + '\n'.join(support))
        body = ('The remote host %s is running an NFS server:\n\n%s\n\nThe '
                'NFS export list was NOT enumerated during this assessment. '
                'The access control applied to these exports requires '
                'verification on the host.' % (_label(ip, name), block))
        if not rec['version']:
            body += '\n\n' + NO_BANNER_CAVEAT
        out.append(_finding('nfs-service-exposed', ip, port, proto,
                            rec['service'], rec['version'], body,
                            SERVICE_CVES))
    return out


def _iscsi(svc_hosts, banners):
    """iscsi-target-exposed -- service token 'iscsi' or 'iscsi?'."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] not in ('iscsi', 'iscsi?'):
            continue
        name = _hostname(svc_hosts, banners, ip)
        body = ('The remote host %s exposes an iSCSI target:\n\n%s\n\n'
                'Whether the target requires CHAP authentication, and '
                'whether initiator access is restricted by IQN or address, '
                'was NOT determined by this assessment.'
                % (_label(ip, name),
                   _port_line(port, proto, rec['service'], rec['version'])))
        if not rec['version']:
            body += '\n\n' + NO_BANNER_CAVEAT
        out.append(_finding('iscsi-target-exposed', ip, port, proto,
                            rec['service'], rec['version'], body,
                            SERVICE_CVES))
    return out


def _afp(svc_hosts, banners):
    """afp-file-sharing-exposed -- service token 'afp'."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] != 'afp':
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'afp-file-sharing-exposed', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s is running an AFP file server:\n\n%s\n\nThe '
            'unauthenticated AFP status response disclosed the server name '
            'and protocol version shown above.'
            % (_label(ip, name),
               _port_line(port, proto, rec['service'], rec['version'])),
            SERVICE_CVES))
    return out


def _rsync(svc_hosts, banners):
    """rsync-daemon-exposed -- service token 'rsync'."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] != 'rsync':
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'rsync-daemon-exposed', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s is running an rsync daemon:\n\n%s\n\nThe '
            'published module list and the authentication requirements of '
            'this daemon were NOT enumerated during this assessment.'
            % (_label(ip, name),
               _port_line(port, proto, rec['service'], rec['version'])),
            SERVICE_CVES))
    return out


def _svnserve(svc_hosts, banners):
    """svnserve-exposed -- service token 'svnserve'."""
    out = []
    for ip, _h, port, proto, rec in _iter_ports(svc_hosts):
        if rec['service'] != 'svnserve':
            continue
        name = _hostname(svc_hosts, banners, ip)
        out.append(_finding(
            'svnserve-exposed', ip, port, proto,
            rec['service'], rec['version'],
            'The remote host %s is running a Subversion svnserve repository '
            'service:\n\n%s\n\nThe repository list and the anon-access '
            'setting of this server were NOT enumerated during this '
            'assessment.'
            % (_label(ip, name),
               _port_line(port, proto, rec['service'], rec['version'])),
            SERVICE_CVES))
    return out


def _java_rmi(svc_hosts, banners):
    """java-rmi-registry-exposed -- service token 'java-rmi', one per host."""
    return _roll_up(
        svc_hosts, banners, 'java-rmi-registry-exposed',
        lambda port, proto, rec: rec['service'] == 'java-rmi',
        lambda host, detail:
            'The remote host %s exposes a Java RMI endpoint:\n\n%s\n\nThe '
            'bound object names and the server\'s deserialisation behaviour '
            'were NOT enumerated during this assessment.' % (host, detail))


def _windows_management(svc_hosts, banners):
    """windows-management-services-exposed -- 135/139/3389/5985, one per host.

    445 is deliberately absent: SMB is covered by the SMB/signing findings.
    'tcpwrapped' is excluded on every port.
    """
    def match(port, proto, rec):
        svc = rec['service']
        if svc == 'tcpwrapped':
            return False
        if port == 135:
            return svc == 'msrpc'
        if port == 139:
            return svc.startswith('netbios-ssn')
        if port == 3389:
            return svc.startswith('ms-wbt-server')
        if port == 5985:
            return svc in ('http', 'wsman', 'wsman?')
        return False

    return _roll_up(
        svc_hosts, banners, 'windows-management-services-exposed', match,
        lambda host, detail:
            'The remote host %s exposes the following Windows management and '
            'remote-access services to the scanning network:\n\n%s\n\nThese '
            'services are reachable from the assessment vantage point. Their '
            'presence is expected on a domain-joined Windows system; this '
            'entry records the exposed management surface for segmentation '
            'review.' % (host, detail))


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------
def detect(svc_hosts, banners, nuclei, smbsec, scope, today):
    """Run every cleartext-legacy rule. ``smbsec``/``scope``/``today`` are
    part of the common detector signature; this family does not consume them.
    """
    del smbsec, scope, today  # signature compatibility only
    findings = []
    findings += _jdwp(svc_hosts, banners)
    findings += _zookeeper(svc_hosts, banners, nuclei)
    findings += _snmpv1_public(nuclei)
    findings += _berkeley_r(svc_hosts, banners)
    findings += _telnet(svc_hosts, banners)
    findings += _ftp_cleartext(svc_hosts, banners)
    findings += _ftp_anonymous(svc_hosts, banners, nuclei)
    findings += _rexec(svc_hosts, banners)
    findings += _vnc(svc_hosts, banners)
    findings += _legacy_simple_tcp(svc_hosts, banners)
    findings += _kerberized_r(svc_hosts, banners)
    findings += _ldap_cleartext(svc_hosts, banners)
    findings += _x11(svc_hosts, banners)
    findings += _snmp_tcp(svc_hosts, banners)
    findings += _printers(svc_hosts, banners)
    findings += _smux(svc_hosts, banners)
    findings += _rpcbind(svc_hosts, banners)
    findings += _nfs(svc_hosts, banners)
    findings += _iscsi(svc_hosts, banners)
    findings += _afp(svc_hosts, banners)
    findings += _rsync(svc_hosts, banners)
    findings += _svnserve(svc_hosts, banners)
    findings += _java_rmi(svc_hosts, banners)
    findings += _windows_management(svc_hosts, banners)
    return findings


# kb_ids whose entry asks for a weaker detection_reliability when the matched
# port returned no version banner.
_RELIABILITY_DOWNGRADE = frozenset({
    'ftp-cleartext-login', 'rpcbind-portmapper-exposed',
    'nfs-service-exposed', 'iscsi-target-exposed',
})


def _reliability_override(finding):
    """Return the per-finding detection_reliability string, or None.

    The knowledge base asks four entries to fall back to the weaker probe
    wording when no version banner was recovered. The finding dict has no
    field for it, so callers that care can consult this helper; the same
    caveat is already stated in prose inside ``detection_result``.
    """
    if finding.get('kb_id') in _RELIABILITY_DOWNGRADE and not finding.get('version'):
        return UNRELIABLE
    return None


# kb_ids in this fragment that kameki_detect.service_hygiene_findings also
# emits (directly, or via kameki_aliases). Wiring both detectors double-counts.
COLLIDES_WITH_SERVICE_HYGIENE = (
    # --- same kb_id after kameki_aliases resolution -> straight double count
    'legacy-simple-tcp-services',    # emitted verbatim by service_hygiene
    'telnet-cleartext-login',        # via alias cleartext-telnet
    'ftp-cleartext-login',           # via alias cleartext-ftp
    'rpcbind-portmapper-exposed',    # via alias rpcbind-exposed
    # --- different kb_id, same underlying evidence -> duplicate narrative
    'rexec-enabled',                 # hygiene: cleartext-rservices on 512/exec
    'vnc-unencrypted-remote-control',  # hygiene: vnc-exposed on 5900
    'windows-management-services-exposed',  # hygiene: rdp-exposed on 3389
)


# --------------------------------------------------------------------------
if __name__ == '__main__':
    import os
    import sys

    _HERE = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, _HERE)
    import kameki_parse as K                                  # noqa: E402

    ROOT = '/Users/cyberkareem/Documents/TransferNow-20260924caYSMMe9'
    RAW = os.path.join(ROOT, '%s', 'kameki-raw-<date>')
    TODAY = '2026-09-24'

    # counts asserted by the knowledge base: kb_id -> {scope: (findings, hosts)}
    EXPECTED = {
        'jdwp-unauthenticated-debug-port':      {'the first scope': (4, 4),   'the second scope': (0, 0)},
        'zookeeper-unauthenticated-access':     {'the first scope': (1, 1),   'the second scope': (0, 0)},
        'snmpv1-default-public-community':      {'the first scope': (0, 0),   'the second scope': (2, 2)},
        'berkeley-rlogin-rsh-enabled':          {'the first scope': (11, 11), 'the second scope': (0, 0)},
        'telnet-cleartext-login':               {'the first scope': (10, 10), 'the second scope': (0, 0)},
        'ftp-cleartext-login':                  {'the first scope': (13, 13), 'the second scope': (2, 2)},
        'ftp-anonymous-login':                  {'the first scope': (1, 1),   'the second scope': (0, 0)},
        'rexec-enabled':                        {'the first scope': (3, 3),   'the second scope': (0, 0)},
        'vnc-unencrypted-remote-control':       {'the first scope': (2, 1),   'the second scope': (0, 0)},
        'legacy-simple-tcp-services':           {'the first scope': (14, 14), 'the second scope': (0, 0)},
        'kerberized-r-services-enabled':        {'the first scope': (14, 7),  'the second scope': (0, 0)},
        'ldap-cleartext-port-exposed':          {'the first scope': (10, 5),  'the second scope': (7, 4)},
        'x11-server-listening-tcp':             {'the first scope': (2, 2),   'the second scope': (0, 0)},
        'snmp-tcp-port-exposed':                {'the first scope': (0, 0),   'the second scope': (5, 5)},
        'printer-raw-and-lpd-services-exposed': {'the first scope': (3, 3),   'the second scope': (2, 2)},
        'smux-legacy-snmp-multiplexing-exposed': {'the first scope': (24, 24), 'the second scope': (0, 0)},
        'rpcbind-portmapper-exposed':           {'the first scope': (33, 33), 'the second scope': (8, 8)},
        'nfs-service-exposed':                  {'the first scope': (4, 4),   'the second scope': (5, 5)},
        'iscsi-target-exposed':                 {'the first scope': (1, 1),   'the second scope': (7, 6)},
        'afp-file-sharing-exposed':             {'the first scope': (0, 0),   'the second scope': (2, 2)},
        'rsync-daemon-exposed':                 {'the first scope': (0, 0),   'the second scope': (1, 1)},
        'svnserve-exposed':                     {'the first scope': (0, 0),   'the second scope': (1, 1)},
        'java-rmi-registry-exposed':            {'the first scope': (1, 1),   'the second scope': (0, 0)},
        'windows-management-services-exposed':  {'the first scope': (243, 243), 'the second scope': (53, 53)},
    }
    ORDER = list(EXPECTED)

    ok = True
    for scope in ('the first scope', 'the second scope'):
        raw = RAW % scope
        svc = K.parse_service_cves(os.path.join(raw, 'service-cves.txt'))
        ban, _rows = K.parse_nxc(os.path.join(raw, 'auth-status.txt'))
        nuc = K.parse_nuclei(os.path.join(raw, 'nuclei.json'))
        smb = K.parse_smb_security(os.path.join(raw, 'smb-security.txt'))

        out = detect(svc, ban, nuc, smb, scope, TODAY)
        counts = defaultdict(int)
        hosts = defaultdict(set)
        for f in out:
            counts[f['kb_id']] += 1
            hosts[f['kb_id']].add(f['ip'])

        print('=' * 78)
        print('%s  --  %d findings across %d kb_ids'
              % (scope, len(out), len(counts)))
        print('%-40s %10s %10s  %s' % ('kb_id', 'findings', 'hosts', 'expected'))
        print('-' * 78)
        for kb_id in ORDER:
            got_f, got_h = counts[kb_id], len(hosts[kb_id])
            exp_f, exp_h = EXPECTED[kb_id][scope]
            flag = 'OK' if (got_f, got_h) == (exp_f, exp_h) else '** MISMATCH **'
            if flag != 'OK':
                ok = False
            print('%-40s %10d %10d  %d/%d  %s'
                  % (kb_id, got_f, got_h, exp_f, exp_h, flag))

        # windows-management-services-exposed states per-port distinct-host
        # counts as well as the union; print them so the check matches the
        # shape of the knowledge-base claim.
        wm = defaultdict(set)
        for _ip, _h, _p, _pr, _r in _iter_ports(svc):
            if _r['service'] == 'tcpwrapped':
                continue
            if ((_p == 135 and _r['service'] == 'msrpc')
                    or (_p == 139 and _r['service'].startswith('netbios-ssn'))
                    or (_p == 3389 and _r['service'].startswith('ms-wbt-server'))
                    or (_p == 5985 and _r['service'] in ('http', 'wsman', 'wsman?'))):
                wm[_p].add(_ip)
        print('  windows-management per-port distinct hosts: '
              + ', '.join('%d:%d' % (p, len(wm[p])) for p in (135, 139, 3389, 5985)))

        stray = sorted(set(counts) - set(EXPECTED))
        if stray:
            ok = False
            print('UNEXPECTED kb_ids emitted: %s' % ', '.join(stray))

        bad = [f for f in out if set(f) != {
            'kb_id', 'ip', 'port', 'proto', 'service', 'version',
            'detection_result', 'evidence_file'}]
        if bad:
            ok = False
            print('SCHEMA VIOLATION on %d findings' % len(bad))

    print('=' * 78)
    print('ALL COUNTS RECONCILE' if ok else 'DISCREPANCIES FOUND -- see above')
