#!/usr/bin/env python3
"""Adapt a current kameKi evidence directory to the layout the generator reads.

The generator was written against an older kameKi, which wrote one combined
NetExec log and one nmap vulners report. Current kameKi splits those across
per-protocol and per-check files, so the two do not line up. Rather than teach
every parser both layouts, this writes the handful of files the generator
opens, derived from the files the run actually produced.

    python3 adapt_kameki_schema.py SOURCE_RAW_DIR DEST_RAW_DIR [--secret FILE]

The destination is written from scratch: every text file is copied through a
redactor, so the adapted tree can be handed to a client alongside the report
without carrying the live credential the run used. --secret names a file whose
contents are the string to remove, which is where kameKi keeps the password.

Nothing is invented. Where the newer run holds no equivalent, the file is
written empty so the generator reads a genuine absence rather than crashing,
and the deliverable reports that absence as a gap.
"""
import collections
import os
import re
import sys

# Only these ports are recorded, because only these have a protocol whose
# handshake proves the port is open. A banner alone does not.
PROTO_PORT = {'ldap': 389, 'smb': 445, 'mssql': 1433, 'rdp': 3389, 'winrm': 5985}
PORT_SERVICE = {389: 'ldap', 445: 'microsoft-ds', 1433: 'ms-sql-s',
                3389: 'ms-wbt-server', 5985: 'wsman'}

NXC_LINE = re.compile(r'^[A-Z][A-Z0-9_.]*\s+\d{1,3}(?:\.\d{1,3}){3}\s+\d+\s')
# A NetExec host banner always carries (name:...). A [*] line without it is a
# progress message such as "[*] Enumerated shares", and reading those as
# banners puts strings like "Enumerated shares" into the OS inventory.
BANNER = re.compile(r'\[\*\]')
HAS_NAME = re.compile(r'\(name:')

NXC_SOURCES = ('auth-smb.txt', 'auth-ldap.txt', 'auth-mssql.txt', 'auth-rdp.txt',
               'auth-winrm.txt', 'shares.txt', 'local-admins.txt',
               'password-policy.txt', 'config-check.txt', 'domain-users.txt',
               'null-session.txt', 'endpoint-protection.txt', 'gpp-password.txt',
               'gpp-autologin.txt', 'laps.txt')


REDACTED = '[REDACTED:password]'
# Text we are willing to rewrite. Anything else is copied byte for byte, so a
# binary artefact is never silently corrupted by a search and replace.
TEXTY = ('.txt', '.csv', '.json', '.md', '.gnmap', '.xml', '.nmap', '.log')


def copy_redacted(src, dst, secrets):
    """Mirror src into dst, removing every secret from every text file."""
    import shutil
    n_files = n_hits = 0
    for root, _dirs, files in os.walk(src):
        rel = os.path.relpath(root, src)
        out = dst if rel == '.' else os.path.join(dst, rel)
        os.makedirs(out, exist_ok=True)
        for fn in files:
            sp, dp = os.path.join(root, fn), os.path.join(out, fn)
            n_files += 1
            if not fn.lower().endswith(TEXTY):
                shutil.copy2(sp, dp)
                continue
            text = read(sp)
            hits = sum(text.count(x) for x in secrets)
            for x in secrets:
                text = text.replace(x, REDACTED)
            if hits:
                n_hits += hits
            with open(dp, 'w', encoding='utf-8') as fh:
                fh.write(text)
    return n_files, n_hits


def read(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            return fh.read()
    except OSError:
        return ''


def build_auth_status(src, dst):
    """One combined NetExec log, the shape the old schema wrote."""
    paths = [os.path.join(src, n) for n in NXC_SOURCES]
    for sub in ('mods', 'ad'):
        d = os.path.join(src, sub)
        if os.path.isdir(d):
            paths += [os.path.join(d, f) for f in sorted(os.listdir(d))
                      if f.endswith('.txt')]
    rows, seen = [], set()
    for p in paths:
        for line in read(p).splitlines():
            if not NXC_LINE.match(line) or line in seen:
                continue
            # keep every outcome line, but only banners that are real banners
            if BANNER.search(line) and not HAS_NAME.search(line):
                continue
            seen.add(line)
            rows.append(line)
    with open(os.path.join(dst, 'auth-status.txt'), 'w', encoding='utf-8') as fh:
        # With no rows, "\n".join([]) + "\n" is a file one byte long holding a
        # newline. Everything that PARSES this file treats that as empty, but
        # the methodology sentence asks whether the file has a size, and one
        # byte is a size -- so every run with no credentials told the client
        # it had been produced by orchestrating netexec. Write nothing.
        fh.write("\n".join(rows) + "\n" if rows else "")
    return len(rows)


def _logon_user(line):
    """The account name a NetExec `[+]` line logged on as, '' for a null bind.

    NetExec writes the principal straight after the marker:

        [+] corp.example\\svc-scan:secret        credentialed success
        [+] corp.example\\svc-scan:secret (Pwn3d!)
        [+] corp.example\\:                      null session, no account
        [+] WORKGROUP\\guest:                    guest, named account

    The password half is already redacted by the time this runs, so only the
    part before the first ':' is read.

    `[+]` also prefixes module PROGRESS lines -- `[+] Enumerated users of local
    groups: Administrators`, `[+] Dumping password info for domain: ...` -- whose
    first token is an English word, so a principal is additionally required to
    carry a '\\' or a ':'. Without that, a module running against a host that
    never authenticated would register as a logon.
    """
    m = re.search(r'\[\+\]\s*(\S+)', line)
    if not m:
        return ''
    token = m.group(1)
    if '\\' not in token and ':' not in token:
        return ''                        # a progress message, not a principal
    principal = token.split(':', 1)[0]
    user = principal.rsplit('\\', 1)[-1] if '\\' in principal else principal
    return user.strip()


def build_auth_verdicts(dst):
    """Rebuild auth-ok/auth-fail from auth-status.txt when they came through
    empty.

    kameKi derives these from auth-smb.txt alone (kameki.sh:1295-1300):
    `[+]` field 2 is auth-ok, `[-]` field 2 is auth-fail-raw, and auth-fail is
    the difference. When NetExec dies on its own first-run setup -- a
    FileExistsError on ~/.nxc, which happened on the whole first wave of one
    engagement -- auth-smb.txt holds the traceback instead of outcomes, so all
    three files are written empty while the later per-protocol calls succeed
    normally. The generator reads auth-ok.txt for auth_ok (kameki_model.py:166),
    so the report then states 0 of N authenticated and classifies every host
    that DID authenticate as a failure.

    auth-status.txt is the union of the per-protocol logs and still carries
    those SMB outcomes, so the verdicts are recoverable. Only empty files are
    filled: a run whose auth-smb.txt worked keeps kameKi's own output verbatim.
    Verified to reproduce it exactly on two engagements -- corp-oct (2 hosts,
    unchanged) and a later run (0 hosts, unchanged).

    A `[+]` alone does NOT mean the credential worked. auth-status.txt is a
    WIDER union than the auth-smb.txt kameKi derives from: it also carries the
    anonymous null-session sweep, and NetExec prints a successful null bind as
    `[+] domain\\:` -- same marker, empty username. Counting those as
    credentialed logons reported 4 authenticated hosts on a the client run where
    every credentialed attempt returned STATUS_LOGON_FAILURE, and two of the
    four were domain controllers. A success therefore requires a non-empty
    username, which is what distinguishes `domain\\user:secret` from
    `domain\\:`.
    """
    status = os.path.join(dst, 'auth-status.txt')
    ok_p = os.path.join(dst, 'auth-ok.txt')
    if read(ok_p).strip():
        return None                      # kameKi recorded it; leave it alone
    ok, bad = set(), set()
    for line in read(status).splitlines():
        f = line.split()
        if len(f) < 3 or f[0] != 'SMB':
            continue                     # SMB only, as kameki.sh does
        if '[+]' in line:
            if _logon_user(line):
                ok.add(f[1])
        elif '[-]' in line:
            bad.add(f[1])
    if not ok:
        return None                      # nothing to recover, not a crash case
    for name, ips in (('auth-ok.txt', ok),
                      ('auth-fail-raw.txt', bad),
                      ('auth-fail.txt', bad - ok)):
        with open(os.path.join(dst, name), 'w', encoding='utf-8') as fh:
            for ip in sorted(ips, key=lambda s: [int(x) for x in s.split('.')]
                             if re.fullmatch(r'[\d.]+', s) else [0]):
                fh.write(ip + '\n')
    return len(ok), len(bad - ok)


def redact_file(path, secrets):
    if not secrets:
        return
    text = read(path)
    for x in secrets:
        text = text.replace(x, REDACTED)
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write(text)


def discovery_names(src):
    """PTR names and MAC vendors the discovery sweep recorded."""
    ptr, mac, cur = {}, {}, None
    for line in read(os.path.join(src, 'discovery.txt')).splitlines():
        m = re.match(r'^Nmap scan report for (\S+) \((\d{1,3}(?:\.\d{1,3}){3})\)', line)
        if m:
            ptr[m.group(2)] = m.group(1); cur = m.group(2); continue
        m = re.match(r'^Nmap scan report for (\d{1,3}(?:\.\d{1,3}){3})', line)
        if m:
            cur = m.group(1); continue
        m = re.match(r'^MAC Address: (\S+) \((.+?)\)', line)
        if m and cur:
            mac[cur] = (m.group(1), m.group(2))
    return ptr, mac


def nmap_ports(src):
    """Ports the service scan itself read, with any version string."""
    out, ip = collections.defaultdict(dict), None
    for line in read(os.path.join(src, 'services.txt')).splitlines():
        m = re.match(r'^Nmap scan report for (?:\S+ \()?(\d{1,3}(?:\.\d{1,3}){3})\)?$', line)
        if m:
            ip = m.group(1); continue
        m = re.match(r'^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$', line)
        if m and ip:
            out[ip][int(m.group(1))] = (m.group(3), (m.group(4) or '').strip())
    return out


def proven_ports(src):
    """Ports a completed TCP connect proved open, per kameKi's target lists."""
    out = collections.defaultdict(set)
    for name, port in PROTO_PORT.items():
        p = os.path.join(src, 'targets', name + '.txt')
        for h in read(p).splitlines():
            h = h.strip()
            if h:
                out[h].add(port)
    return out


def build_service_cves(src, dst):
    """The nmap -sV report the generator parses for the port inventory."""
    live = [l.strip() for l in read(os.path.join(src, 'live.txt')).splitlines() if l.strip()]
    ptr, mac = discovery_names(src)
    scanned, proven = nmap_ports(src), proven_ports(src)
    scan_found = sum(len(v) for v in scanned.values())

    head = ['# ' + '=' * 70,
            '# Port inventory, adapted from a current kameKi run.',
            '#']
    if scan_found == 0:
        head += ['# The nmap service scan returned NO open port on ANY host while',
                 '# reporting that every host was up and exiting cleanly. Direct TCP',
                 '# connects then completed on ports it had not reported. The scan was',
                 '# dropped in transit, so the inventory below is only what was proven',
                 '# on the wire.']
    else:
        head += ['# Union of the ports nmap read and the ports a completed TCP connect',
                 '# proved open.']
    head += ['#',
             '# It is a floor, not an inventory. No service version was obtained for a',
             '# handshake-proven port, so no version-based CVE is inferred from one.',
             "# Host names are the PTR records the client's own DNS returned.",
             '# ' + '=' * 70, '']

    body, nports, zero = [], 0, []
    for h in live:
        body.append(f'Nmap scan report for {ptr[h]} ({h})' if h in ptr
                    else f'Nmap scan report for {h}')
        body.append('Host is up.')
        ports = dict(scanned.get(h, {}))
        for p in sorted(proven.get(h, ())):
            ports.setdefault(p, (PORT_SERVICE.get(p, 'unknown'), ''))
        if not ports:
            body.append('Not shown: 5000 filtered tcp ports (no-response)')
            zero.append(h)
        else:
            body.append('PORT     STATE SERVICE       VERSION')
            for p in sorted(ports):
                svc, ver = ports[p]
                # ljust(9) is not enough for a five-digit port: "10001/tcp"
                # is exactly 9 characters, so the pad adds nothing and the
                # line comes out as "10001/tcpopen". The parser needs
                # whitespace between the port and the state, so every port
                # above 9999 was silently dropped from the service inventory
                # -- 8 of them on one estate, including 58002/tcp msrpc.
                # A single explicit space, then pad, so the separator can
                # never be eaten by a wide field.
                body.append(f'{p}/tcp'.ljust(8) + ' open  '
                            + svc.ljust(14) + ver)
                nports += 1
        if h in mac:
            body.append(f'MAC Address: {mac[h][0]} ({mac[h][1]})')
        body.append('')
    with open(os.path.join(dst, 'service-cves.txt'), 'w', encoding='utf-8') as fh:
        fh.write("\n".join(head + body) + "\n")
    return len(live), nports, len(zero), len(ptr)


def main():
    argv = sys.argv[1:]
    secrets = []
    if '--secret' in argv:
        i = argv.index('--secret')
        for line in read(argv[i + 1]).splitlines():
            line = line.strip()
            if len(line) >= 6:
                secrets.append(line)
        del argv[i:i + 2]
    if len(argv) != 2:
        sys.exit(__doc__)
    src, dst = argv
    if not os.path.isdir(src):
        sys.exit(f'source is not a directory: {src}')
    nf, nh = copy_redacted(src, dst, secrets)
    print(f'  copied            {nf} files, redacted {nh} secret occurrence(s)')
    rows = build_auth_status(src, dst)
    live, nports, zero, named = build_service_cves(src, dst)
    # Files the generator opens that a current run has no equivalent for. An
    # empty file is a truthful absence; a missing one is a crash.
    for name in ('service-cve-list.txt', 'smb-security.txt', 'web.gnmap',
                 'windows-cves.csv', 'nuclei.json'):
        p = os.path.join(dst, name)
        if not os.path.exists(p):
            open(p, 'w').close()
    redact_file(os.path.join(dst, 'auth-status.txt'), secrets)
    print(f'  auth-status.txt   {rows} NetExec lines')
    rec = build_auth_verdicts(dst)
    if rec:
        print(f'  auth-ok.txt       RECOVERED {rec[0]} authenticated host(s), '
              f'{rec[1]} failed -- auth-smb.txt was a NetExec crash log')
    print(f'  service-cves.txt  {live} hosts, {nports} ports, {zero} with none, '
          f'{named} named from DNS')


if __name__ == '__main__':
    main()
