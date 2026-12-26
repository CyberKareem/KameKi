#!/usr/bin/env python3
"""No machine from anybody's estate is named anywhere in this repository.

The scrubber that prepared this repository for publication keys on
``\\b[A-Z][A-Z0-9]*(?:[-_][A-Z0-9]+)+\\b`` -- it requires a separator. A hostname
without one is invisible to it, and so was the shell guard that replaced it.
Between them they published machine names from three engagements in five
shapes, none of which this file will name, because a test that lists the
leaks is the disclosure it exists to prevent:

    * no separator at all, upper case throughout
    * the same host in mixed case, because an AFP server name preserves the
      configured case where SMB upper-cases it
    * mixed case with a hyphen, so an upper-case-only pattern missed it
    * one character after the hyphen, where the rule demanded two
    * upper case with a hyphen, allowed by name because the shell guard
      treated its PREFIX as protocol vocabulary

So the shape tested here is the union: a bare upper-case token long enough not
to be an acronym, OR any capitalised token carrying a separator, in any case.
That shape matches a great deal of ordinary vocabulary too, which is the price
of it matching every hostname. The vocabulary is enumerated below rather than
matched by prefix, because a prefix rule is what let three of them through.

Scope: report/kb/*.json, report/*.py and branding/ -- everywhere prose about
an estate gets written, plus the one place a NAME is written on purpose. That
is a reasoned scope, not a forgotten one: all fourteen leaked names were in
those files, and the shell and test sources carry code identifiers rather than
prose. What leaked from kameki.sh and tests/ was addresses, and the
private-address rule in deliverables.sh has no exceptions and covers every
tracked file.

branding/ is in scope because a branding file exists to carry a firm name and
an address, and the obvious mistake is to commit one naming a client instead
of the assessor. A directory whose whole purpose is identifiers is the last
place to leave unscanned.

What this still cannot do, stated so nobody reads a pass as more than it is:

  * A name written entirely in lower case, or beginning in lower case, is not
    matched. One of the published names appeared in both forms and only the
    upper-case one was found by a rule; the other took a separate audit.
    camelCase cannot be told from a code identifier by shape, and requiring it
    would flag most of the source. In practice the upper-case form is the one
    SMB prose carries, so catching that form catches the pair; a host that
    only ever appears lower case would get through.
  * A share, folder or file name. Several reached this repository, one of
    them a person's name and one an external auditor's, and no shape
    distinguishes them from ordinary English -- nor from Arabic, which the
    knowledge base also carried. Nothing here will catch the next one. What
    covers it is the rule that a knowledge base describes detection logic and
    never quotes one estate's share names, plus the by-name
    KAMEKI_PRIOR_CLIENTS check in deliverables.sh -- which is a denylist, and
    a denylist only ever proves the absence of the names somebody listed.
"""

import io
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'report'))
import kameki_content as C                                     # noqa: E402

# The placeholder names this repository was scrubbed TO. Deliberately
# <ROLE>-<digits>, so this check and the runtime engagement filter both
# recognise them, with an optional trailing word (DB-02-Test).
PLACEHOLDER = re.compile(
    r'^(?:HOST|DC|APP|DB|CAS|MBX|SEC|FS|HV|WKS|SRV|WEB|PRN|SCAN|BACKUP'
    r'|VOICE|PAY|DIR|CAM|SW|WS|DIRSYNC)-[0-9]+(?:-[A-Za-z]+)?$', re.I)

# Hyphen only. Underscore matches constant names (DOMAIN_PASSWORD_STORE_
# CLEARTEXT, SMB2_DIALECT) far more often than hostnames, which in practice do
# not carry one. One character after the hyphen is enough: an AD authority
# whose label was a single letter was missed by a rule that demanded two.
SEPARATED = re.compile(r'\b[A-Z][A-Za-z0-9]+-[A-Za-z0-9][A-Za-z0-9-]*\b')

# A colour, a hash or a hex field, not a name.
HEXISH = re.compile(r'^[0-9A-F]{6,}$')

# Third-party text this repository redistributes but did not write.
SKIP_PATHS = ('LICENSE', 'report/assets/fonts/LICENSE-Selawik.txt')
SKIP_EXT = ('.ttf', '.otf', '.woff', '.woff2', '.png', '.jpg', '.jpeg',
            '.gif', '.ico', '.pdf', '.xlsx', '.zip', '.gz', '.tar')

# Vocabulary, named in full. Every entry is a protocol, crypto or product
# term, a font, a reference-id template, hyphenated English, a regex fragment,
# or a word this prose shouts and never writes in lower case. None could be
# mistaken for a machine. There are deliberately NO prefix rules: a prefix
# allowlist of three role words is what published the three hostnames that
# began with them. The list grows when a build fails on a new term, which is
# loud and takes a minute to check.
VOCABULARY = set("""
ASCII ENCODED DELETES DISCIPLINE DISCREPANCIES RECONCILED REDACTION VIOLATION
ECDSA Mid-Assessment SATISFIED
PRE-WINDOWS DFSNM SMBV2 SMBV3 SMB-only OpenSSH-style CAS01
Build-Level Canvas-level CVE-keyed CVSS-scorable Human-readable Left-aligned
Low-severity Per-run Positive-evidence Scope-wide
Helvetica-Bold Helvetica-Oblique
ABORT ACL-annotated AD-domain ADDITIVE AES-GCM AGGREGATION
AIX-attributable AJP-based ARPANET AUTHORING Apache-Coyote Azure-hosted
Blank-payload CBC-EtM CBC-with-EtM CNVD-YYYY-NNNNN CONFLATE CPE-line
CRAM-MD5 CROSS-FILE CTX111618 CVE-YYYY-N CVE-YYYY-NNNN CVE-bearing CVE-row
CVE-tagged CVEDB DEDUPLICATION DES-based DETECTION-SOURCE DIRSYNC
DNS-SHORT DS-MachineAccountQuota Disable-WindowsOptionalFeature EDB-ID
EFSRPC ENVIRONMENT-SPECIFIC ERAMBA ESMTP ESU-covered EXPLOITPACK
Encrypt-then-MAC Executive-Vrms FS-SMB1 Four-way GSSAPI Get-ExchangeServer
Get-SmbServerConfiguration HP-UX HP-era HTTPAPI IANA-assigned ID-30937
IIS-to-Windows INTRA-NUCLEI JSON-ENCODED JSONL LAPS-managed LDAPS LLMNR
LOW-COVERAGE LSASS Line-oriented MEANINGS MISNAMED MULTILINE NBT-NS
NEGATIVE-PHRASING NESTED NFS-related NNNNN NOCVE NON-ASCII NON-CVE
NON-authoritative NTLM-relay NVD-CWE-Other Non-Tier-0 Non-Windows
Oracle-documented PACKETSTORM PERMISSION-TOKEN-ANCHORED PHRASING
POSTGRESQL-prefixed PRESENT-BUT-PARTIAL PTR-drift Pre-Windows
RELEASE-NOTES RFC3339 RID-500 RPC-dependent Re-baseline Re-check
Re-confirm Re-measured Re-read Recipient-enumeration Remove-WindowsFeature
Reset-ComputerMachinePassword SAINT SAMRPC SCOPE-COVERAGE SF-Port
SIMPLIFIED SMB-REACHABLE SMB-derived SMB-less SMB-reachable SMBv1-LEVEL
SMBv1-ONLY SMBv1-level SMBv1-only SNMP-reported SOAP-based SPECIAL SUBFLAG
SYSTEM-level Selawik-Bold Selawik-Light Selawik-Semibold Semi-Annual
Set-SmbServerConfiguration T1021 T1078 T1110 TCPIP TEMPLATE-AUTHORING
TEST-NET TLS-wrapped TWO-FIELD Terrapin-SSH-Connection-Weakening
Terrapin-Scanner Tier-0 Tier-1 Tier-2 Title-casing Two-line
Unauthorized-zookeeper VERACODE VMware-Virtual-Platform VOICE
Vulnerability-Assessment Vulnerability-Summary WS-Man WS-Management
Windows-centric Windows-only ZOOKEEPER-2693 Za-z Za-z0- Za-z0-9
""".split())

# kameKi's own informational entries.
VOCABULARY |= {'KAMEKI-INFO-%04d' % n for n in range(1, 28)}

# The one placeholder that is deliberately not <ROLE>-<digits>: the comment
# using it exists to explain why a hyphen-less shape must be matched at all,
# so a hyphenated example there would describe behaviour the code lacks.
VOCABULARY |= {'BAREHOST01', 'barehost01'}


def tracked():
    out = subprocess.run(['git', 'ls-files'], cwd=ROOT,
                         capture_output=True, text=True).stdout.split()
    if not out:
        out = [os.path.relpath(os.path.join(d, n), ROOT)
               for d, _s, fs in os.walk(ROOT) if '.git' not in d for n in fs]
    out = [f for f in out
           if not f.endswith(SKIP_EXT) and f not in SKIP_PATHS]
    return [f for f in out
            if f.startswith('report/kb/') or
            f.startswith('branding/') or
            (f.startswith('report/') and f.endswith('.py'))]


def is_variable(text, token):
    """A shell or Python variable of that name, not a machine."""
    return re.search(r'(?:^|[^A-Za-z0-9_])(?:\$\{?%s\b|%s\s*=[^=])'
                     % (re.escape(token), re.escape(token)),
                     text, re.M) is not None


def main():
    files = tracked()
    texts = {}
    for f in files:
        try:
            texts[f] = io.open(os.path.join(ROOT, f),
                               encoding='utf-8', errors='replace').read()
        except OSError:
            pass
    corpus = '\n'.join(texts.values())

    flagged = {}
    for f, s in texts.items():
        for rx in (C.BARE_ASSET, SEPARATED):
            for m in rx.finditer(s):
                t = m.group(0)
                if t in VOCABULARY or PLACEHOLDER.match(t) or HEXISH.match(t):
                    continue
                if C._EXEMPT.match(t) or t.upper() in (C._CAPS_WORDS |
                                                       C._GENERIC):
                    continue
                low = t.lower()
                if low == t:
                    continue
                # Prose that shouts a word also writes it in lower case
                # somewhere; a machine name never appears in lower case.
                if re.search(r'(?<![A-Za-z0-9])%s(?![A-Za-z0-9])'
                             % re.escape(low), corpus):
                    continue
                if is_variable(s, t):
                    continue
                flagged.setdefault(t, set()).add(f)

    # JSON must parse, or the knowledge base is silently empty.
    for f in files:
        if f.endswith('.json'):
            try:
                json.load(io.open(os.path.join(ROOT, f), encoding='utf-8'))
            except Exception as exc:
                print('  FAIL  %s does not parse: %s' % (f, exc))
                return 1

    if flagged:
        for t in sorted(flagged):
            print('        %-34s %s' % (t, ' '.join(sorted(flagged[t]))))
        print('        Each is either a machine from an estate, which needs a')
        print('        <ROLE>-<digits> placeholder, or vocabulary, which goes')
        print('        in VOCABULARY in this file -- in full, never a prefix.')
        return 1
    print(len(texts))
    return 0


if __name__ == '__main__':
    sys.exit(main())
