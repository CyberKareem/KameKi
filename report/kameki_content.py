"""Merge knowledge-base narrative content onto detector output.

Detectors decide WHAT was found. The knowledge base decides HOW it is
described and scored. This module joins the two and reports any gap rather
than silently shipping an empty field.
"""
import glob
import json
import os
import re

CONTENT_FIELDS = ('summary', 'impact', 'solution', 'solution_type', 'affected',
                  'detection_reliability', 'insight', 'references',
                  'cvss_v2_vector', 'cvss_v3_vector', 'cwe', 'category',
                  'severity')
SCORE_FIELDS = ('cvss_v2_score', 'cvss_v3_score')

RELIABILITY = {
    'auth': 'Authenticated SMB check using the domain credentials supplied '
            'for the assessment.',
    'banner': 'Remote banner check of applications that offer patch level in '
              'version. Many proprietary products do so.',
    'active': 'Remote active check (protocol negotiation or unauthenticated '
              'request) where the response is evaluated directly.',
    'probe': 'Remote probe that does some analysis but which is not always '
             'fully reliable.',
}


def load_kb(kb_dir):
    """Return (entries_by_id, extras) across every fragment in kb_dir."""
    entries, extras = {}, {}
    for path in sorted(glob.glob(os.path.join(kb_dir, '*.json'))):
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
        for e in data.get('entries', []):
            eid = e.get('id')
            if eid:
                entries[eid] = e
        for k, v in data.items():
            if k == 'entries':
                continue
            extras.setdefault(k, {})
            if isinstance(v, dict):
                extras[k].update(v)
            elif isinstance(v, list):
                extras[k] = extras.get(k) if isinstance(extras.get(k), list) else []
                extras[k].extend(v)
            else:
                extras[k] = v
    # Strip engagement-specific prose before anything renders it.
    _kb = entries, extras
    if isinstance(_kb, tuple):
        sanitise_kb(_kb[0])
    else:
        sanitise_kb(_kb)
    return _kb



def _norm(s):
    return re.sub(r'[^a-z0-9]+', ' ', (s or '').lower()).strip()


def build_resolver(kb, aliases):
    """Return resolve(kb_id, name) -> kb entry | None."""
    by_name = {_norm(e.get('name')): e for e in kb.values()}
    by_id_norm = {_norm(k): v for k, v in kb.items()}

    def resolve(kb_id, name=''):
        if kb_id in kb:
            return kb[kb_id]
        target = aliases.get(kb_id)
        if target and target in kb:
            return kb[target]
        n = _norm(kb_id)
        if n in by_id_norm:
            return by_id_norm[n]
        nm = _norm(name)
        if nm in by_name:
            return by_name[nm]
        return None
    return resolve


# --------------------------------------------------------------------------
#  Engagement isolation
#
#  The knowledge base narrative was written during one two-scope engagement
#  and its client-facing fields carry cross-references to those scopes, their
#  Active Directory domains and their addresses. Rendering that for a
#  different client puts one client's estate inside another client's report,
#  which is a confidentiality breach however accurate the sentence is. Any
#  sentence that names a specific engagement, scope, domain or address range
#  is therefore dropped, and the generic explanation around it is kept.
#
#  The "Affected" field is not filtered but replaced: it is computed from the
#  findings this report actually contains, which is both safe and more
#  accurate than prose written against a different estate.
# --------------------------------------------------------------------------
# The marker that identifies prose written against one estate, so it can be
# dropped before the text reaches a different client's report.
#
# The STRUCTURAL patterns live here, because a scope label or a private
# address has the same shape for everyone. The client IDENTIFIERS do not: a
# regex listing organisation names, AD domains and service accounts is itself
# a disclosure, and this file is public. They load from a file the operator
# keeps outside the repository:
#
#     export KAMEKI_PRIOR_CLIENTS=~/.claude/va-prior-engagements.txt
#
# One pattern per line, '#' for comments. Each is matched literally and case
# insensitively. Without it the structural rules still fire, which catches
# scope labels and addresses but not a bare organisation name -- so an
# operator who reuses knowledge-base prose across engagements should keep
# that file current.
_STRUCTURAL = (
    r'\bScopes? [0-9]\b|\bscope[0-9]\b'
    r'|\bthe (?:first|second|third) scope\b'
    r'|\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    r'|\b(?:10|172|192)\.\d{1,3}\.\d{1,3}\.'
    # The knowledge base was written while looking at live estates, and the
    # host names and addresses in it were replaced with deliberate
    # placeholders rather than deleted, so the worked examples still read.
    # Those placeholders must be caught here for the same reason the originals
    # were: a sentence about "the second scope" or a TEST-NET address is prose
    # about another engagement, and it means nothing in a client's report.
    #
    # This is also why the replacements were made recognisable. The filter
    # previously caught such sentences only because they happened to contain a
    # scope label or a private address; keying on an explicit marker is the
    # same protection without the coincidence.
    r'|\b198\.51\.100\.\d{1,3}\b|\b203\.0\.113\.\d{1,3}\b'
    r'|\b(?:HOST|DC|APP|DB|CAS|MBX|SEC|FS|HV|WKS|SRV|WEB|PRN|SCAN|BACKUP'
    r'|VOICE|PAY|DIR)-\d{2}\b'
    r'|\b[a-z-]+\.example\b'
)


def _prior_client_patterns():
    path = os.environ.get('KAMEKI_PRIOR_CLIENTS', '')
    if not path:
        return []
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        return []
    out = []
    try:
        with open(path, encoding='utf-8') as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith('#'):
                    out.append(re.escape(line))
    except OSError:
        return []
    return out


def _build_engagement_marker():
    pats = _prior_client_patterns()
    src = _STRUCTURAL + ('|' + '|'.join(pats) if pats else '')
    return re.compile(src, re.I)


ENGAGEMENT_MARKER = _build_engagement_marker()

# Split only where a terminator is followed by space and the start of a new
# sentence. Splitting on every full stop breaks version numbers and CVSS
# scores into fragments, which reads as a typesetting fault in client prose.
_SENT_SPLIT = re.compile(r'(?<=[.!?])\s+(?=["\'(\[]?[A-Z0-9])')


AUTHOR_TO_AUTHOR = re.compile(
    r'client-facing|in this report would be|recorded as NOCVE because'
    r'|this entry is recorded as|accuracy defect', re.I)


def strip_author_notes(text):
    """Drop sentences that reason about the report rather than the estate."""
    if not text or not AUTHOR_TO_AUTHOR.search(text):
        return text
    kept = [x.strip() for x in _SENT_SPLIT.split(text)
            if x.strip() and not AUTHOR_TO_AUTHOR.search(x)]
    return ' '.join(kept).strip()


def strip_engagement_prose(text):
    """Return text with every engagement-specific sentence removed."""
    if not text or not ENGAGEMENT_MARKER.search(text):
        return text
    kept = [s.strip() for s in _SENT_SPLIT.split(text)
            if s.strip() and not ENGAGEMENT_MARKER.search(s)]
    return ' '.join(kept).strip()


# Labels addressed to whoever wrote or renders the report, not to the client.
# The text after each label is usually a caveat the client does need, so the
# label is removed and the substance kept.
AUTHORING_LABEL = re.compile(
    r'\s*(?:'
    r'IMPORTANT [A-Z][A-Z ]{2,40}?that must be carried into the client-facing'
    r' text'
    r'|DETECTION-SOURCE NOTE that must survive into the report'
    r'|DETECTION CAVEAT(?:, IMPORTANT FOR THE CLIENT)?'
    r'|EVIDENCE LIMIT[A-Z ]*'
    r'|ACCURACY NOTE'
    r'|NOTE for rendering'
    r'|CONSEQUENCE FOR THE DELIVERABLE[^:]*'
    r')\s*:\s*', re.I)

# Acronyms and product names that are legitimately upper case in this domain.
_KEEP_CAPS = {
    'SMB', 'SMBV1', 'SMBV2', 'SMBV3', 'LDAP', 'LDAPS', 'NTLM', 'CVSS', 'CVE',
    'CWE', 'KEV', 'CISA', 'NVD', 'RPC', 'MSRPC', 'DNS', 'DHCP', 'TLS', 'SSL',
    'SSH', 'FTP', 'RDP', 'WINRM', 'MSSQL', 'SQL', 'ADCS', 'AD', 'DC', 'OS',
    'IP', 'TCP', 'UDP', 'API', 'HTTP', 'HTTPS', 'SNMP', 'NFS', 'ACL', 'GPO',
    'SYSVOL', 'GPP', 'LAPS', 'MAQ', 'ESC', 'EFSRPC', 'DFS', 'PKI', 'CA', 'UBR',
    'NASL', 'NSE', 'EOL', 'ESU', 'NTDS', 'SPN', 'RBCD', 'EPA', 'NONE', 'NULL',
}
_CAPS_RUN = re.compile(r'\b[A-Z]{3,}(?:\s+[A-Z]{3,}){2,}\b')


def calm_shouting(text):
    """Lower a run of three or more shouted words, keeping real acronyms."""
    if not text:
        return text

    def fix(m):
        out = []
        for w in m.group(0).split():
            out.append(w if w.upper() in _KEEP_CAPS else w.lower())
        return ' '.join(out)

    return _CAPS_RUN.sub(fix, text)


# --------------------------------------------------------------------------
#  Positive-evidence scrubbing
#
#  A denylist of names already known to be wrong cannot establish that a
#  document is free of another client's data: it only proves the absence of
#  the strings someone thought to list. The first report to ship from this
#  generator passed such a check while printing five of the client's
#  hostnames, a share named after one of its staff, and a count of 197
#  enumerated hosts.
#
#  The rule here is the other way round. An asset-shaped identifier may appear
#  in client-facing prose only if THIS engagement's own evidence attests it.
#  Anything else is treated as belonging to someone else and the sentence
#  carrying it is dropped. assert_no_foreign_identifiers then fails the build
#  rather than letting a leak ship, because a check that can only pass is not
#  a check.
# --------------------------------------------------------------------------

# Shapes that are vocabulary rather than an asset: identifiers, references and
# instructions that belong to the product rather than to an estate.
_EXEMPT = re.compile(
    r'^(?:'
    r"CVE-\d{4}-\d+|CWE-\d+|MS\d{2}-\d+|KB\d{6,}|ADV\d+"           # references
    r'|[A-Z]{2,6}:[A-Z0-9/.:+-]+'                                        # CVSS vectors
    r'|HKEY_[A-Z_]+.*|.*\\.*'                                           # registry, paths
    r'|.*\s-\s.*|.*\s-[A-Za-z].*'                                       # command lines
    r')$')

# Ordinary Windows, directory and protocol vocabulary. These are concepts, not
# assets, so they are legitimate in any client's report.
_GENERIC = {
    'ADMIN$', 'C$', 'D$', 'IPC$', 'SYSVOL', 'NETLOGON', 'CERTENROLL',
    'DOMAIN ADMINS', 'DOMAIN USERS', 'DOMAIN COMPUTERS', 'ENTERPRISE ADMINS',
    'AUTHENTICATED USERS', 'EVERYONE', 'ANONYMOUS LOGON', 'ADMINISTRATORS',
    'GUEST', 'KRBTGT', 'LOCAL SYSTEM', 'NETWORK SERVICE', 'PRE-WINDOWS 2000',
    'NT AUTHORITY', 'BUILTIN', 'REMOTE DESKTOP USERS', 'BACKUP OPERATORS',
    'ACCOUNT OPERATORS', 'SERVER OPERATORS', 'PRINT OPERATORS',
    'PASSWD_NOTREQD', 'DONT_EXPIRE_PASSWORD', 'TRUSTED_FOR_DELEGATION',
    'NT LM 0.12', 'SMB1PROTOCOL', 'SMB2', 'SMB3', 'MS-RPRN', 'MS-EFSR',
    'MS-DFSNM', 'MS-EVEN', 'NTLMV1', 'NTLMV2', 'LM', 'NTLM',
    'END OF LIFE DETECTION', 'ENABLED BUT NOT REQUIRED',
    # tool and protocol names, not assets
    'WES-NG', 'MIT-MAGIC-COOKIE', 'NT-LM', 'MS-SQL', 'MS-WBT-SERVER',
}


# A bare upper-case word is host-shaped when it is long enough not to be an
# acronym and either carries a digit or is long enough that an acronym is
# implausible. BAREHOST01 qualifies; SMB, LDAP, NTLM, TLS, RDP and SSH do
# not. Note what this pattern can NOT do, because the comment here used to
# claim otherwise: it admits no hyphen, so FS-02 yields nothing at all and
# BACKUP-01 yields only BACKUP. Hyphenated names are the hyphenated rule's
# job. This one exists solely for a name carrying no separator, which is the
# shape that got through.
BARE_ASSET = re.compile(r'\b(?=[A-Z0-9]{5,})(?=[A-Z]*[A-Z])[A-Z][A-Z0-9]*\b')


# Ordinary words that appear upper-cased in security prose. A hostname with
# no digit can only be told from one of these by knowing the word, so the list
# is explicit. It grows when a build fails on a new one, which is loud and
# takes a minute; the alternative is the scrubber deleting a correct sentence
# with nothing to show it had gone.
_CAPS_WORDS = {
    'ANONYMOUS', 'TRANSPARENCY', 'WRITABLE', 'READABLE', 'REQUIRED',
    'ENABLED', 'DISABLED', 'NEGOTIATE', 'SIGNING', 'ENCRYPTION',
    'COMPRESSION', 'AUTHENTICATED', 'UNAUTHENTICATED', 'EVERYONE',
    'KERBEROS', 'MICROSOFT', 'POWERSHELL', 'WORKGROUP', 'NETLOGON',
    'CONFIDENTIAL', 'INFORMATIONAL', 'REMEDIATION', 'ASSESSMENT',
    'VULNERABLE', 'EXPLOITABLE', 'CREDENTIAL', 'CREDENTIALS',
    'DELEGATION', 'IMPERSONATION', 'PRIVILEGE', 'PRIVILEGES',
    'CERTIFICATE', 'CERTIFICATES', 'ENROLLMENT', 'TEMPLATE', 'TEMPLATES',
    'DOMAIN', 'DOMAINS', 'FOREST', 'ACCOUNT', 'ACCOUNTS', 'PASSWORD',
    'PASSWORDS', 'CLEARTEXT', 'PLAINTEXT', 'DEPRECATED', 'SUPPORTED',
    'UNSUPPORTED', 'EXTENDED', 'SERVICING', 'BASELINE', 'STANDARD',
    'DATACENTER', 'ENTERPRISE', 'PROFESSIONAL',
    # Found by sweeping every client-facing kb field: these are the ordinary
    # words that actually appear upper-cased in this knowledge base, mostly in
    # review notes written in caps for emphasis. Listing them is the cost of
    # catching a hostname that carries no hyphen and no digit.
    'ACCEPTED', 'ACCURACY', 'ACTUALLY', 'ASSUMPTION', 'COMPARISON',
    'CORRECTION', 'COVERAGE', 'DETECTION', 'DIFFERENT', 'DIRECTIONS',
    'EVIDENCE', 'EXCLUDED', 'HAPPENED', 'IMPORTANT', 'INTEGRITY',
    'MANDATORY', 'PRIORITY', 'PROVENANCE', 'QUESTIONING', 'REJECTED',
    'SEVERITY', 'TRIGGERS', 'POSTGRESQL',
    # Added when the external knowledge base failed the build on them.
    # That is the mechanism working: the list grows loudly rather than
    # the scrubber quietly deleting a correct sentence.
    'CONFIRMED',
    'CRITICAL',
    'EXPOSURE',
    'EXTERNAL',
    'FALLBACK',
    'INTERNALLY',
    'MATERIAL',
    'MATERIALITY',
    'POSITIVES',
    'REACHABILITY',
    'STATEMENT',
    'ASSESSED',
    'COEXISTENCE',
}


def _bare_is_host_shaped(token):
    return len(token) >= 8 or any(c.isdigit() for c in token)


def _ident_tokens(text, bare=False):
    """Asset-shaped identifiers in a piece of prose.

    `bare` additionally yields un-hyphenated upper-case names. It is off for
    the scrubber and on for the assertion, deliberately:

    The hyphen requirement was a real hole. Of the five hostnames that
    reached a shipped client report, one carried no separator at all -- the
    shape written here as BAREHOST01 -- so nothing could see it and the
    build-time assertion could not fire. Injecting such a name into a
    client-facing field produced a clean build and two occurrences in the
    PDFs. It then survived three scrubbing passes and two generations of the
    repository's own guard before a shape audit found it.

    Switching it on for the scrubber too would be worse than the hole: the
    scrubber DELETES the sentence it does not like, so a legitimate term that
    this run's evidence happens not to mention would vanish from client prose
    with nothing to show it had gone. The assertion only stops the build,
    which is loud, recoverable, and puts a human on it. So the assertion sees
    bare names and the scrubber does not.
    """
    out = set()
    for m in re.finditer(r"'([^']{3,60})'", text):
        out.add(m.group(1))
    for m in re.finditer(r'\b[A-Z][A-Z0-9]*(?:[-_][A-Z0-9]+)+\b', text):
        out.add(m.group(0))
    if bare:
        for m in BARE_ASSET.finditer(text):
            if not _bare_is_host_shaped(m.group(0)):
                continue
            # Not a path component. SOFTWARE and SYSTEM are upper-case, long
            # enough to look host-shaped, and sit inside every registry path
            # worth citing -- HKLM\SOFTWARE\Microsoft\Windows NT. Judging the
            # word alone failed the build on a correct sentence in this
            # module's own remediation advice, so the separator is checked
            # instead of maintaining a list of path words.
            before = text[m.start() - 1] if m.start() else ' '
            after = text[m.end()] if m.end() < len(text) else ' '
            # Not a fragment of a larger identifier, and not a path
            # component. CAS-01 is attested as a whole; splitting it at
            # the hyphen produces CAS01, which nothing attests, and flags a
            # client's own host as foreign. SOFTWARE and SYSTEM come out of
            # every registry path worth citing the same way. The hyphenated
            # rule above already covers the whole identifier, so the fragment
            # adds nothing but noise.
            if before in '\\/-_' or after in '\\/-_':
                continue
            if m.group(0) in _CAPS_WORDS:
                continue
            out.add(m.group(0))
    return out


def _is_foreign(tok, attested):
    t = tok.strip()
    if not t or _EXEMPT.match(t):
        return False
    u = t.upper()
    if u in _GENERIC or u in attested:
        return False
    # An asset name is one or two tokens. A longer quoted phrase is a policy
    # setting, a command or a sentence, which is vocabulary in any report:
    # 'Send NTLMv2 response only. Refuse LM & NTLM' is a Group Policy value,
    # not a hostname.
    if len(t.split()) >= 3:
        return False
    # a two-word phrase of ordinary words, no digits or joiners
    if ' ' in t and not re.search(r'[-_]|\d', t):
        return False
    return True


def engagement_vocabulary(raw_dir, svc, banners):
    """Every identifier THIS engagement's evidence attests."""
    ok = set()
    for ip, h in (svc or {}).items():
        ok.add(ip.upper())
        if h.get('hostname'):
            ok.add(str(h['hostname']).upper())
    for ip, b in (banners or {}).items():
        ok.add(ip.upper())
        for k in ('netbios', 'name', 'domain'):
            if b.get(k):
                ok.add(str(b[k]).upper())
    # anything else the raw evidence mentions: share names, accounts, hosts
    for path in glob.glob(os.path.join(raw_dir, '*.txt')) + \
            glob.glob(os.path.join(raw_dir, '*', '*.txt')):
        try:
            with open(path, encoding='utf-8', errors='replace') as fh:
                body = fh.read()
        except OSError:
            continue
        for m in re.finditer(r'\b[A-Za-z][A-Za-z0-9]*(?:[-_$][A-Za-z0-9$]+)*\b', body):
            w = m.group(0)
            if len(w) > 2:
                ok.add(w.upper())
    return ok


# A count of hosts, findings or CVEs in static prose can only describe the
# estate the knowledge base was written against. This report's own numbers are
# computed into Affected and the detection result.
FOREIGN_COUNT = re.compile(
    r'\b\d{2,4}(?:\s+[a-z-]+){0,3}\s+'
    r'(?:hosts?|findings?|assets?|CVEs?|occurrences?|ports?|instances?|'
    r'sessions?|accounts?|targets?)\b', re.I)

# Prose that only makes sense in a multi-scope engagement.
MULTI_SCOPE = re.compile(
    r'both scopes|these scopes|either scope|the other scope|across scopes'
    r'|in scope [0-9]|one scope|each scope|per scope|the two scopes', re.I)

# Commentary addressed to whoever writes, scores or builds the report.
EDITORIAL = re.compile(
    r'SCORING NOTE|MUST remain|MUST NOT|MUST be reported|the generator should'
    r'|figures to report|no vector has been inflated|reporting priority'
    r'|should be given high reporting|this entry (?:is|should)'
    r'|for the deliverable|the report (?:should|must)|do not report'
    r'|is the figure to report|treat this as|RENDERING|parser self-test'
    r'|should be printed|should not be left|both are defensible'
    r'|\\d{2,4}/\\d{2,4} pair|counting nuance|the scope report'
    r'|recounted against|MEASURED ', re.I)

SCRUBBED = ('summary', 'summary_short', 'impact', 'solution', 'insight',
            'detection_reliability')


def scrub_findings(findings, attested):
    """Drop every client-facing sentence this engagement cannot support."""
    dropped = 0
    for f in findings:
        for k in SCRUBBED:
            v = f.get(k)
            if not isinstance(v, str) or not v.strip():
                continue
            keep = []
            for sent in _SENT_SPLIT.split(v):
                st = sent.strip()
                if not st:
                    continue
                if any(_is_foreign(t, attested) for t in _ident_tokens(st)):
                    dropped += 1
                    continue
                if MULTI_SCOPE.search(st) or EDITORIAL.search(st):
                    dropped += 1
                    continue
                # a host or finding count from some other estate
                if FOREIGN_COUNT.search(st):
                    dropped += 1
                    continue
                keep.append(st)
            f[k] = ' '.join(keep).strip()
    return dropped


def assert_no_foreign_identifiers(findings, attested):
    """Fail the build rather than ship another engagement's content."""
    bad = {}
    for f in findings:
        for k in SCRUBBED:
            v = f.get(k)
            if not isinstance(v, str):
                continue
            for t in _ident_tokens(v, bare=True):
                if _is_foreign(t, attested):
                    bad.setdefault(t, set()).add(f"{f.get('kb_id')}:{k}")
            for rx, label in ((FOREIGN_COUNT, 'count'),
                              (MULTI_SCOPE, 'multi-scope'),
                              (EDITORIAL, 'editorial')):
                m = rx.search(v)
                if m:
                    bad.setdefault(f'[{label}] {m.group(0)[:40]}', set()).add(
                        f"{f.get('kb_id')}:{k}")
    if bad:
        lines = [f'  {t!r} in {sorted(w)[:3]}' for t, w in sorted(bad.items())[:20]]
        raise AssertionError(
            'Identifiers this engagement cannot attest survived scrubbing, so '
            'they belong to another engagement:\n' + '\n'.join(lines))


# Shared knowledge-base prose must never assert a fact about the estate in
# front of it. Three entries did, and each shipped before it was caught:
# nxc-module-smbghost named one client's build ("Windows Server 2022 build
# 20348") in another client's report; the same entry said "two domain
# controllers" of a set that included a WSUS member server; and
# nxc-module-coerce_plus said an enterprise CA and an unsigned-SMB relay
# target were "already present in this estate" for an estate where neither was
# evidenced, and kept saying it after a retest closed SMB signing on all 24
# affected hosts. Per-host facts belong in the detectors' computed
# detection_result, which is derived from this run's own evidence.
ESTATE_CLAIMS = tuple(re.compile(p, re.I) for p in (
    r'\bin this estate\b',
    r'\bthe hosts here\b',
    r'\bhosts? (?:reported |observed )?here (?:present|report|are)\b',
    r'\bboth hosts\b',
    r'\bthese two hosts\b',
    r'\b(?:two|three|four|five|both) domain controllers\b',
    r'\balready present\b',
    # A static kb field cannot know what THIS run observed. The AD CS web
    # enrolment entry asserted "was coerced into authenticating outbound during
    # this assessment" and "is reported separately in this document": both were
    # true of the engagement it was written against and false of the next one,
    # where the coercion and ADCS modules never executed. Per-run observations
    # belong in detection_result, which is built from the evidence.
    r'\bduring this assessment\b',
    r'\breported separately in this document\b',
    r'\bevery condition this assessment can observe\b',
    r'\bwas established separately\b',
    r'\beach was established separately\b',
))


def assert_no_estate_claims(findings):
    """Refuse a rendered finding that states something as true of this estate.

    Runs on the emitted findings, not the whole knowledge base: a claim only
    matters once it reaches a report, and scanning the kb blocks delivery over
    entries that never fire for the client in hand. Checked across every
    client-facing field, not only the scrubbed six -- a claim in `name` or
    `detection_reliability` reaches the reader just as surely as one in
    `summary`.
    """
    fields = ('name', 'summary', 'summary_short', 'impact', 'solution',
              'insight', 'detection_reliability', 'scoring_note')
    bad = []
    for f in findings:
        for k in fields:
            v = f.get(k)
            if not isinstance(v, str):
                continue
            for rx in ESTATE_CLAIMS:
                m = rx.search(v)
                if m:
                    bad.append(f"{f.get('kb_id')}:{k} -> {m.group(0)!r}")
    if bad:
        raise AssertionError(
            'A rendered finding asserts a fact about the estate being '
            'reported. Move it to the per-host detection_result, which is '
            'computed from this run:\n  ' + '\n  '.join(sorted(set(bad))[:20]))


def sanitise_kb(kb):
    """Drop engagement-specific prose from every client-facing kb field."""
    fields = ('summary', 'impact', 'solution', 'insight',
              'detection_reliability', 'detection_result_tpl')
    for entry in kb.values():
        if not isinstance(entry, dict):
            continue
        for k in fields:
            v = entry.get(k)
            if isinstance(v, str):
                v = AUTHORING_LABEL.sub(' ', v)
                v = calm_shouting(v)
                v = strip_author_notes(strip_engagement_prose(v)).strip()
                # Removing a label can leave a lower-case word opening a
                # sentence, which reads as a missing word rather than a tidy
                # edit.
                v = re.sub(r'(^|(?<=[.!?])\s+)([a-z])',
                           lambda m: m.group(1) + m.group(2).upper(), v)
                v = re.sub(r'\s{2,}', ' ', v)
                entry[k] = v
        # Never rendered from the knowledge base; computed per report instead.
        entry.pop('affected', None)
    return kb


def compute_affected(findings, live_total):
    """Set Affected from the findings in THIS report, host by host."""
    by_id = {}
    for f in findings:
        by_id.setdefault(f.get('kb_id') or f['name'], []).append(f)
    for group in by_id.values():
        hosts, oses = {}, {}
        for f in group:
            ip = f.get('ip')
            if not ip:
                continue
            hosts[ip] = f.get('hostname') or ''
            if f.get('os'):
                oses[f['os']] = oses.get(f['os'], 0) + 1
        n = len(hosts)
        if n == 0:
            text = 'The estate as a whole.'
        else:
            named = ', '.join(
                f'{ip} {name}'.strip()
                for ip, name in sorted(hosts.items(),
                                       key=lambda t: [int(x) for x in t[0].split('.')]
                                       if t[0].count('.') == 3 and
                                       all(y.isdigit() for y in t[0].split('.'))
                                       else [0, 0, 0, 0])[:12])
            more = f' and {n - 12} more' if n > 12 else ''
            text = (f'{n} host(s)'
                    + (f' of {live_total} live' if live_total else '')
                    + f': {named}{more}.')
            if oses:
                top = sorted(oses.items(), key=lambda t: -t[1])[:4]
                text += ' Operating systems: ' + ', '.join(
                    f'{o} ({c})' for o, c in top) + '.'
        for f in group:
            f['affected'] = text


def apply_kb(findings, kb, aliases, fallbacks):
    """Fill narrative fields on every finding. Returns a gap report."""
    resolve = build_resolver(kb, aliases)
    gaps = {}
    for f in findings:
        entry = resolve(f['kb_id'], f.get('name'))
        if entry is None:
            entry = fallbacks.get(f['kb_id'])
        if entry is None:
            if f['kb_id'] not in ('service-cve', 'service-cve-unconfirmed') \
                    and not f['kb_id'].startswith('nuclei:'):
                gaps[f['kb_id']] = gaps.get(f['kb_id'], 0) + 1
            entry = {}
        for k in CONTENT_FIELDS:
            if entry.get(k) not in (None, '', []):
                f.setdefault(k, None)
                if not f.get(k):
                    f[k] = entry[k]
        for k in SCORE_FIELDS:
            # 0.0 is a meaningful score, so only an absent value is filled.
            if f.get(k) is None and entry.get(k) is not None:
                f[k] = entry[k]
        # 'NOCVE' is the placeholder a detector uses when it has no CVE of its
        # own; a knowledge-base entry that names one should still win.
        if entry.get('cve') and entry['cve'] != 'NOCVE' and \
                f.get('cve') in (None, '', 'NOCVE'):
            f['cve'] = entry['cve']
        if not f.get('detection_name'):
            f['detection_name'] = entry.get('name') or f['name']
        if not f.get('detection_id'):
            f['detection_id'] = f"kameKi::{entry.get('id') or f['kb_id']}"
        if entry.get('name') and f['name'] == f['kb_id']:
            f['name'] = entry['name']
        if not f.get('summary_short'):
            f['summary_short'] = _short(f.get('summary') or f['name'])
    return gaps


def _short(text, limit=320):
    t = re.sub(r'\s+', ' ', (text or '')).strip()
    return t if len(t) <= limit else t[:limit - 1].rsplit(' ', 1)[0] + '...'


def apply_nuclei_content(findings):
    """nuclei records carry their own prose; prefer it where the KB is silent."""
    for f in findings:
        if not f['kb_id'].startswith('nuclei:'):
            continue
        if not f.get('summary'):
            f['summary'] = f.get('nuclei_description') or f['name']
        if not f.get('impact'):
            f['impact'] = f.get('nuclei_impact') or ''
        if not f.get('solution'):
            f['solution'] = f.get('nuclei_remediation') or ''
        if not f.get('references'):
            f['references'] = f.get('nuclei_references') or []
        if not f.get('detection_reliability'):
            f['detection_reliability'] = RELIABILITY['active']
        if not f.get('solution_type'):
            f['solution_type'] = 'VendorFix'


CVE_SUMMARY = (
    'The {product} instance reachable on this host advertises a version with '
    '{count} known CVE(s) scoring 5.0 or above, the highest being {cve} at '
    'CVSS {score}. The finding is derived from the version the service '
    'reports, matched against the vulners vulnerability database. It is '
    'reported once per component because the remediation is a single '
    'upgrade, not one action per CVE.')
CVE_IMPACT = (
    'An attacker able to reach this component may be able to exploit one or '
    'more of the listed CVEs, the most severe being {cve}. The precise '
    'consequence depends on the advisory and on which of the listed issues '
    'are genuinely unpatched on this build.')
CVE_SOLUTION = (
    'Confirm the installed build of {product} on this host, then bring it to '
    'a current supported release. A single upgrade clears every CVE listed '
    'against this component. Where the component is no longer supported, plan '
    'replacement or isolate the service from untrusted networks.')
CVE_INSIGHT = (
    'This entry reflects a version comparison, not an exploitation attempt. '
    'Vendors that backport security fixes without changing the advertised '
    'version string will appear vulnerable here even when they are patched. '
    'Validate against the installed build and patch level before scheduling '
    'remediation work.')
CVE_INSIGHT_COARSE = (
    'This entry reflects a version comparison, not an exploitation attempt, '
    'and the match was made against a release line rather than a specific '
    'build. The CVE list below is therefore the full history of that line and '
    'will include issues already fixed on this host. Treat the count as an '
    'upper bound and the component itself, not the individual CVEs, as the '
    'thing to remediate. Confirm the installed build before scheduling work; '
    'vendors that backport fixes without changing the advertised version will '
    'appear here even when fully patched.')


def apply_cve_content(findings):
    for f in findings:
        if f['kb_id'] not in ('service-cve', 'service-cve-unconfirmed'):
            continue
        product = f.get('product') or f.get('version') or f.get('service') or \
            'the detected service'
        cve = f.get('cve') or 'the referenced advisory'
        f.setdefault('summary', '')
        if not f['summary']:
            f['summary'] = CVE_SUMMARY.format(
                product=product, cve=cve, count=f.get('cve_count', 1),
                score=f"{f.get('cvss_v2_score') or 0:.1f}")
        if not f.get('impact'):
            f['impact'] = CVE_IMPACT.format(cve=cve)
        if not f.get('solution'):
            f['solution'] = CVE_SOLUTION.format(product=product, cve=cve)
        if not f.get('solution_type'):
            f['solution_type'] = 'VendorFix'
        if not f.get('affected'):
            f['affected'] = f.get('cpe') or product
        if not f.get('detection_reliability'):
            f['detection_reliability'] = RELIABILITY['banner']
        if not f.get('insight'):
            f['insight'] = (CVE_INSIGHT if f.get('match_precise')
                            else CVE_INSIGHT_COARSE)
        if not f.get('references'):
            refs = [f.get('advisory')] if f.get('advisory') else []
            refs.append(f'https://nvd.nist.gov/vuln/detail/{cve}')
            f['references'] = [r for r in refs if r]
        f['summary_short'] = _short(f['summary'])
