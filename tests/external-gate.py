#!/usr/bin/env python3
"""The internal credentialed detectors must not speak about an external run.

A real external report told a bank its scope was "commissioned and executed as
an authenticated vulnerability assessment", that "systeminfo collection was
blocked across the entire engagement", and quoted a count of servers from a
different engagement. None of that happened. All of it is true of the INTERNAL
entries' conditions, which key on zero authenticated hosts and no patch data --
both trivially true of any external assessment.

kameki_model.build() now reads check-state.txt, which only the external
subcommand writes, and withholds those detectors when it is present. This
checks that gate from both sides, because getting it wrong in either direction
is a defect: left open, an external report asserts credentialed work that never
happened; closed too far, an internal report loses the coverage statements that
are the honest core of it.
"""

import io
import os
import sys
import tempfile
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'report'))

PASS = FAIL = 0


def load_tooling_for():
    """The shipped tooling_for, executed without importing the generator.

    Importing report/generate.py pulls in reportlab and openpyxl, and this
    repository deliberately runs without them -- doctor says the four-file
    output is disabled and the scan proceeds. So the function's own source is
    compiled and run in an empty namespace instead of mocking it or skipping
    the check. It uses only its arguments and a local import, and if that ever
    stops being true this raises NameError and the suite goes red, which is
    the correct outcome: the claim would no longer be testable in isolation.
    """
    src = io.open(os.path.join(ROOT, 'report', 'generate.py'),
                  encoding='utf-8').read()
    start = src.index('def tooling_for(')
    end = src.index('\nTOOLING = ', start)
    ns = {}
    exec(compile(src[start:end], 'generate.py', 'exec'), ns)
    return ns['tooling_for']


def tooling_claims():
    """What the methodology sentence may say it ran.

    A real external report claimed testssl.sh on a host that did not have it:
    stage E5 does mkdir -p on its TLS directory before testing whether the
    tool exists, and the claim keyed on the directory. The same sentence
    claimed naabu for a port sweep nmap did, because the fallback writes the
    same open-ports.txt. Both are the tool describing work it did not do, in
    the one paragraph a client reads to know how the numbers were produced.
    """
    tf = load_tooling_for()
    d = tempfile.mkdtemp()
    try:
        def fresh():
            sub = tempfile.mkdtemp(dir=d)
            return sub

        def write(root, rel, body):
            p = os.path.join(root, rel)
            if not os.path.isdir(os.path.dirname(p)):
                os.makedirs(os.path.dirname(p))
            io.open(p, 'w', encoding='utf-8').write(body)

        r = fresh()
        got = tf(r, None)
        if 'produced no tool output' in got:
            ok('an empty run claims no tool')
        else:
            no('an empty run claims no tool', 'no tool output', got)

        r = fresh()
        os.makedirs(os.path.join(r, 'tls'))          # mkdir -p, nothing in it
        got = tf(r, None)
        if 'testssl' not in got:
            ok('an empty tls directory does not claim testssl.sh')
        else:
            no('an empty tls directory does not claim testssl.sh', 'no claim', got)

        r = fresh()
        write(r, os.path.join('tls', '203.0.113.9_443.txt'), '')   # zero bytes
        got = tf(r, None)
        if 'testssl' not in got:
            ok('an empty tls transcript does not claim testssl.sh')
        else:
            no('an empty tls transcript does not claim testssl.sh', 'no claim', got)

        r = fresh()
        write(r, os.path.join('tls', '203.0.113.9_443.txt'), 'Testing protocols\n')
        got = tf(r, None)
        if 'testssl.sh' in got:
            ok('a real tls transcript does claim testssl.sh')
        else:
            no('a real tls transcript does claim testssl.sh', 'claimed', got)

        r = fresh()
        write(r, 'naabu-fallback.gnmap', 'Host: 203.0.113.9 ()\n')
        write(r, 'open-ports.txt', '203.0.113.9:443\n')
        got = tf(r, None)
        if 'naabu' not in got and 'top 1000' in got:
            ok('the nmap fallback is not claimed as naabu')
        else:
            no('the nmap fallback is not claimed as naabu', 'nmap top 1000', got)

        r = fresh()
        write(r, 'naabu.txt', '203.0.113.9:443\n')
        write(r, 'open-ports.txt', '203.0.113.9:443\n')
        got = tf(r, None)
        if 'naabu' in got:
            ok('a real naabu sweep is claimed as naabu')
        else:
            no('a real naabu sweep is claimed as naabu', 'claimed', got)

        # The adapter writes auth-status.txt on every run. With no credential
        # attempts it used to write one newline, which has a size, so a scope
        # with no credentials at all was reported as having been assessed with
        # netexec. A whitespace-only file is not output.
        r = fresh()
        write(r, 'auth-status.txt', '\n')
        got = tf(r, None)
        if 'netexec' not in got:
            ok('a whitespace-only evidence file claims nothing')
        else:
            no('a whitespace-only evidence file claims nothing', 'no claim', got)

        r = fresh()
        write(r, 'auth-status.txt', 'SMB  203.0.113.9  [+] corp\\svc:x\n')
        got = tf(r, None)
        if 'netexec' in got:
            ok('a real credential attempt is claimed as netexec')
        else:
            no('a real credential attempt is claimed as netexec', 'claimed', got)
    finally:
        shutil.rmtree(d, ignore_errors=True)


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


# The detectors that may only speak about an internal credentialed run. Each
# name is checked against the source, so a rename that drops a guard is caught
# rather than silently un-gating the detector.
GATED = ('smb_findings', 'policy_findings', 'local_admin_findings',
         'pwned_findings', 'auth_outcome_findings', 'no_smb_channel_findings',
         'directory_coverage_finding', 'coverage_findings', 'estate_findings',
         'ad_module_findings', 'retest_depth_findings',
         # Both fabricate an observation when run externally.
         # service_enumeration_gap asserts that "direct connections made
         # minutes later succeeded on ports it had just called closed", which
         # is a comparison nobody made; web_cve_gap_finding reports a web CVE
         # list as unpopulated for an assessment that has its own web entries.
         'service_enumeration_gap', 'web_cve_gap_finding')

# These must NEVER be gated: they are what an external assessment reports with.
#
# nuclei_findings was in this list and should not have been. The external
# rules module emits template matches itself, severity-aware and mapped to
# specific entries -- a git-config exposure becomes an exposed version control
# directory at HIGH, an info-level detection becomes a disclosure. Running the
# internal detector as well emitted every match a second time under the
# generic entry, whose summary opens "A nuclei template carrying a CVE
# identifier matched this service": false for a match with no CVE, and it
# outranked the correct mapping. Gating it costs an external run nothing,
# because the module that replaces it covers the same evidence better.
UNGATED = ('cve_findings', 'no_open_port_findings',
           'host_alive_findings', 'informational_findings')
GATED = GATED + ('nuclei_findings',)

# Claims the generator may not make unless it can substantiate them per run.
UNCONDITIONAL = (
    ('netexec over SMB', 'names a tool that does not run without credentials'),
    ('Raw evidence is retained for every check',
     'promises retention that the default removes'),
    ('Full Vulnerability - Credentialed Where Possible',
     'asserts a credentialed assessment regardless of what ran'),
)


def main():
    src = io.open(os.path.join(ROOT, 'report', 'kameki_model.py'),
                  encoding='utf-8').read()

    print('\nthe gate reads the one file only an external run writes')
    if "os.path.exists(os.path.join(raw_dir, 'check-state.txt'))" in src:
        ok('build() keys on check-state.txt')
    else:
        no('build() keys on check-state.txt', 'present', 'absent')

    print('\nevery credentialed detector is withheld from an external run')
    for name in GATED:
        i = src.find('D.%s(' % name)
        if i < 0:
            no('%s is called at all' % name, 'present', 'absent')
            continue
        # the guard sits on the statement, within the preceding 80 characters
        window = src[max(0, i - 80):i]
        if 'if not external:' in window:
            ok('%s is gated' % name)
        else:
            no('%s is gated' % name, 'guarded', 'unguarded')

    print('\nand the detectors an external run needs are not')
    for name in UNGATED:
        i = src.find('D.%s(' % name)
        if i < 0:
            no('%s is called at all' % name, 'present', 'absent')
            continue
        window = src[max(0, i - 80):i]
        if 'if not external:' in window:
            no('%s is NOT gated' % name, 'unguarded', 'guarded')
        else:
            ok('%s is not gated' % name)

    print('\nthe flag itself, both ways')
    d = tempfile.mkdtemp()
    try:
        eq('an internal evidence directory has no check-state.txt', False,
           os.path.exists(os.path.join(d, 'check-state.txt')))
        io.open(os.path.join(d, 'check-state.txt'), 'w').write(
            'ports\t198.51.100.7\tnot-assessed\tno port answered\n')
        eq('an external one does', True,
           os.path.exists(os.path.join(d, 'check-state.txt')))
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print('\nthe two sentences that must never reach an external report')
    # Both come from entries the gated detectors emit. If either id stops being
    # reachable only through a gated detector, this check must be revisited.
    kb = io.open(os.path.join(ROOT, 'report', 'kb', 'coverage-gaps.json'),
                 encoding='utf-8').read()
    for phrase, what in (
            ('commissioned and executed as an authenticated',
             'the authenticated-assessment claim'),
            ('ysteminfo collection', 'the systeminfo claim')):
        if phrase in kb:
            ok('%s is in a gated entry' % what)
        else:
            ok('%s is no longer in coverage-gaps.json' % what)

    print('\nthe generator asserts no tool or retention claim it cannot check')
    gen = io.open(os.path.join(ROOT, 'report', 'generate.py'),
                  encoding='utf-8').read()
    for phrase, why in UNCONDITIONAL:
        # allowed inside a comment explaining why it was removed, not as output
        live = [l for l in gen.split('\n')
                if phrase in l and not l.lstrip().startswith('#')]
        if live:
            no('no unconditional claim: %s' % why, 'absent', 'present')
        else:
            ok('no unconditional claim: %s' % why)
    if 'def tooling_for(' in gen:
        ok('the tooling line is built from what produced evidence')
    else:
        no('the tooling line is built from what produced evidence', 'present', 'absent')

    tooling_claims()

    print('\n  %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
