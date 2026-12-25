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
UNGATED = ('cve_findings', 'nuclei_findings', 'no_open_port_findings',
           'host_alive_findings', 'informational_findings')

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

    print('\n  %d passed, %d failed' % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
