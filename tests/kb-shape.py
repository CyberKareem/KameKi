#!/usr/bin/env python3
"""Every knowledge-base entry carries its whole key set, and every file parses.

A hardcoded count of files lived here and caught nothing: it broke whenever a
file was added and passed whenever one was truncated. The failure that actually
matters is an entry missing a field, because the generator renders what it finds
and a finding with no solution, no impact or no evidence reference ships looking
complete.
"""

import glob
import io
import json
import os
import sys

# Required of every entry, because the generator cannot render a finding
# without them and a missing one ships a document that looks complete.
REQUIRED = ('id', 'name', 'severity', 'summary', 'cvss_v2_score',
            'cvss_v3_score')

# Required of a MATERIAL finding only. A coverage statement has no weakness to
# remediate, no CWE to classify it under and no vector to score, and demanding
# those of it would fail the build on correct data -- which is how a check gets
# switched off. 80 existing entries are legitimately in this position.
REQUIRED_MATERIAL = ('impact', 'solution', 'solution_type',
                     'detection_result_tpl', 'cvss_v3_vector')

# The parsing specification is prose for an implementer, not findings.
NOT_FINDINGS = ('parse-spec.json',)

BANDS = (('HIGH', 7.0), ('MEDIUM', 4.0), ('LOW', 0.0))


def band(score):
    for name, floor in BANDS:
        if score >= floor:
            return name
    return 'LOW'


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    bad, n = [], 0
    files = sorted(glob.glob(os.path.join(root, 'report', 'kb', '*.json')))
    if not files:
        print('  no knowledge base files found')
        return 1
    for path in files:
        rel = os.path.relpath(path, root)
        try:
            data = json.load(io.open(path, encoding='utf-8'))
        except Exception as exc:
            bad.append('%s does not parse: %s' % (rel, exc))
            continue
        entries = data.get('entries')
        if entries is None:
            bad.append('%s has no entries key' % rel)
            continue
        if not entries and os.path.basename(path) not in NOT_FINDINGS:
            bad.append('%s carries no entries' % rel)
            continue
        for e in entries:
            n += 1
            eid = e.get('id', '<no id>')
            missing = [k for k in REQUIRED if not str(e.get(k, '')).strip()
                       and e.get(k) != 0 and e.get(k) != 0.0]
            if missing:
                bad.append('%s: %s missing %s' % (rel, eid, ', '.join(missing)))
                continue
            try:
                v2 = float(e.get('cvss_v2_score', 0) or 0)
                v3 = float(e.get('cvss_v3_score', 0) or 0)
            except (TypeError, ValueError):
                bad.append('%s: %s has a non-numeric score' % (rel, eid))
                continue
            top = max(v2, v3)
            want = band(top)
            if e.get('severity') != want:
                bad.append('%s: %s is %s but its top score %.1f is %s'
                           % (rel, eid, e.get('severity'), top, want))
            if top > 0:
                gaps = [k for k in REQUIRED_MATERIAL if not str(e.get(k, '')).strip()]
                if gaps:
                    bad.append('%s: %s scores %.1f but has no %s'
                               % (rel, eid, top, ', '.join(gaps)))
                v = str(e.get('cvss_v3_vector', ''))
                if not v.startswith('CVSS:3'):
                    bad.append('%s: %s scores %.1f with no CVSS:3.x vector'
                               % (rel, eid, top))
    if bad:
        for b in bad:
            print('        %s' % b)
        return 1
    print(n)
    return 0


if __name__ == '__main__':
    sys.exit(main())
