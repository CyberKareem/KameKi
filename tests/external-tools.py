#!/usr/bin/env python3
"""Every external tool invocation closes stdin.

The ProjectDiscovery tools read standard input even when -l or -i has named an
input file, and when stdin is an inherited terminal they block there forever.
Measured on this machine: `dnsx -l hosts.txt -a -silent` and `cdncheck -i
ips.txt` both returned exit 124 under a 15-second timeout with stdin inherited,
and exit 0 with `</dev/null`.

The failure mode is the worst kind. The run does not crash and does not report
an error -- it stops, silently, part way through stage E1, and whatever killed
it returns a success code through the pipeline. The first end-to-end run of the
subcommand hung exactly there and appeared to exit cleanly.

gau is excluded deliberately: it takes its targets ON stdin, so closing it would
break the invocation rather than fix it.
"""

import io
import os
import re
import sys

TOOLS = ('subfinder', 'amass', 'dnsx', 'naabu', 'httpx', 'katana', 'nuclei',
         'tlsx', 'cdncheck', 'gowitness', 'ffuf', 'testssl.sh')
READS_STDIN = ('gau',)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def invocations(path):
    """Yield (line number, tool, the whole logical command)."""
    lines = io.open(path, encoding='utf-8').read().split('\n')
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        tok = stripped.split()[0] if stripped else ''
        if tok in TOOLS and not stripped.startswith('#'):
            j = i
            while j < len(lines) - 1 and lines[j].rstrip().endswith('\\'):
                j += 1
            yield i + 1, tok, '\n'.join(lines[i:j + 1])
            i = j + 1
            continue
        i += 1


def main():
    bad, n = [], 0
    for name in ('lib/external.sh', 'lib/external-assess.sh'):
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            continue
        for lineno, tool, block in invocations(path):
            n += 1
            if '</dev/null' not in block:
                bad.append('%s:%d  %s does not close stdin' % (name, lineno, tool))
        # A tool that takes its input on stdin must not have been closed.
        text = io.open(path, encoding='utf-8').read()
        for tool in READS_STDIN:
            for m in re.finditer(r'^\s*%s\b.*$' % re.escape(tool), text, re.M):
                if '</dev/null' in m.group(0):
                    bad.append('%s  %s reads stdin and must not have it closed'
                               % (name, tool))
    if not n:
        print('        no invocations found, which means this check is not'
              ' looking where the tools are')
        return 1
    if bad:
        for b in bad:
            print('        %s' % b)
        return 1
    print(n)
    return 0


if __name__ == '__main__':
    sys.exit(main())
