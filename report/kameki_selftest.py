"""Per-engagement configuration for the rules modules' self-test harnesses.

Each rules module can be run directly to re-derive every count it claims from
a real engagement's raw evidence and assert those counts against what was
measured by hand:

    KAMEKI_EXPECTED=~/kameki-expected-local.py python3 report/kameki_rules_eol.py

Both halves of that are per-engagement.  The path points at one assessor's
machine and the counts are one client's estate measured on one date, so
neither belongs in a published repository -- the same reason
``kameki_model.EXPECTED`` loads from the same file rather than shipping in
source.  An earlier revision of these harnesses carried both inline, which is
how an operator's home directory and a file-transfer identifier reached a
public repository.

KAMEKI_EXPECTED is a Python file.  Alongside ``EXPECTED`` it may define
``SELFTEST``::

    SELFTEST = {
        'root':   '/path/to/evidence/%s/kameki-raw-2026-09-24',  # %s = scope
        'today':  '2026-09-24',
        'scopes': ('the first scope', 'the second scope'),
        # kameki_rules_eol
        'records':    {'the first scope': 2936, 'the second scope': 773},
        'os_banners': {'the first scope': 242,  'the second scope': 60},
        # kameki_rules_cleartext: kb_id -> {scope: (findings, hosts)}
        'cleartext':  {'telnet-cleartext-login': {'the first scope': (10, 10)}},
    }

Nothing here is needed to detect anything.  The detection rules themselves
carry no engagement data, and a run of kameKi never reads this file; only
these harnesses do.
"""

import os
import sys

_BASE = ('root', 'today', 'scopes')

_HOWTO = """\
This is the self-test harness for %s.  It re-derives its counts from a real
engagement's raw evidence, so it needs to be told where that evidence is and
what was measured, neither of which ships in this repository.

    KAMEKI_EXPECTED=/path/to/kameki-expected-local.py python3 %s

That file is Python and must define a SELFTEST dict; see the docstring of
report/kameki_selftest.py for its shape.  Missing key(s): %s
"""


def load(*keys):
    """Return the SELFTEST mapping, or exit 2 explaining how to supply it.

    ``keys`` names the harness-specific entries the caller needs on top of
    root/today/scopes, so a half-filled file fails here with a readable
    message instead of deep inside a parser on a path that does not exist.
    """
    who = os.path.basename(sys.argv[0]) or 'a rules module'
    path = os.environ.get('KAMEKI_EXPECTED', '')
    cfg = {}
    if path:
        path = os.path.expanduser(path)
        if not os.path.exists(path):
            sys.exit('KAMEKI_EXPECTED set but not found: %s' % path)
        ns = {}
        with open(path, encoding='utf-8') as fh:
            exec(compile(fh.read(), path, 'exec'), ns)        # noqa: S102
        loaded = ns.get('SELFTEST')
        if isinstance(loaded, dict):
            cfg = loaded

    missing = [k for k in _BASE + tuple(keys) if not cfg.get(k)]
    if missing:
        sys.stderr.write(_HOWTO % (who, who, ', '.join(missing)))
        raise SystemExit(2)

    # Resolve the evidence directories here. A path that does not exist makes
    # every parser return nothing, and the harness then fails on a count
    # assertion reading ('the first scope', 0) -- which looks like a detection
    # regression and is not one. Say what is actually wrong.
    absent = [cfg['root'] % scope for scope in cfg['scopes']
              if not os.path.isdir(cfg['root'] % scope)]
    if absent:
        sys.exit('evidence directory not found:\n  ' + '\n  '.join(absent))
    return cfg
