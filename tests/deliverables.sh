#!/usr/bin/env bash
# The four client files, and the two things that must never go wrong on the
# way to them.
#
# The first is redaction. The adapter is where the engagement password is
# removed; it also derives files the generator reads but kameKi never writes.
# An early version of this integration skipped it, and produced a report with
# no hostnames and a quarter of the findings, built from evidence that still
# carried the credential in cleartext on every line. It is not optional and
# the code must refuse to proceed without it.
#
# The second is the evidence. It is removed only when the deliverables that
# replace it exist. Deleting it after a failed build would leave nothing at
# all.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
T_KB=$(mktemp); trap 'rm -f "$T_KB"' EXIT
ok(){ PASS=$((PASS+1)); printf '  PASS  %-52s %s\n' "$1" "${2:-}"; }
no(){ FAIL=$((FAIL+1)); printf '  FAIL  %-52s expected %s, got %s\n' "$1" "$2" "$3"; }
eq(){ [ "$2" = "$3" ] && ok "$1" "$3" || no "$1" "$2" "$3"; }

echo
echo "the generator ships with the scanner"
for f in report/generate.py report/adapt_kameki_schema.py report/branding.py; do
  [ -f "$f" ] && ok "$f present" || no "$f present" exists missing
done
# Counting the files caught nothing useful and broke every time one was added.
# What matters is that each one parses, carries entries, and that every entry
# has the whole key set -- a truncated knowledge base silently drops findings.
if python3 tests/kb-shape.py > "$T_KB" 2>&1; then
  ok "every knowledge base entry is complete" "$(cat "$T_KB") entries"
else
  no "every knowledge base entry is complete" sound broken
  cat "$T_KB"
fi

echo
echo "no client data ships in it"
# The generator arrived carrying four engagements' data. Checking for it by
# NAME would mean listing those clients in a public test file, which is the
# disclosure the check exists to prevent -- the same trap the runtime
# engagement filter fell into. So the check is structural, and an operator
# who wants the by-name check too can point KAMEKI_PRIOR_CLIENTS at their own
# list of past engagements.
#
# The file set is EVERY tracked text file, not report/ alone. An earlier
# version of these checks looked only at report/*.py and report/kb/*.json,
# and passed on a tree that carried three of one client's live addresses in
# a comment in kameki.sh and a fourth in a fixture under tests/. A guard
# scoped to the directory you remember writing client data into certifies
# the part of the tree nobody was writing it into.
SCAN_LIST=$(git ls-files 2>/dev/null)
[ -n "$SCAN_LIST" ] || SCAN_LIST=$(find . -type f -not -path './.git/*' | sed 's|^\./||')
SCAN_LIST=$(printf '%s\n' "$SCAN_LIST" \
            | grep -vE '\.(ttf|otf|woff2?|png|jpe?g|gif|ico|pdf|xlsx|zip|gz|tar)$')
scan(){ printf '%s\n' "$SCAN_LIST" | tr '\n' '\0' | xargs -0 grep -hoE "$1" 2>/dev/null; }
none(){ [ -z "$2" ] && ok "$1" || no "$1" none "$(printf '%s' "$2" | tr '\n' ' ')"; }
ok "text files scanned" "$(printf '%s\n' "$SCAN_LIST" | grep -c . | tr -d ' ')"

# Host-shaped names are checked by tests/identifiers.py, which uses the same
# BARE_ASSET pattern and vocabulary sets the runtime scrubber does, so there is
# one definition of "this is a machine" rather than two that disagree.
#
# The version that lived here was four bash regexes and it passed on a tree
# holding fifteen hostnames from three engagements. It required a hyphen, so
# four names carrying no separator were invisible; it required upper case, so
# two mixed-case names were; it demanded two characters after the hyphen, so a
# one-character suffix was; and its allowlist matched three role words as
# PREFIXES, which allowed through by name the three hostnames that began with
# them. The names are not repeated here -- a test that lists them is the
# disclosure it exists to prevent, which is the trap the version before it
# fell into by listing clients.
IDOUT=$(mktemp)
if python3 tests/identifiers.py > "$IDOUT" 2>&1; then
  ok "no estate identifier in the knowledge base or generator" "$(cat "$IDOUT") files"
else
  no "no estate identifier in the knowledge base or generator" none "see below"
  cat "$IDOUT"
fi
rm -f "$IDOUT"

if [ -n "${KAMEKI_PRIOR_CLIENTS:-}" ] && [ -f "${KAMEKI_PRIOR_CLIENTS}" ]; then
  LEAKED=""
  while read -r pat; do
    case "$pat" in ''|'#'*) continue ;; esac
    printf '%s\n' "$SCAN_LIST" | tr '\n' '\0' \
      | xargs -0 grep -lqiF -- "$pat" 2>/dev/null && LEAKED="$LEAKED $pat"
  done < "$KAMEKI_PRIOR_CLIENTS"
  none "no prior-engagement identifier anywhere in the tree" "$LEAKED"
else
  ok "prior-engagement check skipped" "set KAMEKI_PRIOR_CLIENTS to enable"
fi

# The pattern this replaces was (10|192\.168|172\.(1[6-9]...))\.[0-9]+\.[0-9]+\.[0-9]+,
# which for its 192.168 and 172.16-31 branches demanded a fifth octet and so
# matched no address in either range at all. Every example in this repository
# is scrubbed to the RFC 5737 documentation ranges, so the rule is simply
# that no private address appears anywhere -- a rule with no exceptions to
# argue about is the only kind that catches the address you did not expect.
RFC1918='\b(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})\b'
none "no private address anywhere in the tree" "$(scan "$RFC1918" | sort -u)"

# There is deliberately no check for a routable address. A dotted quad
# cannot be told from a four-component product version by shape, and this
# knowledge base is full of them -- Oracle 11.2.0.1, WebLogic 12.2.1.3, and
# the literal PCI DSS requirement number 11.3.1.2 all match an IPv4 pattern
# exactly. A check whose allowlist has to absorb that noise gets padded until
# it catches nothing, which is worse than not having it, because it reports
# PASS. The private-address rule above has no exceptions and the hostname
# rule catches the identifier that in practice accompanies an address.

# An absolute path into somebody's home directory says whose laptop this was
# written on, and in one case carried a file-transfer identifier for the
# client evidence itself. /home/u appears inside a reproduced NetExec crash
# message and is synthetic.
none "no operator home directory anywhere in the tree" \
     "$(scan '(/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+)' | grep -vxE '/home/u' | sort -u)"

# The reconciliation data is per-engagement and loads from outside the repo.
grep -q "KAMEKI_EXPECTED" report/kameki_model.py \
  && ok "reconciliation data loads from outside the repo" \
  || no "reconciliation data loads from outside the repo" present absent
eq "EXPECTED ships empty" 1 "$(grep -c '^EXPECTED = {}$' report/kameki_model.py)"

echo
echo "identity is configuration, not source"
grep -q 'branding.LOGO' report/kameki_pdf.py \
  && ok "the logo comes from branding" || no "the logo comes from branding" yes no
# A mark does ship, under branding/, and that is fine because it is opt-in.
# What must stay true is that the generator itself carries none, so no clone
# emits an identity it was not pointed at.
LOGOS=$(find report -name '*.png' 2>/dev/null | wc -l | tr -d ' ')
eq "no logo ships inside the generator" 0 "$LOGOS"
# Selawik is Microsoft's metric-compatible Segoe UI substitute under the SIL
# Open Font License, which permits redistribution; the licence ships with it.
[ -f report/assets/fonts/LICENSE-Selawik.txt ] \
  && ok "the embedded fonts carry their licence" \
  || no "the embedded fonts carry their licence" present missing
python3 - <<'PY' && ok "defaults produce an unbranded report" || no "defaults produce an unbranded report" empty set
import sys
sys.path.insert(0, 'report')
import os
os.environ.pop('KAMEKI_BRANDING', None)
import importlib, branding
importlib.reload(branding)
sys.exit(0 if not branding.FIRM and not branding.CONTACT_EMAIL and not branding.LOGO else 1)
PY

# A branding file that sits beside its logo names it relatively. Resolving
# that against the working directory would find nothing during a run, because
# kameki.sh runs the generator with ( cd "$REPORT_DIR" && python3 generate.py )
# -- the working directory is the installation's report/ -- and the cover would
# come out unmarked without saying why. It resolves against the branding file.
python3 - <<'PY' && ok "a relative logo resolves against the branding file" \
  || no "a relative logo resolves against the branding file" "beside it" elsewhere
import importlib, json, os, sys, tempfile
sys.path.insert(0, os.path.abspath('report'))
home = tempfile.mkdtemp()
open(os.path.join(home, 'mark.png'), 'wb').close()
with open(os.path.join(home, 'b.json'), 'w') as fh:
    json.dump({'logo': 'mark.png'}, fh)
os.environ['KAMEKI_BRANDING'] = os.path.join(home, 'b.json')
os.chdir(tempfile.mkdtemp())        # a working directory that is neither
import branding
importlib.reload(branding)
sys.exit(0 if branding.LOGO == os.path.join(home, 'mark.png') else 1)
PY

# A logo named but absent used to be silent, so an operator found out by
# looking at a finished client PDF.
python3 - <<'PY' && ok "a logo that is not there is reported" \
  || no "a logo that is not there is reported" reported silent
import importlib, io, json, os, sys, tempfile
from contextlib import redirect_stdout
sys.path.insert(0, os.path.abspath('report'))
d = tempfile.mkdtemp()
with open(os.path.join(d, 'b.json'), 'w') as fh:
    json.dump({'logo': 'absent.png'}, fh)
os.environ['KAMEKI_BRANDING'] = os.path.join(d, 'b.json')
buf = io.StringIO()
with redirect_stdout(buf):      # the import loads it; the reload re-runs it
    import branding
    importlib.reload(branding)
sys.exit(0 if 'logo not found' in buf.getvalue() else 1)
PY

# The set that ships has to work from a clone, or it is decoration.
#
# A for-loop over a glob that matches nothing runs zero times, and a suite
# whose assertion never executed still prints PASS at the bottom. That is the
# same shape as the -f-with-a-glob defect this file already carries a lesson
# about: a check that can silently not run certifies nothing. So count them.
_nb=0
for _b in branding/*/branding.json; do
  [ -f "$_b" ] || continue
  _nb=$((_nb+1))
  # Load it the way the real run does: an ABSOLUTE path (build_deliverables
  # anchors it) read from the generator's own working directory, report/,
  # which is the one directory the earlier version of this check never used.
  # Checking the mark with exists() would pass a truncated or placeholder
  # file, so the image is decoded.
  KAMEKI_BRANDING="$PWD/$_b" python3 - <<'PY' && ok "shipped branding resolves its mark" "$_b" \
    || no "shipped branding resolves its mark" "$_b" unresolved
import os, sys
report = os.path.abspath('report')
sys.path.insert(0, report)
os.chdir(report)                      # exactly what kameki.sh:1406 does
import branding
if not (branding.FIRM and branding.CONTACT_EMAIL and branding.LOGO
        and os.path.isfile(branding.LOGO)):
    sys.exit(1)
try:
    from PIL import Image
    Image.open(branding.LOGO).verify()
except ImportError:
    pass                              # Pillow absent: the four-file output is
                                      # disabled anyway, doctor says so
except Exception:
    sys.exit(1)
sys.exit(0)
PY
done
[ "$_nb" -gt 0 ] && ok "a branding set ships to be checked" "$_nb" \
  || no "a branding set ships to be checked" "at least one" 0

# The generator runs from report/, so a RELATIVE branding path -- which is what
# anyone standing in the repository types, and what the README shows -- would
# be looked for under report/ and not found, and the client files would build
# unbranded. build_deliverables anchors it against $PWD first. Run the shipped
# line itself rather than a copy of it, so this cannot pass against a
# re-implementation that has drifted from the script.
_line=$(grep -F 'KAMEKI_BRANDING="$PWD/$KAMEKI_BRANDING"' kameki.sh | head -1)
if [ -z "$_line" ]; then
  no "a relative branding path is anchored to the operator's \$PWD" present absent
else
  _got=$(cd "$(mktemp -d)" && KAMEKI_BRANDING=brand/b.json \
         bash -c "$_line"'; printf "%s|%s" "$PWD" "$KAMEKI_BRANDING"')
  eq "a relative branding path is anchored to the operator's \$PWD" \
     "${_got%%|*}/brand/b.json" "${_got#*|}"
  # And an absolute one is left exactly as given.
  _got=$(cd "$(mktemp -d)" && KAMEKI_BRANDING=/opt/brand/b.json \
         bash -c "$_line"'; printf %s "$KAMEKI_BRANDING"')
  eq "an absolute branding path is left alone" "/opt/brand/b.json" "$_got"
fi

echo
echo "redaction cannot be skipped"
grep -q 'adapt_kameki_schema.py' kameki.sh \
  && ok "the run calls the adapter" || no "the run calls the adapter" yes no
grep -q 'refusing to build a report' kameki.sh \
  && ok "it refuses to build from unredacted evidence" \
  || no "it refuses to build from unredacted evidence" yes no
grep -q 'secret_arg' kameki.sh \
  && ok "the credential file is passed to the adapter" \
  || no "the credential file is passed to the adapter" yes no

echo
echo "the evidence is removed only once it has been replaced"
# The guard is a non-empty DELIVERABLES, which is set only on a successful
# build and cleared when one fails.
grep -q 'if \[ -n "\$DELIVERABLES" \] && \[ "\${KEEP_EVIDENCE:-0}" -eq 0 \]' kameki.sh \
  && ok "deletion requires a successful build" \
  || no "deletion requires a successful build" guarded unguarded
grep -q 'DELIVERABLES=""' kameki.sh \
  && ok "a failed build clears the flag, so nothing is deleted" \
  || no "a failed build clears the flag, so nothing is deleted" yes no
grep -q 'KEEP_EVIDENCE' kameki.sh \
  && ok "KEEP_EVIDENCE retains it" || no "KEEP_EVIDENCE retains it" yes no
# rm with an unset variable is how a cleanup step deletes a filesystem.
grep -q 'rm -rf "${RAW:?}" "${MD:?}"' kameki.sh \
  && ok "the delete refuses to run on an unset path" \
  || no "the delete refuses to run on an unset path" guarded unguarded

echo
echo "nothing a client reads comes from a directory name"
# `--out out` produced AcmeBank-VA-Out-Executive-<stamp>.pdf over the sentence
# "A vulnerability assessment of Acme Bank's Out ran from", and the default run
# produced AcmebankDeliverables, because the scope passed to generate.py was
# the basename of the output directory and the scope becomes the label.
eq "the output basename is not the label" 0 \
   "$(grep -cF 'scope="$(basename "$out")"' kameki.sh | tr -d ' ')"
grep -qF 'scope="engagement"' kameki.sh \
  && ok "the scope is an internal key" || no "the scope is an internal key" fixed derived
grep -qF 'label="Infrastructure"' kameki.sh \
  && ok "a run without --label still has a readable one" \
  || no "a run without --label still has a readable one" yes no
# generate.py runs from the installation directory, so a relative --out would
# write the client's files next to the tool, then the evidence that produced
# them would be deleted and the reported path would be empty.
grep -qF 'out="$PWD/$out"' kameki.sh \
  && ok "a relative output path is anchored where the operator is standing" \
  || no "a relative output path is anchored where the operator is standing" yes no

echo
echo "reconciliation says what it did, not that it passed"
# reconcile() returned only its failure list, so "every assertion passed" and
# "no expectations are recorded for this key" were both the empty list. The
# console printed "all parsing assertions passed" either way, and the client
# README carried a hardcoded "12 reconciliation assertions" -- a document
# telling a client twelve checks had passed when none had been attempted.
grep -qF 'ReconcileResult' report/kameki_model.py \
  && ok "reconcile reports how many assertions ran" \
  || no "reconcile reports how many assertions ran" yes no
eq "the assertion count is not hardcoded" 0 \
   "$(grep -cF 'n_assertions=12' report/generate.py | tr -d ' ')"
eq "the console no longer claims a pass unconditionally" 0 \
   "$(grep -cF 'reconciliation: all parsing assertions passed' report/generate.py | tr -d ' ')"
grep -qF 'NOT RECONCILED' report/generate.py \
  && ok "an unreconciled build says so" || no "an unreconciled build says so" yes no
grep -qF '_TRACEABILITY_UNRECONCILED' report/generate.py \
  && ok "the client README has a separate unreconciled wording" \
  || no "the client README has a separate unreconciled wording" yes no
# The key has to be reachable from the command line or it can never be set.
# -- or grep reads the pattern as its own option.
grep -qF -- '--expect)  expect=' kameki.sh \
  && ok "the reconciliation key can be supplied" \
  || no "the reconciliation key can be supplied" yes no

echo
echo "a missing library is a skipped report, never a failed scan"
grep -q 'report_deps_ok' kameki.sh \
  && ok "the libraries are checked before use" || no "the libraries are checked before use" yes no
grep -q 'the evidence is intact' kameki.sh \
  && ok "a failed build says the evidence survived" \
  || no "a failed build says the evidence survived" yes no

printf '\n  %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
