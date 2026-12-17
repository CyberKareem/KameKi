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
ok(){ PASS=$((PASS+1)); printf '  PASS  %-52s %s\n' "$1" "${2:-}"; }
no(){ FAIL=$((FAIL+1)); printf '  FAIL  %-52s expected %s, got %s\n' "$1" "$2" "$3"; }
eq(){ [ "$2" = "$3" ] && ok "$1" "$3" || no "$1" "$2" "$3"; }

echo
echo "the generator ships with the scanner"
for f in report/generate.py report/adapt_kameki_schema.py report/branding.py; do
  [ -f "$f" ] && ok "$f present" || no "$f present" exists missing
done
eq "knowledge base entries" 9 "$(ls -1 report/kb/*.json 2>/dev/null | wc -l | tr -d ' ')"

echo
echo "no client data ships in it"
# Every one of these was present when the generator was brought in, and each
# belonged to a real engagement.
LEAKED=""
for p in investbank miskpay misk-pay ist-sy infotec cyberteq ro.va IB-Eservices \
         jtf.com bindar tamkeen IMDAD 'BLUE-' SWIFT1 'INVEST-' 'DC-HQ' 'PERSO-'; do
  grep -rqi -- "$p" report/*.py report/kb/*.json 2>/dev/null && LEAKED="$LEAKED $p"
done
[ -z "$LEAKED" ] && ok "no client identifier in report/" \
                 || no "no client identifier in report/" none "$LEAKED"

IPS=$(grep -rhoE '\b(10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]+\.[0-9]+\.[0-9]+\b' \
      report/*.py report/kb/*.json 2>/dev/null | sort -u | wc -l | tr -d ' ')
eq "no private address in report/" 0 "$IPS"

# The reconciliation data is per-engagement and loads from outside the repo.
grep -q "KAMEKI_EXPECTED" report/kameki_model.py \
  && ok "reconciliation data loads from outside the repo" \
  || no "reconciliation data loads from outside the repo" present absent
eq "EXPECTED ships empty" 1 "$(grep -c '^EXPECTED = {}$' report/kameki_model.py)"

echo
echo "identity is configuration, not source"
grep -q 'branding.LOGO' report/kameki_pdf.py \
  && ok "the logo comes from branding" || no "the logo comes from branding" yes no
LOGOS=$(find report/assets -name '*.png' 2>/dev/null | wc -l | tr -d ' ')
eq "no logo image ships" 0 "$LOGOS"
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
echo "a missing library is a skipped report, never a failed scan"
grep -q 'report_deps_ok' kameki.sh \
  && ok "the libraries are checked before use" || no "the libraries are checked before use" yes no
grep -q 'the evidence is intact' kameki.sh \
  && ok "a failed build says the evidence survived" \
  || no "a failed build says the evidence survived" yes no

printf '\n  %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
