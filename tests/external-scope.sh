#!/usr/bin/env bash
# The gate that decides what the external subcommand is allowed to probe.
#
# A domain in scope does not put its addresses in scope. A published name
# routinely resolves to a CDN edge, a SaaS tenant or a shared host that the
# client does not own and cannot authorise, and probing those is outside the
# engagement. So ext_scope admits an address only when the operator declared it:
# a literal host, inside a declared network, or nothing.
#
# Everything here must FAIL CLOSED. A malformed address, a short address, an
# empty string and an IPv6 address are all "not in scope", because the cost of
# a wrong answer in this direction is scanning somebody who did not ask.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  PASS  %-50s %s\n' "$1" "${2:-}"; }
no(){ FAIL=$((FAIL+1)); printf '  FAIL  %-50s expected %s, got %s\n' "$1" "$2" "$3"; }
eq(){ [ "$2" = "$3" ] && ok "$1" "$3" || no "$1" "$2" "$3"; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
RAW="$T/raw"; mkdir -p "$RAW"
# shellcheck source=/dev/null
. lib/external.sh

echo
echo "an address is in scope only when it was declared"
printf '198.51.100.0/24\n203.0.113.128/25\n192.0.2.7/32\n' > "$T/nets.txt"
chk(){ ext_ip_in_nets "$1" "$T/nets.txt" && echo in || echo out; }
eq "inside a declared /24"                  "$(chk 198.51.100.17)"   in
eq "the /24 network address"                "$(chk 198.51.100.0)"    in
eq "the /24 broadcast address"              "$(chk 198.51.100.255)"  in
eq "one past the /24"                       "$(chk 198.51.101.1)"    out
eq "inside the upper /25"                   "$(chk 203.0.113.200)"   in
eq "the /25 boundary"                       "$(chk 203.0.113.128)"   in
eq "one below the /25 boundary"             "$(chk 203.0.113.127)"   out
eq "an exact /32"                           "$(chk 192.0.2.7)"       in
eq "the /32's neighbour"                    "$(chk 192.0.2.8)"       out
eq "an address in no declared network"      "$(chk 198.18.0.1)"      out

echo
echo "and it fails closed on anything it cannot parse"
eq "an octet above 255"                     "$(chk 198.51.100.256)"  out
eq "three octets"                           "$(chk 198.51.100)"      out
eq "five octets"                            "$(chk 198.51.100.1.1)"  out
eq "letters"                                "$(chk 198.51.100.x)"    out
eq "empty"                                  "$(chk '')"              out
eq "whitespace"                             "$(chk ' ')"             out
eq "IPv6 against a v4 network"              "$(chk 2001:db8::1)"     out
# A /0 would admit the entire internet. It is honoured, because an operator who
# writes 0.0.0.0/0 has said something explicit, but nothing else may widen.
printf '0.0.0.0/0\n' > "$T/all.txt"
ext_ip_in_nets 198.18.0.1 "$T/all.txt" && ok "an explicit 0.0.0.0/0 admits everything" \
  || no "an explicit 0.0.0.0/0 admits everything" in out
printf '198.51.100.0/33\n' > "$T/bad.txt"
ext_ip_in_nets 198.51.100.1 "$T/bad.txt" && no "a prefix over /32 admits nothing" out in \
  || ok "a prefix over /32 admits nothing"
# A typo in a prefix must not be reinterpreted into something that admits
# hosts. /abc admits nothing at all, including the network address itself.
printf '198.51.100.0/abc\n' > "$T/bad2.txt"
ext_ip_in_nets 198.51.100.1 "$T/bad2.txt" && no "an unparseable prefix admits nothing" out in \
  || ok "an unparseable prefix admits nothing"
ext_ip_in_nets 198.51.100.0 "$T/bad2.txt" && no "not even its own network address" out in \
  || ok "not even its own network address"
# A bare address with no prefix is still an exact host match.
printf '192.0.2.7\n' > "$T/bare.txt"
ext_ip_in_nets 192.0.2.7 "$T/bare.txt" && ok "a bare address matches exactly" \
  || no "a bare address matches exactly" in out
ext_ip_in_nets 192.0.2.8 "$T/bare.txt" && no "a bare address matches nothing else" out in \
  || ok "a bare address matches nothing else"

echo
echo "integer conversion"
i(){ ext_ip2int "$1" 2>/dev/null || echo ERR; }
eq "0.0.0.0"              "$(i 0.0.0.0)"          0
eq "0.0.0.1"              "$(i 0.0.0.1)"          1
eq "255.255.255.255"      "$(i 255.255.255.255)"  4294967295
eq "198.51.100.1"         "$(i 198.51.100.1)"     3325256705
eq "rejects an octet over 255" "$(i 1.2.3.256)"   ERR
eq "rejects letters"      "$(i 1.2.3.x)"          ERR
eq "rejects a short form" "$(i 1.2.3)"            ERR

echo
echo "state is recorded in three values, never two"
: > "$RAW/check-state.txt"
ext_state content https://web-01.example done 'canary 200 -> 200'
ext_state content https://web-02.example not-assessed 'canary fell from 200 to 403'
ext_state ports 198.51.100.9 not-assessed 'no port answered'
eq "one line per check per asset" 3 "$(grep -c . "$RAW/check-state.txt")"
eq "assessed checks are distinguishable" 1 "$(awk -F'\t' '$3=="done"' "$RAW/check-state.txt" | grep -c .)"
eq "unassessed checks carry a reason" 2 \
   "$(awk -F'\t' '$3=="not-assessed" && $4!=""' "$RAW/check-state.txt" | grep -c .)"
# The property that matters: nothing in the file can be read as "assessed and
# clean" without the word being there.
eq "no state is silently empty" 0 "$(awk -F'\t' '$3==""' "$RAW/check-state.txt" | grep -c .)"

echo
echo "a response that means a control stopped us"
for c in 429 406 503; do
  ext_blocked_code "$c" && ok "$c is treated as blocked" || no "$c is treated as blocked" yes no
done
for c in 200 301 401 404 500; do
  ext_blocked_code "$c" && no "$c is not treated as blocked" no yes || ok "$c is not treated as blocked"
done


echo
echo "a scanner that did not run is not a host that did not answer"
# These produce the same empty file and mean opposite things. Reporting the
# second as the first told a client that three live addresses, one of them a
# production mail server with a PTR record, were decommissioned.
S=$(mktemp -d)
mkdir -p "$S/bin" "$S/raw"
printf '#!/bin/sh\nexit 1\n' > "$S/bin/naabu"; chmod +x "$S/bin/naabu"
printf '198.51.100.7\n' > "$S/scope.txt"
( cd "$S" && PATH="$S/bin:$PATH" EXT_DISCOVER=0 EXT_AMASS=0 \
    timeout 90 bash "$OLDPWD/kameki.sh" external --org T --scope scope.txt \
    --safe --out out ) > "$S/log" 2>&1 || true
grep -q 'NOTHING was scanned' "$S/log" \
  && ok "a failing scanner says nothing was scanned" \
  || no "a failing scanner says nothing was scanned" present absent
grep -q 'do not report this scope' "$S/log" \
  && ok "and says not to report the scope" \
  || no "and says not to report the scope" present absent
# -f does not work with a glob: it tests the literal pattern unless the shell
# happens to expand it to exactly one path, so with no match or several this
# assertion silently did not run. Resolve the path first, then test it.
CS=""
for _c in "$S"/kameki-ext-raw-*/check-state.txt; do
  [ -f "$_c" ] && { CS="$_c"; break; }
done
if [ -n "$CS" ]; then
  grep -q 'PORT SCANNER DID NOT RUN' "$CS" \
    && ok "and the per-asset state records which it was" \
    || no "and the per-asset state records which it was" present absent
else
  no "and the per-asset state records which it was" "a check-state.txt" "none written"
fi
# The opposite case must NOT claim the scanner failed.
printf '#!/bin/sh\nexit 0\n' > "$S/bin/naabu"
rm -rf "$S"/kameki-ext-raw-* "$S/out" "$S/log"
( cd "$S" && PATH="$S/bin:$PATH" EXT_DISCOVER=0 EXT_AMASS=0 \
    timeout 90 bash "$OLDPWD/kameki.sh" external --org T --scope scope.txt \
    --safe --out out ) > "$S/log" 2>&1 || true
grep -q 'NOTHING was scanned' "$S/log" \
  && no "a scanner that ran and found nothing says so instead" absent present \
  || ok "a scanner that ran and found nothing says so instead"
grep -q 'filtering device' "$S/log" \
  && ok "and warns that filtering looks identical" \
  || no "and warns that filtering looks identical" present absent

# The scan type is passed explicitly, never left to a default. naabu's default
# has been both SYN and CONNECT across releases and also varies with privilege,
# so a run that does not say which it used cannot report which it used -- and a
# SYN sweep on a NAT'd virtual interface reads every port as filtered, which is
# a live estate reported as dead.
printf '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s/naabu.argv"\nexit 0\n' "$S" > "$S/bin/naabu"
chmod +x "$S/bin/naabu"
scan_type_of(){ # run with the given flags, echo the -s value naabu received
  rm -f "$S/naabu.argv"; rm -rf "$S"/kameki-ext-raw-* "$S/out"
  ( cd "$S" && PATH="$S/bin:$PATH" EXT_DISCOVER=0 EXT_AMASS=0 \
      timeout 90 bash "$OLDPWD/kameki.sh" external --org T --scope scope.txt \
      --safe --out out "$@" ) > "$S/log" 2>&1 || true
  awk '$0=="-s"{getline; print; exit}' "$S/naabu.argv" 2>/dev/null
}
eq(){ [ "$2" = "$3" ] && ok "$1" "$3" || no "$1" "$2" "$3"; }
eq "the port sweep is a CONNECT scan by default" c "$(scan_type_of)"
eq "--connect states that explicitly" c "$(scan_type_of --connect)"
eq "--syn opts into the raw-socket sweep" s "$(scan_type_of --syn)"
# And the evidence says which, or the report cannot.
grep -rq 'port scan type: s' "$S"/kameki-ext-raw-*/engagement.txt 2>/dev/null \
  && ok "the evidence records which scan type ran" \
  || no "the evidence records which scan type ran" present absent
( cd "$S" && PATH="$S/bin:$PATH" EXT_DISCOVER=0 EXT_SCAN_TYPE=banana \
    timeout 90 bash "$OLDPWD/kameki.sh" external --org T --scope scope.txt \
    --safe --out out ) > "$S/log" 2>&1 || true
grep -q 'not .banana.' "$S/log" \
  && ok "an unknown scan type is refused rather than guessed" \
  || no "an unknown scan type is refused rather than guessed" refused accepted
rm -rf "$S"

echo
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
