#!/usr/bin/env bash
# A count of zero must never be printed where nothing was counted.
#
# Each case here is a number kameKi really reported on an engagement, next to
# what the evidence behind it actually said. They are regression tests for a
# single class of defect: a counter reading a NetExec file that holds a
# connection banner, a crash, or a placeholder rather than module output, and
# reporting the resulting zero as a finding of absence.
#
# The fixtures are the shapes NetExec produced on that run, reduced to the
# lines that decide each verdict.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  PASS  %-46s %s\n' "$1" "${2:-}"; }
no(){ FAIL=$((FAIL+1)); printf '  FAIL  %-46s expected %s, got %s\n' "$1" "$2" "$3"; }
eq(){ [ "$2" = "$3" ] && ok "$1" "$3" || no "$1" "$2" "$3"; }

eval "$(sed -n '/^gcnt()/p;/^gcnti()/p;/^gcntE()/p;/^gcntiE()/p;/^gcntvE()/p' kameki.sh)"
eval "$(sed -n '/^nxc_state()/,/^}$/p' kameki.sh)"
eval "$(sed -n '/^state_is_measured()/p' kameki.sh)"

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/ad" "$T/mods"

# The LDAP banner NetExec prints on every connection, including ones where the
# bind failed. Note what it says about signing.
cat > "$T/ad/ldap-signing.txt" <<'EOF'
LDAP        198.51.100.20    389   DC01   [*] Windows Server 2022 Build 20348 (name:DC01) (domain:corp.local) (signing:Enforced) (channel binding:No TLS cert)
LDAP        198.51.100.20    389   DC01   [-] corp.local\svc:[REDACTED]
LDAP        198.51.100.21    389   DC02   [*] Windows Server 2022 Build 20348 (name:DC02) (domain:corp.local) (signing:Enforced) (channel binding:No TLS cert)
LDAP        198.51.100.21    389   DC02   [-] corp.local\svc:[REDACTED]
Running nxc against 2 targets
EOF

echo
echo "LDAP signing: a banner is not a verdict"
OLD=$(gcnti 'not enforced\|is not being enforced\|channel binding' "$T/ad/ldap-signing.txt")
eq "the old pattern counted the banner" 2 "$OLD"
NEW=$(grep -v '\[\*\]' "$T/ad/ldap-signing.txt" 2>/dev/null \
      | gcntiE 'signing (is )?not (being )?enforced|signing: *not' || echo 0)
eq "signing not enforced, correctly" 0 "$NEW"
CB=$(gcnti 'channel binding:No TLS cert' "$T/ad/ldap-signing.txt")
eq "no LDAPS certificate, reported separately" 2 "$CB"
eq "and the file never held a verdict" bannered "$(nxc_state "$T/ad/ldap-signing.txt")"

# ldap-checker's real output, so the fix must still find a genuine finding.
cat > "$T/ad/ldap-signing-real.txt" <<'EOF'
LDAP        198.51.100.20    389   DC01   [*] Windows Server 2019 Build 17763 (name:DC01) (domain:corp.local) (signing:None) (channel binding:Never)
LDAP        198.51.100.20    389   DC01   [+] corp.local\svc:[REDACTED]
LDAP        198.51.100.20    389   DC01   LDAP signing NOT enforced
EOF
REAL=$(grep -v '\[\*\]' "$T/ad/ldap-signing-real.txt" 2>/dev/null \
       | gcntiE 'signing (is )?not (being )?enforced|signing: *not' || echo 0)
eq "a real verdict is still counted" 1 "$REAL"
eq "and that file reads as assessed" assessed "$(nxc_state "$T/ad/ldap-signing-real.txt")"

echo
echo "Delegation: an invalid module is not a finding"
cat > "$T/ad/delegation.txt" <<'EOF'
usage: nxc [-M MODULE] [-o MODULE_OPTION [MODULE_OPTION ...]]
nxc: error: argument -M/--module: invalid choice: 'find-delegation' (choose from adcs, daclread, enum_trusts, maq)
EOF
eq "the old pattern counted the error text" 1 "$(gcnti 'delegation' "$T/ad/delegation.txt")"
eq "the file is a crash, not a result" crashed "$(nxc_state "$T/ad/delegation.txt")"
eq "find-delegation is no longer invoked" 0 "$(gcnt -- '-M find-delegation' kameki.sh)"

echo
echo "Exploit modules: clear means assessed and clean"
cat > "$T/mods/zerologon.txt" <<'EOF'
SMB         198.51.100.20    445   DC01   [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)
SMB         198.51.100.20    445   DC01   [-] corp.local\svc:[REDACTED] STATUS_LOGON_FAILURE
Running nxc against 1 targets
EOF
eq "no VULNERABLE line, so the count is zero" 0 \
   "$(gcntiE 'VULNERABLE|is vulnerable' "$T/mods/zerologon.txt")"
eq "but the module never ran, so it is not clear" bannered \
   "$(nxc_state "$T/mods/zerologon.txt")"
state_is_measured "$(nxc_state "$T/mods/zerologon.txt")" \
  && no "a bannered module is not reportable" "not measured" "measured" \
  || ok "a bannered module is not reportable"

echo
echo "End of life: a guess tail is not a fingerprint"
cat > "$T/services.txt" <<'EOF'
Nmap scan report for 198.51.100.20
Running: Microsoft Windows 2022
Aggressive OS guesses: Microsoft Windows Server 2022 (96%), Microsoft Windows 10 1607 (88%), Microsoft Windows Server 2008 or 2008 Beta 3 (87%), Microsoft Windows Vista Home Premium SP1 (86%)
Nmap scan report for 198.51.100.30
Running: Microsoft Windows 2008
Aggressive OS guesses: Microsoft Windows Server 2008 R2 (97%)
EOF
EOL_RE='Windows (Server )?(XP|Vista|7|8|2000|2003|2008|2012)|Ubuntu (1[0-6]|18)\.|CentOS [5-7]|Debian [5-9] '
eq "the pattern matches lines in both guesses and answers" 3 \
   "$(gcntiE "$EOL_RE" "$T/services.txt")"
# The old alternation needed the version right after "Windows ", so it never
# matched a Server edition at all -- a false negative beneath the false
# positives.
printf 'Running: Microsoft Windows Server 2008 R2\n' > "$T/srv.txt"
eq "Windows Server 2008 R2 was previously missed" 0 \
   "$(gcntiE 'Windows (XP|Vista|7|8|2003|2008|2012)' "$T/srv.txt")"
eq "and is now caught" 1 "$(gcntiE "$EOL_RE" "$T/srv.txt")"
awk -v re="$EOL_RE" '
  /^Nmap scan report for/ { ip=$NF; gsub(/[()]/,"",ip); next }
  /^(Running|OS details|Service Info):/ { if (ip != "" && $0 ~ re) print ip "\t" $0; next }
  /^Aggressive OS guesses:/ {
    if (ip == "") next
    line=$0; sub(/^Aggressive OS guesses: */,"",line)
    split(line, parts, ","); top=parts[1]
    if (top ~ /\(9[5-9]%\)|\(100%\)/ && top ~ re) print ip "\t" "top guess " top
  }' "$T/services.txt" | sort -u > "$T/eol-os.txt"
eq "only the genuinely old host survives" 1 \
   "$(awk -F'\t' '{print $1}' "$T/eol-os.txt" | sort -u | grep -c .)"
eq "and it is the right one" "198.51.100.30" \
   "$(awk -F'\t' '{print $1}' "$T/eol-os.txt" | sort -u | tr -d '\n')"
# One host may contribute more than one line of evidence (a committed answer
# and a high-confidence top guess); the host COUNT above is what gets
# reported. What matters here is that every line starts with the IP, so the
# risk score can attribute it.
ANCHORED=$(gcnt '^198\.51\.100\.30	' "$T/eol-os.txt")
[ "$ANCHORED" -ge 1 ] && ok "every line is keyed by host, so risk scoring matches" "$ANCHORED" \
  || no "every line is keyed by host, so risk scoring matches" ">=1" "$ANCHORED"
eq "no line lacks a host key" 0 \
   "$(gcntvE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+	' "$T/eol-os.txt")"

echo
echo "Authentication: a [+] is not always a logon"
cat > "$T/auth-smb.txt" <<'EOF'
SMB         198.51.100.20    445   DC01   [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:corp.local)
SMB         198.51.100.20    445   DC01   [+] corp.local\:
SMB         198.51.100.30    445   FS01   [+] corp.local\svc:[REDACTED]
SMB         198.51.100.40    445   APP1   [+] Enumerated users of local groups: Administrators
SMB         198.51.100.50    445   APP2   [+] WORKGROUP\guest:
EOF
eq "the old parse accepted all four" 4 \
   "$(grep '\[+\]' "$T/auth-smb.txt" | awk '{print $2}' | sort -uV | grep -c .)"
cat > "$T/parse.awk" <<'EOA'
  /\[\+\]/ {
    tok=""
    for (i=1; i<=NF; i++) if ($i == "[+]" && i < NF) { tok=$(i+1); break }
    if (tok == "") next
    if (tok !~ /[\\:]/) next
    split(tok, c, ":"); principal=c[1]
    n=split(principal, d, "\\")
    user = (n > 1) ? d[n] : principal
    if (user != "") print $2
  }
EOA
GOT=$(awk -f "$T/parse.awk" "$T/auth-smb.txt" | sort -uV | tr '\n' ',' | sed 's/,$//')
eq "a null bind is rejected, a named account kept" "198.51.100.30,198.51.100.50" "$GOT"

echo
echo "Risk scoring: score the condition, not the mention"
cat > "$T/null-session.txt" <<'EOF'
SMB         198.51.100.20    445   DC01   [*] Windows Server 2022 Build 20348 x64 (name:DC01) (signing:True) (SMBv1:False) (Null Auth:True)
SMB         198.51.100.30    445   FS01   [*] Windows Server 2022 Build 20348 x64 (name:FS01) (signing:True) (SMBv1:False)
SMB         198.51.100.3     445   OLD    [*] Windows Server 2022 Build 20348 x64 (name:OLD) (signing:True) (SMBv1:False)
EOF
hit(){ local ip="$1" re; re=$(printf '%s' "$ip" | sed 's/\./\\./g')
       gcntE "(^|[[:space:]])${re}[[:space:]].*Null Auth:True" "$T/null-session.txt"; }
eq "a host that permits a null session scores" 1 "$(hit 198.51.100.20)"
eq "a host merely present does not" 0 "$(hit 198.51.100.30)"
# 198.51.100.3 is a prefix of 198.51.100.30: unanchored matching scored it from its
# neighbour's line, and on one estate that gave points to hosts never probed.
eq "an unanchored prefix no longer matches" 0 "$(hit 198.51.100.3)"
OLDWAY=0; grep -q "198.51.100.3" "$T/null-session.txt" && OLDWAY=1
eq "the old substring match did fire on it" 1 "$OLDWAY"

printf '\n  %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
