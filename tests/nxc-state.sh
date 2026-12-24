#!/usr/bin/env bash
# Does a NetExec output file carry a verdict, or only a connection banner?
#
# Counting matches in such a file answers "how many hits", never "did this
# check look". A module that crashed, one that was never attempted, and one
# that ran and found nothing all count zero. Reporting the first two as zero
# states an absence of findings where there was an absence of looking.
#
# These cases are the shapes NetExec really produced on engagements, including
# the run that reported nine exploit modules as "clear" and "config failures 0"
# while SMB authentication had failed on all eighteen hosts.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  ok    %s\n' "$1"; }
no(){ FAIL=$((FAIL+1)); printf '  FAIL  %s\n     expected %s, got %s\n' "$1" "$2" "$3"; }

# Load the helpers under test without running the whole script.
eval "$(sed -n '/^gcntvE()/p' kameki.sh)"
eval "$(sed -n '/^nxc_state()/,/^}$/p' kameki.sh)"

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

check(){ # name expected content
  local name="$1" want="$2" body="$3" f="$T/$1.txt"
  printf '%s' "$body" > "$f"
  local got; got=$(nxc_state "$f")
  [ "$got" = "$want" ] && ok "$name" || no "$name" "$want" "$got"
}

echo "nxc_state"

check banner-only bannered 'SMB  198.51.100.1  445  DC01  [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)
SMB  198.51.100.1  445  DC01  [-] corp.local\svc:[REDACTED] STATUS_LOGON_FAILURE
Running nxc against 1 targets
'

check usage-error crashed 'usage: nxc [-M MODULE] [-o MODULE_OPTION ...]
nxc: error: argument -M/--module: invalid choice: '"'"'find-delegation'"'"' (choose from adcs, add-computer)
'

check traceback crashed 'Traceback (most recent call last):
  File "/usr/bin/nxc", line 8, in <module>
FileExistsError: [Errno 17] File exists: '"'"'/home/u/.nxc'"'"'
'

check no-target skipped 'no live host answered on the ldap port, so this protocol was not attempted
'

check no-smb-host skipped 'no SMB host in scope
'

check real-module-output assessed 'SMB  198.51.100.1  445  DC01  [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:corp.local) (signing:True)
SMB  198.51.100.1  445  DC01  [+] corp.local\svc:[REDACTED]
SMB  198.51.100.1  445  DC01  Share           Permissions     Remark
SMB  198.51.100.1  445  DC01  IPC$            READ            Remote IPC
'

check null-bind-is-output assessed 'SMB  198.51.100.1  445  DC01  [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:corp.local) (signing:True) (Null Auth:True)
SMB  198.51.100.1  445  DC01  [+] corp.local\:
'

check empty-file bannered ''

got=$(nxc_state "$T/does-not-exist.txt")
[ "$got" = missing ] && ok absent-file || no absent-file missing "$got"

# A crash must win over everything else in the file: NetExec prints the banner
# for hosts it reached before the invocation was rejected, and a file that
# contains both has still not produced a verdict.
check crash-beats-banner crashed 'SMB  198.51.100.1  445  DC01  [*] Windows Server 2022 Build 20348 x64 (name:DC01)
usage: nxc [-M MODULE]
nxc: error: argument -M/--module: invalid choice: '"'"'gone'"'"'
'

printf '\n  %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
