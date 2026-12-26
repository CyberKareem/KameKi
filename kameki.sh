#!/usr/bin/env bash
#
#  kameki.sh  -  Authenticated vulnerability assessment, self provisioning
#
#  Subcommands:
#    install            install every dependency (needs internet)
#    install --bundle F install from an offline bundle (no internet)
#    install --external install the external assessment tools (Go binaries)
#    update             refresh templates, CVE data and definitions
#    bundle             build an offline bundle at the office
#    doctor             diagnose what is missing or broken, including auth
#    preflight          test credential formats safely against one host
#    run                run the assessment (default)
#    report             build the four client deliverables from evidence
#    external --org X --scope F --authorization R
#                       assess the internet-facing estate, ending in the
#                       same four files. Needs --scope and, unless --safe,
#                       an --authorization reference written into the
#                       evidence. A declared address or network is probed;
#                       anything a name resolves to that you did not declare
#                       is recorded as out of scope, never as clean.
#                       --rate, --http-rate, --max-assets and --max-inscope are
#                       flags because sudo may drop the environment entirely,
#                       which loses a rate limit silently.
#                       The port sweep is a CONNECT scan by default. --syn is
#                       faster over 65535 ports but needs a raw socket, and on
#                       a NAT'd virtual interface (WSL2, some VM networking)
#                       the reply can fail to reach it, so every port reads
#                       filtered and a live estate looks dead. --connect states
#                       the default explicitly.
#    cleanup            shred credentials and remove artifacts
#
#  Needs nmap, nxc, python3 and jq. No server, no daemon, no feed sync.
#
#  Always: Windows patch level from Microsoft's own data, Active Directory
#  assessment, configuration audit, TLS, web, SNMP, CISA KEV correlation,
#  attack path derivation, risk scoring, and a self check on its own
#  authentication depth.
#
#  Typical first use:
#    ORG='Acme Bank' sudo ./kameki.sh run   # scan, then the four files
#    ./kameki.sh report --raw kameki-raw-2026-01-02 --org 'Acme Bank'
#
#    ./kameki.sh install                   # at the office, with internet
#    ./kameki.sh bundle                    # build the portable bundle
#    # carry bundle to client, then on their machine:
#    ./kameki.sh install --bundle kameki-bundle-*.tar.gz
#    ./kameki.sh preflight                 # confirm credential format
#    ./kameki.sh run
#    ./kameki.sh cleanup                   # before you leave site
#
set -uo pipefail

# The scan needs root for nmap's raw sockets, but pipx installs nxc and wes
# into the INVOKING user's ~/.local/bin, and the WES definitions, the KEV
# cache and the shell history all live in that user's home. Under sudo, PATH
# and HOME point at root, so those tools report missing, the caches look
# absent, and cleanup scrubs root's history instead of the one where the
# credentials were actually typed. Re-point both at the invoking user so a
# privileged run sees exactly what an unprivileged one does.
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
  _KAMEKI_UH=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
  if [ -n "${_KAMEKI_UH:-}" ] && [ -d "${_KAMEKI_UH:-/nonexistent}" ]; then
    [ -d "$_KAMEKI_UH/.local/bin" ] && PATH="$_KAMEKI_UH/.local/bin:$PATH"
    HOME="$_KAMEKI_UH"
    export PATH HOME
  fi
  unset _KAMEKI_UH
fi

VERSION="2.0"
DATE=$(date +%F)
STAMP=$(date +"%Y-%m-%d %H:%M:%S %Z")
RAW="kameki-raw-${DATE}"
MD="kameki-${DATE}.md"
RUN_NAME="kameki-${DATE}-$$"
T0=$(date +%s)

# ---- tunables -------------------------------------------------------
PROFILE="${PROFILE:-standard}"
# The client's name, which goes on the cover of the four deliverables. With
# none, the run still produces its own report and evidence and says how to
# build the deliverables afterwards.
ORG="${ORG:-}"
LABEL="${LABEL:-}"
EXPECT="${EXPECT:-}"
REPORT="${REPORT:-1}"
# The raw evidence is removed once the deliverables that cite it exist. Set
# this to keep it: the citations in those files point at it, and a PCI
# assessor may ask to see it.
KEEP_EVIDENCE="${KEEP_EVIDENCE:-0}"
JOBS="${JOBS:-16}"
NXC_THREADS="${NXC_THREADS:-32}"
NMAP_RATE="${NMAP_RATE:-2000}"
HOST_TIMEOUT="${HOST_TIMEOUT:-20m}"
RESUME="${RESUME:-0}"
DEPTH_WARN="${DEPTH_WARN:-3}"      # authenticated findings per host below which we warn
KEV_URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Microsoft's own security data, as the Windows patch engine. One ~20 MB
# JSON per month over plain HTTPS, which is the point: the Greenbone feed is
# several GB over rsync/873 that a filtering client network kills, and its
# Windows content is a year stale regardless -- the newest Windows
# cumulative-update check in the community feed is dated 2025-10-15, and
# Server 2022 has two checks in total.
#
# Each document states, per CVE, the exact OS build that fixes it. Windows
# 10, 11 and Server 2016+ ship cumulative updates, so comparing the build a
# host reports against the build Microsoft requires IS the supersedence
# check: no version ranges, no CPE matching, nothing copied to the target.
MSRC_API="${MSRC_API:-https://api.msrc.microsoft.com/cvrf/v3.0/cvrf}"
MSRC_MONTHS="${MSRC_MONTHS:-6}"
MSRC_DIR="${MSRC_DIR:-$HOME/.kameki-msrc}"
MSRC_DB="${MSRC_DB:-$HOME/.kameki-msrc/patch-table.json}"

# ---- optional LLM annotation layer ----------------------------------
#  Any OpenAI compatible /v1/chat/completions endpoint: Ollama, vLLM,
#  LM Studio, llama.cpp server. Local by default and gated otherwise,
#  because scan data contains a client's internal network topology,
#  hostnames, patch state and directory structure.
#
#    LLM_ENDPOINT=http://localhost:11434/v1 LLM_MODEL=qwen2.5:72b ./kameki.sh run
#
#  The layer annotates findings the scanners produced. It never creates
#  findings, and the deterministic report is always written first.
LLM_ENDPOINT="${LLM_ENDPOINT:-}"
LLM_MODEL="${LLM_MODEL:-}"
LLM_KEY="${LLM_KEY:-}"
LLM_ALLOW_EXTERNAL="${LLM_ALLOW_EXTERNAL:-0}"
LLM_MAX_CALLS="${LLM_MAX_CALLS:-60}"
LLM_TIMEOUT="${LLM_TIMEOUT:-120}"

NUCLEI_VER="${NUCLEI_VER:-3.4.10}"
NUCLEI_URL="https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VER}/nuclei_${NUCLEI_VER}_linux_amd64.zip"
TESTSSL_REPO="https://github.com/drwetter/testssl.sh"
NETEXEC_REPO="git+https://github.com/Pennyw0rth/NetExec"

RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; CYN=$'\e[36m'; DIM=$'\e[2m'; RST=$'\e[0m'
info(){ echo "${GRN}[+]${RST} $*"; }
warn(){ echo "${YEL}[!]${RST} $*"; }
err(){  echo "${RED}[-]${RST} $*"; }
step(){ echo; echo "${CYN}── $* ${RST}"; }
dim(){  echo "${DIM}    $*${RST}"; }
# Report a captured failure. A tool that fails silently is worse than one
# that fails loudly, because the blank line reads as a display bug rather
# than a missing message, so silence is named as silence.
say_err(){   # $1: captured output, $2.. a hint to print when it is empty
  if [ -n "${1:-}" ]; then printf '%s\n' "$1" | tail -8 | sed 's/^/      /'
  else shift; dim "the command printed nothing."; [ $# -gt 0 ] && dim "$*"; fi
}
have(){ command -v "$1" >/dev/null 2>&1; }

# The bundle is gzip. It used to be zstd, and zstd is itself one of the
# packages a filtering apt mirror will not give you -- the bundle carried
# zstd's own .deb, which is no help when you need zstd to open the bundle to
# reach it. On a live PCI engagement that shut the escape hatch. Extraction
# still accepts the older .tar.zst bundles: GNU tar sniffs the compression,
# so one plain `tar -xf` reads both.
tar_in(){       # $1 archive, rest: passed to tar -> extract, whatever it is
  local a="$1"; shift
  case "$a" in
    *.zst|*.tzst)
      have zstd || {
        err "this bundle is zstd-compressed and zstd is not installed"
        dim "either: sudo apt install zstd -y"
        dim "or rebuild the bundle with a newer kameki, which uses gzip for the"
        dim "outer archive precisely so this cannot happen on a client box"
        return 1
      } ;;
  esac
  tar -xf "$a" "$@"
}
KAMEKI_RAW="${KAMEKI_RAW:-https://raw.githubusercontent.com/CyberKareem/KameKi/main}"

# kameki_msrc.py sits beside this script.
KAMEKI_MSRC=""
msrc_py_find(){
  [ -n "$KAMEKI_MSRC" ] && { printf '%s' "$KAMEKI_MSRC"; return 0; }
  local self d c
  self="${BASH_SOURCE[0]:-$0}"
  while [ -L "$self" ]; do
    d=$(dirname -- "$self"); self=$(readlink -- "$self")
    case "$self" in /*) ;; *) self="$d/$self" ;; esac
  done
  d=$(CDPATH= cd -- "$(dirname -- "$self")" 2>/dev/null && pwd -P) || d=""
  for c in "$d/kameki_msrc.py" /opt/kameki/kameki_msrc.py \
           /usr/local/lib/kameki/kameki_msrc.py; do
    [ -f "$c" ] && { KAMEKI_MSRC="$c"; printf '%s' "$c"; return 0; }
  done
  return 1
}
# It needs no third-party library, only python3.
msrc_ready(){ have python3 && msrc_py_find >/dev/null 2>&1 && [ -s "$MSRC_DB" ]; }
msrc_py(){ python3 "$(msrc_py_find)" "$@"; }

# A one-file wget install leaves this behind,
# and then the whole Windows assessment silently falls back to WES-NG alone
# with nothing to say the authoritative check never ran.
fetch_msrc_helper(){
  msrc_py_find >/dev/null 2>&1 && return 0
  local self d
  self="${BASH_SOURCE[0]:-$0}"
  d=$(CDPATH= cd -- "$(dirname -- "$self")" 2>/dev/null && pwd -P) || return 1
  [ -w "$d" ] || return 1
  if   have curl; then curl -fsSL "$KAMEKI_RAW/kameki_msrc.py" -o "$d/kameki_msrc.py" 2>/dev/null
  elif have wget; then wget -qO   "$d/kameki_msrc.py" "$KAMEKI_RAW/kameki_msrc.py" 2>/dev/null
  else return 1
  fi
  if ! { [ -s "$d/kameki_msrc.py" ] \
         && head -1 "$d/kameki_msrc.py" | grep -q 'python' \
         && grep -q 'def main' "$d/kameki_msrc.py"; }; then
    rm -f "$d/kameki_msrc.py"
    return 1
  fi
  KAMEKI_MSRC=""
  msrc_py_find >/dev/null 2>&1
}

# msrc_months N -> the last N months as YYYY-Mon, newest first.
# The current month is published before its Patch Tuesday and is routinely
# almost empty -- 2026-Oct was 9,441 bytes against September's 20,303,321. It
# is still fetched, because kameki_msrc records it as an empty month rather
# than letting it narrow the data window unnoticed.
msrc_months(){
  python3 - "$1" <<'PYMONTHS'
import sys, datetime
n = int(sys.argv[1])
d = datetime.date.today().replace(day=1)
for _ in range(n):
    print("%d-%s" % (d.year, d.strftime("%b")))
    d = (d - datetime.timedelta(days=1)).replace(day=1)
PYMONTHS
}

# Fetch the monthly documents and compile the build table.
msrc_sync(){
  have python3 || { say_err "python3 is needed for the Windows patch engine"; return 1; }
  msrc_py_find >/dev/null 2>&1 || fetch_msrc_helper || {
    say_err "kameki_msrc.py is not beside this script and could not be fetched"
    return 1
  }
  mkdir -p "$MSRC_DIR/cvrf" || return 1
  local m got=0 miss="" url out
  for m in $(msrc_months "$MSRC_MONTHS"); do
    out="$MSRC_DIR/cvrf/$m.json"
    url="$MSRC_API/$m"
    # Short HTTPS requests with no authentication. --max-time is generous
    # because one month is up to 20 MB and a client link is slow.
    if curl -fsSL --retry 3 --retry-delay 2 --max-time 300 \
            -H 'Accept: application/json' "$url" -o "$out.part" 2>/dev/null \
       && [ -s "$out.part" ] \
       && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$out.part" 2>/dev/null
    then mv -f "$out.part" "$out"; got=$((got+1))
    else
      rm -f "$out.part"; miss="$miss $m"
      # A copy from an earlier run is still usable.
      [ -s "$out" ] && got=$((got+1))
    fi
  done
  [ -n "$miss" ] && dim "not fetched:$miss (copies already on disk are still used)"
  [ "$got" -gt 0 ] || { say_err "no MSRC documents available"; return 1; }
  msrc_py build --in "$MSRC_DIR/cvrf" --out "$MSRC_DB" \
    --fetched "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$MSRC_DIR/build.json" 2>&1 || {
      say_err "could not compile the MSRC patch table"
      head -3 "$MSRC_DIR/build.json" | sed 's/^/      /' >&2
      return 1
    }
  return 0
}

# One registry key carries everything the comparison needs:
# CurrentBuildNumber, UBR, ProductName and InstallationType.
#
# InstallationType is the host's own word for whether it is a Server or a
# Client, and that is what decides which cumulative line applies. Base build
# 26100 is shared by Windows 11 24H2 and Windows Server 2025, and in September
# 2026 they required revision 9445 and 33438 respectively -- so guessing wrong
# does not just mislabel the host, it invents a missing patch.
WIN_CV_KEY='HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

# win_facts HOST -> "base|ubr|kind|product|method" on stdout, 1 if nothing
# could be read. Several transports are tried, because command execution over
# SMB is the first thing EDR blocks and this scan has already seen hosts
# authenticate and then return nothing. Which transport worked is recorded:
# PCI DSS 11.3.1.2.a asks for the collection method per host, not only the
# finding it produced.
win_facts(){
  local h="$1" raw="" m="" try=""
  for try in smb-reg smb-ps wmi-reg; do
    case "$try" in
      smb-reg) raw=$(timeout 90 nxc smb "$h" -u "$U" -p "$P" \
                       -x "reg query \"$WIN_CV_KEY\"" 2>/dev/null) ;;
      smb-ps)  raw=$(timeout 90 nxc smb "$h" -u "$U" -p "$P" \
                       -X "Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object CurrentBuildNumber,UBR,ProductName,InstallationType | Format-List" 2>/dev/null) ;;
      wmi-reg) have nxc && raw=$(timeout 90 nxc wmi "$h" -u "$U" -p "$P" \
                       -x "reg query \"$WIN_CV_KEY\"" 2>/dev/null) || raw="" ;;
    esac
    raw=$(printf '%s\n' "$raw" \
          | sed -E 's/^(SMB|WMI)[[:space:]]+[^[:space:]]+[[:space:]]+[0-9]+[[:space:]]+[^[:space:]]+[[:space:]]+//' \
          | grep -v '^\[')
    if printf '%s' "$raw" | grep -qiE 'CurrentBuildNumber|CurrentBuild|UBR'; then
      m="$try"; break
    fi
    raw=""
  done
  [ -n "$raw" ] || return 1
  # The registry text travels in the environment, NOT on stdin: `python3 -`
  # reads the program from stdin, and the heredoc below already occupies it,
  # so anything piped in is silently discarded and the parse sees nothing.
  WIN_FACTS_RAW="$raw" python3 - "$m" <<'PYFACTS'
import os, re, sys
body = os.environ.get("WIN_FACTS_RAW", "")
method = sys.argv[1]


def grab(name):
    # reg query prints "NAME    REG_DWORD    0x1234"; PowerShell's Format-List
    # prints "Name : value". Accept either, and read hex as hex -- UBR comes
    # back as a REG_DWORD, so reading 0x1234 as decimal would understate the
    # patch level and invent missing updates.
    # (.+?) not (\S+): ProductName is "Windows Server 2022 Standard", four
    # words, and a single-token capture matches nothing at all rather than
    # matching part of it -- so the host's product, and with it the
    # client/server fallback, silently went missing.
    m = re.search(r'^\s*%s\s*(?::|\s)\s*(?:REG_\w+\s+)?(.+?)\s*$' % name,
                  body, re.I | re.M)
    if not m:
        return None
    value = m.group(1).strip()
    if value.lower().startswith('0x'):
        try:
            return str(int(value, 16))
        except ValueError:
            return None
    return value


base = grab('CurrentBuildNumber') or grab('CurrentBuild')
ubr = grab('UBR')
product = grab('ProductName') or ''
itype = (grab('InstallationType') or '').lower()
if itype.startswith('serv'):
    kind = 'server'
elif itype:
    kind = 'client'
elif 'server' in product.lower():
    kind = 'server'
else:
    kind = ''
if not base:
    sys.exit(1)
print('%s|%s|%s|%s|%s' % (base, ubr or '', kind, product.replace('|', ' '), method))
PYFACTS
}


# Client networks routinely block outbound 80 and 873, and finding that out
# after a long apt run or a 5 GB rsync attempt wastes site time.
net_open(){
  # Bounded by timeout(1) because a blackholed address otherwise stalls for
  # over a minute. Without timeout the probe cannot be bounded, so report
  # reachable rather than risk the stall this check exists to avoid.
  have timeout || return 0
  # /dev/tcp is built into the bash this script already requires, so it needs
  # no extra package and no nc variant that may or may not support -z.
  timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2 && exec 3<&-" >/dev/null 2>&1
}
cnt(){ [ -f "$1" ] || { echo 0; return 0; }
       local n; n=$(grep -c . "$1" 2>/dev/null | head -1 | tr -cd '0-9'); echo "${n:-0}"; }
# count matches safely: always one integer on stdout, never two, never empty.
# `grep -c` prints 0 AND exits 1 on no match, so a bare `|| echo 0` yields "0\n0"
# and every downstream $(( )) fails. head -1 collapses it.
gcnt(){ local n; n=$(grep -c "$@" 2>/dev/null | head -1 | tr -cd '0-9'); echo "${n:-0}"; }
gcnti(){ local n; n=$(grep -ci "$@" 2>/dev/null | head -1 | tr -cd '0-9'); echo "${n:-0}"; }
gcntE(){ local n; n=$(grep -cE "$@" 2>/dev/null | head -1 | tr -cd '0-9'); echo "${n:-0}"; }
gcntiE(){ local n; n=$(grep -ciE "$@" 2>/dev/null | head -1 | tr -cd '0-9'); echo "${n:-0}"; }
# count lines that do NOT match. -c with -v is portable; -q with -v is not.
gcntvE(){ local n; n=$(grep -cvE "$@" 2>/dev/null | head -1 | tr -cd '0-9'); echo "${n:-0}"; }
# grep -cve counts NON-matching lines; used for 'non-blank line count'
nblines(){ local n; n=$(grep -cve '^[[:space:]]*$' "$1" 2>/dev/null | head -1 | tr -cd '0-9'); echo "${n:-0}"; }

# ---------------------------------------------------------------------
#  Did a check actually run?
#
# Counting matches in a NetExec output file answers "how many hits", never
# "did this check look". Those are different questions and the file cannot be
# told apart by a match count: a module that crashed, one that was never
# attempted, and one that ran and found nothing all yield zero.
#
# Reporting the first two as zero states an absence of findings where there
# was an absence of looking. On a real engagement that printed nine exploit
# modules as "clear" and an estate-wide "config failures 0" when SMB
# authentication had failed on every host and not one module had evaluated
# anything.
#
# Stage 3 already makes this distinction for nmap. nxc_state generalises it.
# Echoes exactly one of:
#   missing    - no file
#   skipped    - kameKi never attempted it (no target answered)
#   crashed    - nxc rejected the invocation or died
#   bannered   - nxc connected but produced no module output, which on an
#                authenticated module means the credential never took
#   assessed   - there is real module output, so a count means something
nxc_state(){
  local f="$1"
  [ -f "$f" ] || { echo missing; return 0; }
  [ -s "$f" ] || { echo bannered; return 0; }
  if grep -qiE '^usage: nxc|nxc: error:|^Traceback \(most recent call last\)' "$f" 2>/dev/null; then
    echo crashed; return 0
  fi
  # kameKi's own placeholders, written when a protocol had no target at all.
  if grep -qiE 'no live host answered|no SMB host in scope' "$f" 2>/dev/null; then
    echo skipped; return 0
  fi
  # Strip every line NetExec emits regardless of what the module did: the
  # connection banner, the credential verdict, and the progress bar. Whatever
  # survives is module output.
  #
  # Counted rather than tested with `grep -vq`, because implementations
  # disagree on what -q means alongside -v: GNU grep exits 0 when a line fails
  # to match, ugrep exits on whether anything matched, so the same file
  # classifies differently on two machines. A count has one meaning everywhere.
  local other
  other=$(gcntvE '\[\*\]|\[-\]|Running nxc against|^[[:space:]]*$' "$f")
  if [ "$other" -gt 0 ]; then echo assessed; else echo bannered; fi
}

# True when a state means the check produced a usable verdict.
state_is_measured(){ [ "$1" = assessed ]; }

# How to render a count whose check may not have run. Keeps the numeric
# variable numeric for arithmetic, and gives the report a word for the rest.
state_label(){
  case "$1" in
    assessed) echo "" ;;
    crashed)  echo "not assessed (the check crashed)" ;;
    skipped)  echo "not assessed (no target in scope)" ;;
    missing)  echo "not assessed (no output file)" ;;
    *)        echo "not assessed (no credentialed session)" ;;
  esac
}
pool(){ while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 0.2; done; "$@" & }
finish(){ wait; }
is_done(){ [ "$RESUME" = "1" ] && [ -f "$RAW/.done-$1" ]; }
mark_done(){ touch "$RAW/.done-$1"; }

need_root(){ [ "$(id -u)" -eq 0 ] || { err "this needs root: sudo $0 $*"; exit 1; }; }

# ---------------------------------------------------------------------
#  Bounded nxc, and per-protocol target lists
#
#  A TCP connect to a filtered port does not fail, it blocks on SYN
#  retries, which is over two minutes per host on a default Linux. nxc has
#  no overall wall-clock cap of its own, so pointing five protocols at
#  every live host turns one firewalled segment into a stall of hours with
#  nothing printed. Both halves of that are fixed here: every call is
#  bounded, and each protocol is given only the hosts that answer on its
#  own port.
# ---------------------------------------------------------------------
NXC_CAP="${NXC_CAP:-15m}"
# Stage 10's tools had no bound at all, and testssl.sh with --sneaky is
# deliberately slow. On a filtered network a TLS handshake hangs rather than
# being refused, so one endpoint can hold a worker indefinitely: an eight hour
# Stage 10 on 39 hosts, with nothing on screen, was the result. Every external
# call in that stage is now capped, and anything cut short is recorded rather
# than counted as a clean endpoint.
TLS_CAP="${TLS_CAP:-10m}"      # per TLS endpoint
WEB_CAP="${WEB_CAP:-30m}"      # the whole nuclei run
SNMP_CAP="${SNMP_CAP:-10m}"    # the whole onesixtyone sweep
nxcq(){
  if have timeout; then timeout -k 20 "$NXC_CAP" nxc "$@"; else nxc "$@"; fi
}

proto_list(){   # $1 name, $2.. ports -> writes targets/$1.txt, echoes the count
  local name="$1"; shift
  local out="$RAW/targets/$name.txt" p h
  mkdir -p "$RAW/targets"; : > "$out"
  if [ -s "$RAW/ports/map.txt" ]; then
    for p in "$@"; do
      awk -v w="$p" '{n=split($2,a,",");for(i=1;i<=n;i++) if(a[i]==w) print $1}' \
          "$RAW/ports/map.txt"
    done | sort -uV > "$out"
  fi
  # The port scan can be dropped in transit and report nothing at all while
  # services are in fact listening. Only a COMPLETELY empty map triggers the
  # direct probe: a populated map means the scan worked, and is authoritative
  # about which ports are open. Falling back per protocol instead would spend
  # five seconds a host on every protocol the estate simply does not run.
  if [ ! -s "$out" ] && [ ! -s "$RAW/ports/map.txt" ] && [ -s "$RAW/live.txt" ]; then
    while read -r h; do
      [ -n "$h" ] || continue
      for p in "$@"; do
        if net_open "$h" "$p"; then echo "$h"; break; fi
      done
    done < "$RAW/live.txt" | sort -uV > "$out"
  fi
  cnt "$out"
}

# =====================================================================
#  LLM annotation layer
# =====================================================================
#  Design constraints, deliberate:
#    1. Local endpoints only, unless explicitly overridden. Scan data is
#       a client's internal topology and must not leave their estate.
#    2. The model annotates findings. It cannot create them. Every prompt
#       constrains output to the identifiers supplied.
#    3. The deterministic report is written first and is the deliverable.
#       LLM output is a separate, clearly marked section.
#    4. Responses are cached by content hash, so a rerun on the same data
#       does not re-query and does not drift.

LLM_ON=0
LLM_CALLS=0
LLM_CACHE="$HOME/.kameki-llm-cache"

llm_endpoint_is_local(){
  local h
  h=$(printf '%s' "$1" | sed -E 's#^[a-z]+://##; s#[:/].*$##')
  case "$h" in
    localhost|127.*|::1|0.0.0.0) return 0 ;;
    10.*|192.168.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
    *) return 1 ;;
  esac
}

llm_init(){
  [ -n "$LLM_ENDPOINT" ] || return 1
  if [ -z "$LLM_MODEL" ]; then
    warn "LLM_ENDPOINT set but LLM_MODEL is not, annotation layer disabled"
    return 1
  fi
  have curl || { warn "curl required for the LLM layer"; return 1; }

  if ! llm_endpoint_is_local "$LLM_ENDPOINT"; then
    if [ "$LLM_ALLOW_EXTERNAL" != "1" ]; then
      err "LLM_ENDPOINT is not a local address: $LLM_ENDPOINT"
      dim "scan data contains the client's internal hostnames, addresses,"
      dim "patch state and directory structure. Sending it to a third party"
      dim "processor is very likely outside your engagement terms."
      dim "if you have written authorisation, set LLM_ALLOW_EXTERNAL=1"
      return 1
    fi
    warn "using an EXTERNAL LLM endpoint: $LLM_ENDPOINT"
    warn "client scan data will leave this machine. confirm this is authorised."
  fi

  local probe
  probe=$(curl -s --max-time 15 "${LLM_ENDPOINT%/}/models" \
            ${LLM_KEY:+-H "Authorization: Bearer $LLM_KEY"} 2>&1)
  if ! echo "$probe" | grep -q '"'; then
    warn "LLM endpoint did not respond, annotation layer disabled"
    dim "tried: ${LLM_ENDPOINT%/}/models"
    return 1
  fi
  mkdir -p "$LLM_CACHE"
  LLM_ON=1
  info "LLM annotation layer: $LLM_MODEL at $LLM_ENDPOINT $(llm_endpoint_is_local "$LLM_ENDPOINT" && echo '(local)' || echo '(EXTERNAL)')"
  return 0
}

# llm_ask <system_prompt> <user_prompt>  -> model text on stdout, empty on failure
llm_ask(){
  [ "$LLM_ON" -eq 1 ] || return 1
  if [ "$LLM_CALLS" -ge "$LLM_MAX_CALLS" ]; then return 1; fi

  local sys="$1" usr="$2" key resp body
  key=$(printf '%s\n%s\n%s' "$LLM_MODEL" "$sys" "$usr" | sha256sum | cut -c1-40)
  if [ -f "$LLM_CACHE/$key" ]; then cat "$LLM_CACHE/$key"; return 0; fi

  body=$(jq -n --arg m "$LLM_MODEL" --arg s "$sys" --arg u "$usr" \
    '{model:$m, temperature:0, stream:false,
      messages:[{role:"system",content:$s},{role:"user",content:$u}]}')

  resp=$(curl -s --max-time "$LLM_TIMEOUT" "${LLM_ENDPOINT%/}/chat/completions" \
           -H 'Content-Type: application/json' \
           ${LLM_KEY:+-H "Authorization: Bearer $LLM_KEY"} \
           -d "$body" 2>/dev/null)
  LLM_CALLS=$((LLM_CALLS+1))

  local out
  out=$(printf '%s' "$resp" | jq -r '.choices[0].message.content // empty' 2>/dev/null)
  # strip reasoning blocks some models emit
  out=$(printf '%s' "$out" | sed -E 's/<think>.*<\/think>//g' | sed '/^[[:space:]]*$/d')
  [ -n "$out" ] || return 1
  printf '%s' "$out" > "$LLM_CACHE/$key"
  printf '%s' "$out"
}


# =====================================================================
#  install
# =====================================================================
# ---------------------------------------------------------------------
#  Package manager abstraction
#
#  The installer hardcoded apt-get and dpkg, so on anything that is not
#  Debian-family it ran apt-get, failed with "command not found", and reported
#  a degraded install without saying why. PCI estates are frequently RHEL
#  family, so "install it on the jump host you were given" could not be done
#  at all there.
#
#  Package NAMES differ as much as the managers. Each entry below is the name
#  on that distribution, or empty where no package exists and the tool has to
#  come from pip or a release binary.
pkg_mgr(){
  if   command -v apt-get >/dev/null 2>&1; then echo apt
  elif command -v dnf     >/dev/null 2>&1; then echo dnf
  elif command -v yum     >/dev/null 2>&1; then echo yum
  elif command -v zypper  >/dev/null 2>&1; then echo zypper
  elif command -v pacman  >/dev/null 2>&1; then echo pacman
  elif command -v apk     >/dev/null 2>&1; then echo apk
  else echo none; fi
}

pkg_names(){ # manager -> the system package set for that distribution
  case "$1" in
    apt)    echo "nmap jq gawk curl git zstd unzip python3-pip pipx python3-dev build-essential cargo rustc libpcap-dev onesixtyone poppler-utils" ;;
    dnf|yum) echo "nmap jq gawk curl git zstd unzip python3-pip pipx python3-devel gcc gcc-c++ make cargo rust libpcap-devel poppler-utils" ;;
    zypper) echo "nmap jq gawk curl git zstd unzip python3-pip python3-pipx python3-devel gcc gcc-c++ make cargo rust libpcap-devel poppler-tools" ;;
    pacman) echo "nmap jq gawk curl git zstd unzip python-pip python-pipx base-devel rust libpcap poppler" ;;
    apk)    echo "nmap jq gawk curl git zstd unzip py3-pip py3-pipx python3-dev build-base cargo rust libpcap-dev poppler-utils" ;;
    *)      echo "" ;;
  esac
}

pkg_update(){
  case "$1" in
    apt)     apt-get update -qq ;;
    dnf)     dnf -q makecache ;;
    yum)     yum -q makecache ;;
    zypper)  zypper --non-interactive --quiet refresh ;;
    pacman)  pacman -Sy --noconfirm >/dev/null 2>&1 ;;
    apk)     apk update >/dev/null 2>&1 ;;
    *)       return 1 ;;
  esac
}

pkg_install(){ # manager, then one or more package names
  local m="$1"; shift
  case "$m" in
    apt)     apt-get install -y -qq "$@" >/dev/null 2>&1 ;;
    dnf)     dnf install -y -q "$@" >/dev/null 2>&1 ;;
    yum)     yum install -y -q "$@" >/dev/null 2>&1 ;;
    zypper)  zypper --non-interactive --quiet install "$@" >/dev/null 2>&1 ;;
    pacman)  pacman -S --noconfirm --needed "$@" >/dev/null 2>&1 ;;
    apk)     apk add --quiet "$@" >/dev/null 2>&1 ;;
    *)       return 1 ;;
  esac
}

# onesixtyone is packaged on Debian only; everywhere else SNMP sweeping is
# simply unavailable rather than silently assumed present.
pkg_note(){
  case "$1" in
    apt) : ;;
    none) : ;;
    *) dim "onesixtyone is not packaged here; SNMP default-string sweeping"
       dim "will be skipped unless you install it by hand" ;;
  esac
}

# The external assessment tools. They are Go binaries published as releases
# rather than distribution packages, so they are installed separately and only
# when asked for: an internal credentialed assessment needs none of them, and an
# install that pulled a Go toolchain onto every scan host would be worse than
# the separation.
ext_tools_install(){
  step "External assessment tools"
  local GOBIN="${GOBIN:-/usr/local/bin}"
  if ! have go; then
    err "go is not installed, and these are Go binaries"
    dim "either: $(pkg_mgr >/dev/null 2>&1 && echo "$(pkg_mgr) install golang" || echo 'install golang')"
    dim "or download the release binaries into $GOBIN:"
    dim "  https://github.com/projectdiscovery  (subfinder dnsx naabu httpx nuclei tlsx cdncheck katana)"
    dim "  https://github.com/ffuf/ffuf   https://github.com/sensepost/gowitness"
    dim "doctor will tell you which are still missing"
    return 1
  fi
  local pkg ok=0 bad=0
  for pkg in \
    github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
    github.com/projectdiscovery/httpx/cmd/httpx@latest \
    github.com/projectdiscovery/tlsx/cmd/tlsx@latest \
    github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest \
    github.com/projectdiscovery/katana/cmd/katana@latest \
    github.com/ffuf/ffuf/v2@latest \
    github.com/sensepost/gowitness@latest ; do
    local name="${pkg%@latest}"; name="${name##*/}"
    if GOBIN="$GOBIN" go install "$pkg" >/dev/null 2>&1; then
      printf "    %-14s ok\n" "$name"; ok=$((ok+1))
    else
      printf "    %-14s ${RED}failed${RST}\n" "$name"; bad=$((bad+1))
    fi
  done
  info "installed $ok, failed $bad"
  # naabu needs libpcap headers to build on most distributions. Say so rather
  # than leaving a bare "failed" against the one tool the port stage depends on.
  if ! have naabu; then
    warn "naabu is the port stage's scanner and did not install"
    dim "it needs libpcap headers: apt install libpcap-dev (or libpcap-devel)"
    dim "without it the stage falls back to nmap over the top 1000 ports only,"
    dim "which is a narrower assessment and is recorded as such"
  fi
  [ "$bad" -eq 0 ]
}

cmd_install(){
  local BUNDLE="" EXTERNAL=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --bundle)   BUNDLE="$2"; shift 2 ;;
      --external) EXTERNAL=1; shift ;;
      *) shift ;;
    esac
  done

  step "kameki install  (offline bundle: ${BUNDLE:-none})"
  need_root install
  [ "$EXTERNAL" -eq 1 ] && { ext_tools_install; }

  local OFF=0
  [ -n "$BUNDLE" ] && OFF=1

  if [ "$OFF" -eq 1 ]; then
    [ -f "$BUNDLE" ] || { err "bundle not found: $BUNDLE"; exit 1; }
    local B="/tmp/kameki-bundle-$$"
    mkdir -p "$B"
    info "unpacking bundle"
    if [[ "$BUNDLE" == *.zst ]]; then
      tar_in "$BUNDLE" -C "$B" || exit 1
    else
      tar -xzf "$BUNDLE" -C "$B"
    fi

    if [ -d "$B/deb" ]; then
      info "installing system packages from bundle"
      dpkg -i "$B"/deb/*.deb >/dev/null 2>&1 || apt-get -f install -y >/dev/null 2>&1
    fi
    if [ -d "$B/wheels" ]; then
      info "installing python tools from bundle"
      pip3 install --break-system-packages --no-index --find-links "$B/wheels" netexec wesng >/dev/null 2>&1 \
        || warn "python tool install reported errors"
    fi
    [ -f "$B/nuclei" ]        && { install -m755 "$B/nuclei" /usr/local/bin/nuclei; info "nuclei installed"; }
    [ -d "$B/nuclei-templates" ] && { mkdir -p /root/.local/nuclei-templates; cp -r "$B/nuclei-templates/." /root/.local/nuclei-templates/; info "nuclei templates installed"; }
    [ -d "$B/testssl.sh" ]   && { cp -r "$B/testssl.sh" /opt/; ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh; info "testssl.sh installed"; }
    [ -f "$B/definitions.zip" ] && { cp "$B/definitions.zip" "${SUDO_USER:+/home/$SUDO_USER/}definitions.zip" 2>/dev/null || cp "$B/definitions.zip" /root/; info "WES-NG definitions installed"; }
    [ -f "$B/kev.json" ]     && { cp "$B/kev.json" "${SUDO_USER:+/home/$SUDO_USER/}.kameki-kev.json" 2>/dev/null || cp "$B/kev.json" /root/.kameki-kev.json; info "KEV catalogue installed"; }
    if [ -f "$B/msrc/patch-table.json" ]; then
      _MD="${SUDO_USER:+/home/$SUDO_USER}"; _MD="${_MD:-/root}/.kameki-msrc"
      mkdir -p "$_MD" && cp "$B/msrc/patch-table.json" "$_MD/patch-table.json" \
        && { [ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$_MD" 2>/dev/null; \
             info "Microsoft patch data installed"; }
    fi
    [ -f "$B/kameki_msrc.py" ] && { cp "$B/kameki_msrc.py" "$(dirname -- "${BASH_SOURCE[0]:-$0}")/" 2>/dev/null && info "Windows patch engine installed"; }

    rm -rf "$B"
    info "offline install complete"
    dim "run: $0 doctor"
    return 0
  fi

  # ---- online install
  local DEGRADED=0

  # Check the two egress paths the online install needs before using them.
  if net_open archive.ubuntu.com 80 || net_open deb.debian.org 80 \
     || net_open security.ubuntu.com 80 || net_open mirrors.fedoraproject.org 443 \
     || net_open cdn.redhat.com 443 || net_open pypi.org 443; then :; else
    warn "no outbound access to the distribution mirrors"
    dim "package installation will fail here. build a bundle where you do"
    dim "have internet, then carry it in:"
    dim "  sudo $0 bundle"
    dim "  sudo $0 install --bundle <file>"
    DEGRADED=1
  fi
  local PM; PM=$(pkg_mgr)
  if [ "$PM" = none ]; then
    err "no supported package manager found"
    dim "kameki installs through apt, dnf, yum, zypper, pacman or apk."
    dim "Install these by hand and re-run doctor:"
    dim "  nmap jq gawk curl git python3-pip"
    dim "  pip3 install netexec wesng"
    exit 1
  fi
  info "package manager: $PM"
  pkg_note "$PM"

  info "updating package lists"
  pkg_update "$PM" || { warn "package list update had errors"; DEGRADED=1; }

  info "installing system packages"
  # One call for the whole set is all-or-nothing when a name will not resolve,
  # and returns a single exit code when one download fails. Either way the old
  # code warned once and moved on, so a missing package was only discovered
  # later by doctor. Retry individually and name what is missing.
  local -a SYS_PKGS
  read -r -a SYS_PKGS <<< "$(pkg_names "$PM")"
  local MISSING_PKGS="" pkg
  if ! pkg_install "$PM" "${SYS_PKGS[@]}"; then
    warn "bulk package install failed, retrying one at a time"
    for pkg in "${SYS_PKGS[@]}"; do
      pkg_install "$PM" "$pkg" || MISSING_PKGS="$MISSING_PKGS $pkg"
    done
  fi
  if [ -n "$MISSING_PKGS" ]; then
    warn "could not install:$MISSING_PKGS"
    dim "nmap, jq, gawk and curl are required; the rest are optional"
    dim "install them by hand, or build a bundle where you have internet:"
    dim "  sudo $0 bundle    then on site:  sudo $0 install --bundle <file>"
    DEGRADED=1
  fi

  info "installing python tools"
  local PIPX_HOME_DIR="${SUDO_USER:+/home/$SUDO_USER/.local}"
  # NetExec builds native extensions -- cryptography and pydantic-core need a
  # Rust toolchain and Python headers -- so it fails on a host that has pipx
  # but not build-essential, python3-dev and cargo. Those are now in the
  # package set above. The output used to be discarded, which left a bare
  # "netexec install failed" and nothing to act on; this file's own say_err
  # comment says a tool that fails silently is worse than one that fails
  # loudly, and this was the one place that ignored it.
  local _nxcout=""
  su "${SUDO_USER:-root}" -c "pipx ensurepath" >/dev/null 2>&1 || true
  if ! _nxcout=$(su "${SUDO_USER:-root}" -c "pipx install $NETEXEC_REPO" 2>&1); then
    if ! _nxcout=$(pip3 install --break-system-packages "$NETEXEC_REPO" 2>&1); then
      err "netexec install failed"
      say_err "$_nxcout" "pipx and pip3 both produced no output, which usually means neither is on PATH"
      dim "install it by hand with:"
      dim "  sudo $(pkg_mgr 2>/dev/null || echo apt) install -y pipx git python3-dev build-essential cargo rustc"
      dim "  pipx ensurepath && pipx install $NETEXEC_REPO"
      dim "then: $0 doctor"
    fi
  fi
  su "${SUDO_USER:-root}" -c "pipx install wesng" >/dev/null 2>&1 || \
    pip3 install --break-system-packages wesng >/dev/null 2>&1 || warn "wesng install failed"
  su "${SUDO_USER:-root}" -c "pipx ensurepath" >/dev/null 2>&1 || true

  # The report generator's libraries. Unlike netexec these are imported by a
  # script in this repository rather than run as a command, so pipx is not
  # suitable: they have to be importable by the system python3.
  #
  # Pillow is not optional despite only being used for the logo -- reportlab
  # hands it any PNG with an alpha channel, so a branded cover fails without
  # it. Wheels exist for the common architectures; where they do not, this
  # reports the failure and the scan still works, only without the four
  # client files.
  info "installing report libraries"
  if ! pip3 install --break-system-packages --quiet reportlab openpyxl Pillow \
       >/dev/null 2>&1; then
    if ! pip3 install --quiet reportlab openpyxl Pillow >/dev/null 2>&1; then
      warn "reportlab, openpyxl or Pillow failed to install"
      dim "the scan is unaffected; the four client deliverables will be"
      dim "skipped until these are present. Retry with:"
      dim "  pip3 install reportlab openpyxl Pillow"
      DEGRADED=1
    fi
  fi

  if ! have nuclei; then
    info "installing nuclei $NUCLEI_VER"
    local T; T=$(mktemp -d)
    if curl -sL --max-time 300 -o "$T/n.zip" "$NUCLEI_URL" && unzip -qo "$T/n.zip" -d "$T"; then
      install -m755 "$T/nuclei" /usr/local/bin/nuclei && info "nuclei installed"
    else
      warn "nuclei download failed, get the binary from github.com/projectdiscovery/nuclei/releases"
    fi
    rm -rf "$T"
  fi
  if [ ! -d /opt/testssl.sh ]; then
    info "installing testssl.sh"
    git clone -q --depth 1 "$TESTSSL_REPO" /opt/testssl.sh >/dev/null 2>&1 \
      && ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh && info "testssl.sh installed" \
      || warn "testssl.sh clone failed"
  fi

  # Every data source is refreshed by one pass, so installing and updating
  # cannot drift apart and each result is reported individually.
  cmd_update || DEGRADED=1

  if [ "$DEGRADED" -eq 1 ]; then
    warn "install finished with errors, some components are missing"
  else
    info "install complete"
  fi
  dim "open a new shell for PATH changes, then: $0 doctor"
}

# =====================================================================
#  bundle   (build at the office, carry to site)
# =====================================================================
cmd_bundle(){
  step "Building offline bundle"
  local OUT=""   # set once the archive is written, extension depends on zstd
  local B; B=$(mktemp -d)
  have zstd || dim "zstd absent, the bundle will use gzip and be larger"

  info "collecting python wheels"
  mkdir -p "$B/wheels"
  pip3 download -q -d "$B/wheels" "$NETEXEC_REPO" wesng >/dev/null 2>&1 \
    || warn "wheel download incomplete"

  info "collecting system packages"
  mkdir -p "$B/deb"
  ( cd "$B/deb" && apt-get download nmap jq gawk curl git zstd unzip \
      onesixtyone poppler-utils >/dev/null 2>&1 ) || warn "deb download incomplete"

  if have nuclei; then
    info "including nuclei binary and templates"
    cp "$(command -v nuclei)" "$B/nuclei"
    for d in "$HOME/.local/nuclei-templates" "$HOME/nuclei-templates"; do
      [ -d "$d" ] && { cp -r "$d" "$B/nuclei-templates"; break; }
    done
  fi
  [ -d /opt/testssl.sh ] && { info "including testssl.sh"; cp -r /opt/testssl.sh "$B/"; }
  for f in definitions.zip "$HOME/definitions.zip"; do
    [ -f "$f" ] && { info "including WES-NG definitions"; cp "$f" "$B/definitions.zip"; break; }
  done
  [ -f "$HOME/.kameki-kev.json" ] && cp "$HOME/.kameki-kev.json" "$B/kev.json"

  cp "$0" "$B/kameki.sh"
  if P=$(msrc_py_find); then cp "$P" "$B/kameki_msrc.py"
  else warn "kameki_msrc.py not found, the bundle will have no Windows patch engine"; fi
  # The compiled table is a couple of MB and is the whole Windows patch engine,
  # so it rides along rather than being re-fetched on a network that cannot.
  if [ -s "$MSRC_DB" ]; then
    mkdir -p "$B/msrc"
    cp "$MSRC_DB" "$B/msrc/patch-table.json"
    info "including Microsoft patch data ($(du -h "$MSRC_DB" | cut -f1))"
  else
    warn "no compiled MSRC patch table, the bundle will have no Windows patch engine"
    dim "build it first with: sudo $0 update"
  fi
  cat > "$B/README.txt" <<EOF
kameki offline bundle, built $STAMP

On the target machine:
  sudo ./kameki.sh install --bundle $OUT
  ./kameki.sh doctor
EOF

  info "compressing"
  # Always gzip for the outer archive: it is mostly already-compressed
  # content, so zstd buys little, and it must unpack on a box where zstd may
  # be missing.
  OUT="kameki-bundle-${DATE}.tar.gz"
  tar -czf "$OUT" -C "$B" . && info "bundle: $OUT ($(du -h "$OUT" | cut -f1))"
  rm -rf "$B"
  dim "carry this to site, then: sudo ./kameki.sh install --bundle $OUT"
}

# =====================================================================
#  doctor
# =====================================================================
cmd_doctor(){
  step "kameki doctor  v$VERSION"
  local ISSUES=0

  echo "  tools"
  for t in nmap nxc nuclei jq awk curl; do
    if have "$t"; then printf "    %-14s ok\n" "$t"
    else printf "    %-14s ${RED}missing${RST}\n" "$t"; ISSUES=$((ISSUES+1)); fi
  done
  local WES=""; for c in wes wes.py; do have "$c" && { WES="$c"; break; }; done
  [ -n "$WES" ] && printf "    %-14s ok (%s)\n" "wes" "$WES" || { printf "    %-14s ${RED}missing${RST}\n" "wes"; ISSUES=$((ISSUES+1)); }
  for t in testssl.sh onesixtyone; do
    have "$t" && printf "    %-14s ok\n" "$t" || printf "    %-14s ${YEL}absent (optional)${RST}\n" "$t"
  done
  echo
  echo "  external assessment"
  # Each of these degrades its stage to NOT ASSESSED rather than failing the
  # run. That is the honest behaviour, and it also means an operator can finish
  # a whole external assessment, read a near-empty report, and only discover why
  # by going back through the warnings. doctor says it up front instead.
  local EXTMISS=0
  for t in subfinder dnsx naabu httpx tlsx cdncheck; do
    if have "$t"; then printf "    %-14s ok\n" "$t"
    else printf "    %-14s ${RED}missing${RST}\n" "$t"; EXTMISS=$((EXTMISS+1)); fi
  done
  for t in amass katana ffuf gowitness prowler; do
    have "$t" && printf "    %-14s ok\n" "$t" \
      || printf "    %-14s ${YEL}absent (that stage reports NOT ASSESSED)${RST}\n" "$t"
  done
  if [ "$EXTMISS" -gt 0 ]; then
    printf "    %s\n" "${YEL}$EXTMISS required external tool(s) missing: $0 install --external${RST}"
    ISSUES=$((ISSUES+1))
  fi
  echo
  echo "  deliverables"
  if [ ! -f "$REPORT_DIR/generate.py" ]; then
    printf "    %-14s ${YEL}report/ not found beside kameki.sh${RST}\n" "generator"
  else
    printf "    %-14s ok\n" "generator"
    local _m
    for _m in reportlab openpyxl PIL; do
      if python3 -c "import $_m" >/dev/null 2>&1; then
        printf "    %-14s ok\n" "$_m"
      else
        printf "    %-14s ${YEL}absent, four-file output disabled${RST}\n" "$_m"
      fi
    done
    if [ -n "${KAMEKI_BRANDING:-}" ] && [ -f "${KAMEKI_BRANDING}" ]; then
      printf "    %-14s ok (%s)\n" "branding" "$KAMEKI_BRANDING"
    else
      printf "    %-14s ${YEL}unset, reports carry no firm identity${RST}\n" "branding"
    fi
  fi
  echo
  echo "  data"
  { [ -f definitions.zip ] || [ -f "$HOME/definitions.zip" ]; } && printf "    %-14s ok\n" "wes defs" || printf "    %-14s ${YEL}run: wes --update${RST}\n" "wes defs"
  [ -f "$HOME/.kameki-kev.json" ] && printf "    %-14s ok\n" "KEV" || printf "    %-14s ${YEL}absent${RST}\n" "KEV"
  if msrc_ready; then
    local MW
    MW=$(msrc_py window --db "$MSRC_DB" 2>/dev/null \
         | python3 -c "import json,sys;w=json.load(sys.stdin)['window'];print('%s..%s, %d month(s)' % (w['earliest'],w['latest'],len(w['months_with_windows_data'])))" 2>/dev/null)
    printf "    %-14s ok (%s)\n" "MSRC data" "${MW:-compiled}"
  elif msrc_py_find >/dev/null 2>&1; then
    printf "    %-14s ${YEL}not compiled, run: sudo %s update${RST}\n" "MSRC data" "$0"
    dim "without it Windows patch level is assessed by WES-NG alone, which"
    dim "reports false positives by its own documentation"
  else
    printf "    %-14s ${YEL}kameki_msrc.py is not beside this script${RST}\n" "MSRC data"
  fi

  echo
  echo "  inputs"
  for f in targets.txt user.txt pass.txt; do
    if [ -s "$f" ]; then
      local m; m=$(stat -c '%a' "$f")
      if [ "$f" = "targets.txt" ]; then printf "    %-14s ok (%s lines)\n" "$f" "$(cnt "$f")"
      elif [ "$m" = "600" ]; then printf "    %-14s ok (mode 600)\n" "$f"
      else printf "    %-14s ${YEL}mode %s, run: chmod 600 %s${RST}\n" "$f" "$m" "$f"; fi
    else printf "    %-14s ${RED}missing${RST}\n" "$f"; ISSUES=$((ISSUES+1)); fi
  done
  for f in ssh-user.txt ssh-pass.txt; do
    [ -s "$f" ] && printf "    %-14s ok\n" "$f" || printf "    %-14s ${DIM}absent (optional)${RST}\n" "$f"
  done

  echo
  echo "  network position"
  local MYIP; MYIP=$(ip -4 addr show 2>/dev/null | awk '/inet /{print $2}' | grep -v '^127' | head -3 | tr '\n' ' ')
  printf "    %-14s %s\n" "local addr" "${MYIP:-unknown}"
  if [ -s targets.txt ]; then
    local FIRST; FIRST=$(grep -ve '^\s*$' targets.txt | head -n1)
    if have nmap; then
      local OPEN; OPEN=$(nmap -Pn -p445,3389,22 --host-timeout 20s "$FIRST" 2>/dev/null | grep -c '/open/\|open ')
      printf "    %-14s %s reachable port(s) on %s\n" "reachability" "$OPEN" "$FIRST"
      [ "$OPEN" -eq 0 ] && { warn "    no common ports reachable on the first target"; ISSUES=$((ISSUES+1)); }
    fi
  fi

  echo
  if [ "$ISSUES" -eq 0 ]; then info "no blocking issues. next: $0 preflight"
  else warn "$ISSUES issue(s) to resolve. see above."; fi
  return 0
}

# =====================================================================
#  preflight   (find the working credential format without a spray)
# =====================================================================
cmd_preflight(){
  step "Credential preflight"
  for f in targets.txt user.txt pass.txt; do
    [ -s "$f" ] || { err "missing: $f"; exit 1; }
  done
  have nxc || { err "nxc not installed. run: sudo $0 install"; exit 1; }

  local HOST; HOST=$(grep -ve '^[[:space:]]*$' targets.txt | head -n1)
  local BASE; BASE=$(head -n1 user.txt | tr -d '\r\n')
  local PASS; PASS=$(head -n1 pass.txt | tr -d '\r\n')

  info "probing a single host: $HOST"
  dim "this tries several credential formats against ONE host only"
  dim "at most a handful of failed logins, no estate-wide lockout risk"
  echo

  local BANNER; BANNER=$(nxc smb "$HOST" -u '' -p '' 2>&1 | head -3)
  local DOM;  DOM=$(echo "$BANNER"  | grep -oP '(?<=domain:)[^)]*' | head -1)
  local NAME; NAME=$(echo "$BANNER" | grep -oP '(?<=name:)[^)]*'   | head -1)
  [ -n "$DOM" ]  && info "domain seen on host: $DOM"
  [ -n "$NAME" ] && info "hostname: $NAME"
  echo

  local BARE="${BASE##*\\}"; BARE="${BARE%%@*}"
  local -a FORMATS=("$BASE")
  [ -n "$DOM" ] && FORMATS+=("$DOM\\$BARE" "$BARE@$DOM")
  [ -n "$DOM" ] && FORMATS+=("${DOM%%.*}\\$BARE")
  FORMATS+=("$BARE")

  local WORKING=""
  local -A SEEN=()
  for fmt in "${FORMATS[@]}"; do
    [ -n "${SEEN[$fmt]:-}" ] && continue
    SEEN[$fmt]=1
    printf "    %-34s " "$fmt"
    local OUT; OUT=$(nxc smb "$HOST" -u "$fmt" -p "$PASS" 2>&1)
    if echo "$OUT" | grep -q '\[+\]'; then
      local ADMIN=""; echo "$OUT" | grep -q 'Pwn3d' && ADMIN=" ${CYN}(admin)${RST}"
      echo "${GRN}success${RST}$ADMIN"
      [ -z "$WORKING" ] && WORKING="$fmt"
    else
      local REASON; REASON=$(echo "$OUT" | grep -oE 'STATUS_[A-Z_]+' | head -1)
      echo "${RED}failed${RST} ${DIM}${REASON:-no response}${RST}"
    fi
  done

  echo
  if [ -z "$WORKING" ]; then
    err "no credential format authenticated"
    dim "check the account is enabled and not locked"
    dim "check it has local admin on the target, standard users cannot read patch level"
    dim "if STATUS_LOGON_FAILURE on every format, the password is wrong or expired"
    dim "if STATUS_ACCOUNT_LOCKED_OUT, stop and have the client unlock before retrying"
    return 1
  fi

  info "working format: ${CYN}$WORKING${RST}"

  # does remote execution work? this is what patch level depends on
  printf "    %-34s " "remote command execution"
  local EX; EX=$(nxc smb "$HOST" -u "$WORKING" -p "$PASS" -x 'echo kameki' 2>&1)
  if echo "$EX" | grep -q 'kameki'; then
    echo "${GRN}works${RST}"
  else
    echo "${YEL}blocked${RST}"
    warn "authentication works but remote execution does not"
    dim "patch level cannot be read without it"
    dim "likely EDR or policy. configuration, AD and service checks still run,"
    dim "but this host's patch level will be absent from the report"
  fi

  echo
  if [ "$WORKING" != "$BASE" ]; then
    read -rp "    write '$WORKING' to user.txt? [y/N] " A
    if [ "${A,,}" = "y" ]; then
      printf '%s\n' "$WORKING" > user.txt; chmod 600 user.txt
      info "user.txt updated"
    fi
  fi
  dim "next: $0 run"
}

# =====================================================================
#  cleanup
# =====================================================================
cmd_cleanup(){
  local PURGE=0 KEEP=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --purge) PURGE=1; shift ;;
      --keep-evidence) KEEP=1; shift ;;
      *) shift ;;
    esac
  done

  step "kameki cleanup"
  local SHRED="rm -f"; have shred && SHRED="shred -u -n3"

  echo "  credentials"
  for f in user.txt pass.txt ssh-user.txt ssh-pass.txt; do
    if [ -f "$f" ]; then $SHRED "$f" 2>/dev/null && printf "    %-18s shredded\n" "$f"; fi
  done

  echo
  echo "  credential traces in evidence"
  local N=0
  for d in kameki-raw-*; do
    [ -d "$d" ] || continue
    for f in "$d"/working-creds.txt "$d"/ad/kerberoast-tickets.txt "$d"/ad/asrep-tickets.txt; do
      [ -f "$f" ] && { $SHRED "$f" 2>/dev/null; N=$((N+1)); }
    done
    if [ -d "$d/sysinfo" ]; then
      grep -rl 'Product ID\|Registered Owner' "$d/sysinfo" 2>/dev/null | while read -r x; do
        sed -i '/Product ID/d;/Registered Owner/d' "$x" 2>/dev/null
      done
    fi
  done
  printf "    %-18s %s file(s) removed\n" "hashes/tickets" "$N"

  echo
  echo "  shell history"
  if [ -f "$HOME/.bash_history" ]; then
    local H; H=$(gcntiE 'kameki|nxc ' "$HOME/.bash_history")
    sed -i '/nxc .*-p /d' "$HOME/.bash_history" 2>/dev/null
    printf "    %-18s %s line(s) scrubbed\n" "bash_history" "$H"
  fi

  if [ "$KEEP" -eq 0 ]; then
    echo
    echo "  evidence"
    for d in kameki-raw-*; do
      [ -d "$d" ] || continue
      local SZ; SZ=$(du -sh "$d" 2>/dev/null | cut -f1)
      read -rp "    remove $d ($SZ)? [y/N] " A
      [ "${A,,}" = "y" ] && { rm -rf "$d"; printf "    %-18s removed\n" "$d"; } \
                         || printf "    %-18s kept\n" "$d"
    done
  else
    info "evidence retained (--keep-evidence)"
  fi

  if [ "$PURGE" -eq 1 ]; then
    echo
    warn "--purge removes the installed tooling from this machine"
    read -rp "    proceed? [y/N] " A
    if [ "${A,,}" = "y" ]; then
      need_root cleanup --purge
      rm -rf /opt/testssl.sh /usr/local/bin/nuclei /usr/local/bin/testssl.sh
      su "${SUDO_USER:-root}" -c "pipx uninstall netexec; pipx uninstall wesng" >/dev/null 2>&1
      info "tooling removed"
    fi
  fi

  echo
  info "cleanup complete"
  [ "$KEEP" -eq 1 ] || dim "reports (kameki-*.md) were not touched, remove them manually if needed"
}

# =====================================================================
#  update   (refresh every data source; run at the end of install too)
# =====================================================================
user_home(){
  local h; h=$(getent passwd "${SUDO_USER:-root}" 2>/dev/null | cut -d: -f6)
  [ -n "$h" ] && echo "$h" || echo "${HOME:-/root}"
}

# pipx puts wes in the invoking user's ~/.local/bin, which is not on root's
# PATH during a sudo install. Resolving it only with `command -v` therefore
# found nothing and the definition update was skipped without a word.
find_wes(){
  local uh c; uh=$(user_home)
  for c in "$uh/.local/bin/wes" "$uh/.local/bin/wes.py" wes wes.py; do
    command -v "$c" >/dev/null 2>&1 && { echo "$c"; return 0; }
  done
  return 1
}

cmd_update(){
  local FAILED="" UH WESBIN
  UH=$(user_home)
  step "kameki update  (refreshing every data source)"

  if have nuclei; then
    printf "    %-22s" "nuclei templates"
    if nuclei -update-templates -silent >/dev/null 2>&1; then echo "${GRN}ok${RST}"
    else echo "${YEL}failed${RST}"; FAILED="$FAILED nuclei-templates"; fi
  fi

  if [ -d /opt/testssl.sh/.git ]; then
    printf "    %-22s" "testssl.sh"
    if ( cd /opt/testssl.sh && git pull -q ) >/dev/null 2>&1; then echo "${GRN}ok${RST}"
    else echo "${YEL}failed${RST}"; FAILED="$FAILED testssl.sh"; fi
  fi

  printf "    %-22s" "WES-NG definitions"
  if WESBIN=$(find_wes); then
    # run as the invoking user, from their home, so definitions.zip lands
    # where doctor and the run stage look for it
    if ( cd "$UH" && su "${SUDO_USER:-root}" -c "'$WESBIN' --update" ) >/dev/null 2>&1
    then echo "${GRN}ok${RST}"
    else echo "${YEL}failed${RST}"; FAILED="$FAILED wes-definitions"; fi
  else
    echo "${YEL}wes not installed${RST}"; FAILED="$FAILED wes-definitions"
  fi

  printf "    %-22s" "CISA KEV catalogue"
  if curl -s --max-time 60 -o "$UH/.kameki-kev.json" "$KEV_URL" 2>/dev/null \
     && [ -s "$UH/.kameki-kev.json" ]; then echo "${GRN}ok${RST}"
  else echo "${YEL}failed${RST}"; FAILED="$FAILED kev"; fi

  printf "    %-22s" "MSRC patch data"
  MSRC_DIR="$UH/.kameki-msrc"
  MSRC_DB="$UH/.kameki-msrc/patch-table.json"
  if msrc_sync >/dev/null 2>&1; then
    local MW
    MW=$(msrc_py window --db "$MSRC_DB" 2>/dev/null \
         | python3 -c "import json,sys;w=json.load(sys.stdin)['window'];print('%s..%s' % (w['earliest'],w['latest']))" 2>/dev/null)
    echo "${GRN}ok${RST}${MW:+ ($MW)}"
    [ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$UH/.kameki-msrc" 2>/dev/null
  else echo "${YEL}failed${RST}"; FAILED="$FAILED msrc"; fi

  echo
  if [ -n "$FAILED" ]; then
    warn "not refreshed:$FAILED"
    dim "re-run when you have internet: sudo $0 update"
    return 1
  fi
  info "all data sources current"
  return 0
}

# =====================================================================
#  usage
# =====================================================================
# =====================================================================
#  Deliverables
#
#  kameKi's own report is a working document: it exists to be argued with,
#  and it names the evidence file behind every number. What a client receives
#  is a different artefact, and producing it by hand from the markdown was
#  how the two used to drift apart.
#
#  report/ turns the evidence directory into the four files an external
#  assessment delivers. It needs Python with reportlab, openpyxl and Pillow,
#  which `kameki.sh install` provides; without them this stage is skipped and
#  says so, rather than failing a scan that already succeeded.
# =====================================================================
# Resolved the same way kameki_msrc.py is: follow symlinks, so an install
# that put kameki.sh on PATH still finds the modules beside the real file.
kameki_self_dir(){
  local self d
  self="${BASH_SOURCE[0]:-$0}"
  while [ -L "$self" ]; do
    d=$(dirname -- "$self"); self=$(readlink -- "$self")
    case "$self" in /*) ;; *) self="$d/$self" ;; esac
  done
  CDPATH= cd -- "$(dirname -- "$self")" 2>/dev/null && pwd -P
}
REPORT_DIR="$(kameki_self_dir)/report"
[ -d "$REPORT_DIR" ] || for _c in /opt/kameki/report /usr/local/lib/kameki/report; do
  [ -d "$_c" ] && { REPORT_DIR="$_c"; break; }
done

report_deps_ok(){
  [ -f "$REPORT_DIR/generate.py" ] || return 1
  python3 - <<'PYEOF' >/dev/null 2>&1
import importlib.util as u, sys
sys.exit(0 if all(u.find_spec(m) for m in ('reportlab', 'openpyxl', 'PIL')) else 1)
PYEOF
}

report_missing_note(){
  if [ ! -f "$REPORT_DIR/generate.py" ]; then
    dim "report/ is not present beside kameki.sh, so no deliverables were built"
  else
    warn "python reportlab, openpyxl or Pillow is missing, so the four"
    dim "deliverables were not built. The evidence and the markdown report"
    dim "are complete; install the libraries and run:"
    dim "  $0 report --raw $RAW --org '<Client>'"
    dim "or install them with:  sudo $0 install"
  fi
}

# Build the four deliverables from an evidence directory.
#   $1 evidence dir   $2 output dir   $3 org   $4 label   $5 targets file
build_deliverables(){
  local raw="$1" out="$2" org="$3" label="$4" targets="$5" expect="${6:-}"
  local scope stamp
  # The scope is an INTERNAL key. It names a staging subdirectory and the
  # targets file beside the knowledge base, and a client never sees it. It
  # used to be the basename of the output directory, which put that
  # directory's name on the client's cover: the default run wrote
  # AcmeBank-VA-AcmebankDeliverables-Executive-<stamp>.pdf over the sentence
  # "A vulnerability assessment of Acme Bank's Acmebank Deliverables ran from".
  # What a client sees is the label and nothing else.
  scope="engagement"
  # The engagement label. kameKi scans one scope -- the addresses in
  # targets.txt -- so the default reads as a whole, and --label (or LABEL=)
  # replaces it when the engagement had a name of its own.
  [ -n "$label" ] || label="Infrastructure"
  stamp="$(date +%Y-%m-%dT%H-%M-%S)"
  # generate.py is run from REPORT_DIR, so a relative --out would resolve
  # inside the installation instead of where the operator is standing. On a
  # default run that means the four files land next to the tool, the evidence
  # that produced them is then deleted, and the path reported back is empty.
  case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
  mkdir -p "$out"

  # The same hazard, and the same fix, for the two files the generator reads
  # by environment. Both are resolved inside REPORT_DIR, so a relative path --
  # which is what --branding branding/ejabi/branding.json is, and what anyone
  # standing in the repository would naturally type -- is looked for under
  # report/ and not found. The report then builds unbranded, or with no
  # reconciliation, from a path the operator watched the tool accept.
  case "${KAMEKI_BRANDING:-}" in '' | /*) ;; *) KAMEKI_BRANDING="$PWD/$KAMEKI_BRANDING"; export KAMEKI_BRANDING ;; esac
  case "${KAMEKI_EXPECTED:-}" in '' | /*) ;; *) KAMEKI_EXPECTED="$PWD/$KAMEKI_EXPECTED"; export KAMEKI_EXPECTED ;; esac

  # generate.py expects <root>/<scope>/<raw-name>/ and targets-<scope>.txt
  # beside the knowledge base, so a staging tree is built rather than
  # teaching it a second layout.
  local stage; stage="$(mktemp -d)"
  mkdir -p "$stage/$scope"

  # The adapter is not optional and it is not only a format shim. It is where
  # the engagement password is removed, and it derives files the generator
  # reads but kameKi does not write -- auth-status.txt above all, which is how
  # hosts get their names. Skipping it produced a report with no hostnames and
  # a quarter of the findings, built straight from evidence that still held
  # the credential in cleartext on every line.
  if [ -f "$REPORT_DIR/adapt_kameki_schema.py" ]; then
    local secret_arg=()
    # Defaulted rather than assumed: cmd_run and cmd_report both set PASS_FILE,
    # cmd_external sets its own, and under set -u a caller that sets neither
    # made this an unbound-variable abort AFTER a completed assessment -- the
    # worst place to lose a run.
    [ -n "${PASS_FILE:-}" ] && [ -s "${PASS_FILE}" ] && secret_arg=(--secret "$PASS_FILE")
    # ${a[@]+"${a[@]}"} rather than "${a[@]}": expanding an EMPTY array with
    # the plain form is an unbound-variable error under set -u in bash 3.2,
    # which is what macOS ships. The build failed there for anyone without a
    # password file, and refused with "the adapter produced nothing" -- a
    # message about redaction for what was a shell portability fault.
    python3 "$REPORT_DIR/adapt_kameki_schema.py" "$raw" \
            "$stage/$scope/$(basename "$raw")" ${secret_arg[@]+"${secret_arg[@]}"} \
            2>&1 | sed 's/^/    /'
    if [ ! -d "$stage/$scope/$(basename "$raw")" ]; then
      err "the evidence adapter produced nothing; refusing to build a report"
      dim "from unredacted evidence"
      rm -rf "$stage"; return 1
    fi
  else
    err "report/adapt_kameki_schema.py is missing"
    dim "it performs the credential redaction, so the report is not built"
    rm -rf "$stage"; return 1
  fi
  [ -f "$targets" ] && cp "$targets" "$REPORT_DIR/targets-$scope.txt"

  ( cd "$REPORT_DIR" && python3 generate.py "$scope" \
      --root "$stage" --kb ./kb --out "$out" --stamp "$stamp" \
      --raw "$(basename "$raw")" --org "$org" \
      --label "$label" ${expect:+--expect "$expect"} ) 2>&1 | sed 's/^/    /'
  local rc=${PIPESTATUS[0]}
  rm -rf "$stage"; rm -f "$REPORT_DIR/targets-$scope.txt"
  return "$rc"
}

cmd_report(){
  local raw="" out="" org="" label="" targets="targets.txt" expect="${EXPECT:-}"
  PASS_FILE="${PASS_FILE:-pass.txt}"
  while [ $# -gt 0 ]; do
    case "$1" in
      --raw)     raw="$2"; shift 2 ;;
      --out)     out="$2"; shift 2 ;;
      --org)     org="$2"; shift 2 ;;
      --label)   label="$2"; shift 2 ;;
      --targets) targets="$2"; shift 2 ;;
      --secret)  PASS_FILE="$2"; shift 2 ;;
      --expect)  expect="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  # With no --raw, use the newest evidence directory here.
  [ -z "$raw" ] && raw=$(ls -1d kameki-raw-* 2>/dev/null | sort | tail -1)
  [ -n "$raw" ] && [ -d "$raw" ] || {
    err "no evidence directory found"
    dim "pass one:  $0 report --raw kameki-raw-<date> --org '<Client>'"
    exit 1; }
  [ -n "$org" ] || { err "--org is required: it names the client on the cover"; exit 1; }
  [ -n "$out" ] || out="${org// /-}-deliverables"

  step "Deliverables"
  report_deps_ok || { report_missing_note; exit 1; }
  build_deliverables "$raw" "$out" "$org" "$label" "$targets" "$expect" || {
    err "the deliverables could not be built"; exit 1; }
  info "four files written to $out/"
  exit 0
}

cmd_usage(){
  sed -n '2,${ /^[^#]/q; p; }' "$0" | sed 's/^#//;s/^ //'
  exit 0
}

# =====================================================================
#  dispatch
# =====================================================================
SUB="${1:-run}"
case "$SUB" in
  install)   shift; cmd_install "$@"; exit $? ;;
  update)    shift; cmd_update "$@"; exit $? ;;
  bundle)    shift; cmd_bundle "$@"; exit $? ;;
  doctor)    shift; cmd_doctor "$@"; exit $? ;;
  preflight) shift; cmd_preflight "$@"; exit $? ;;
  report)    shift; cmd_report "$@" ;;
  external)  shift
             # External assessment lives in lib/ because kameki.sh is already at
             # the size where another ten stages would make it unreadable.
             for _l in external external-assess; do
               _p="$(kameki_self_dir)/lib/$_l.sh"
               [ -f "$_p" ] || { err "missing $_p"; exit 1; }
               # shellcheck source=/dev/null
               . "$_p"
             done
             cmd_external "$@" ;;
  cleanup)   shift; cmd_cleanup "$@"; exit $? ;;
  -h|--help|help) cmd_usage ;;
  run)       shift ;;
  *)         : ;;   # bare invocation means run
esac

# =====================================================================
#  R U N
# =====================================================================
case "$PROFILE" in
  quick)    PORTSPEC="--top-ports 1000";  NSE_SET="vuln" ;;
  standard) PORTSPEC="--top-ports 5000";  NSE_SET="vuln,safe" ;;
  deep)     PORTSPEC="-p-";               NSE_SET="vuln,safe" ;;
  *) err "PROFILE must be quick, standard or deep"; exit 1 ;;
esac

# =====================================================================
#  1. Dependency check
# =====================================================================
step "Dependencies"
MISS=0
chk(){ if command -v "$1" >/dev/null 2>&1; then printf "    %-14s ok\n" "$1"; return 0
       else printf "    %-14s MISSING  ->  %s\n" "$1" "$2"; return 1; fi }

# The hint has to name a command the operator can actually run. It said
# "sudo apt install" on every distribution, which is no help on the RHEL-family
# hosts PCI estates tend to standardise on.
_PM=$(pkg_mgr)
case "$_PM" in
  apt)    _INST="sudo apt install -y" ;;
  dnf)    _INST="sudo dnf install -y" ;;
  yum)    _INST="sudo yum install -y" ;;
  zypper) _INST="sudo zypper install -y" ;;
  pacman) _INST="sudo pacman -S --needed" ;;
  apk)    _INST="sudo apk add" ;;
  *)      _INST="install with your package manager:" ;;
esac
chk nmap   "$_INST nmap"                                            || MISS=1
chk nxc    "pipx install git+https://github.com/Pennyw0rth/NetExec"  || MISS=1
chk jq     "$_INST jq"                                              || MISS=1
chk python3 "$_INST python3"                                        || MISS=1
[ "$MISS" -eq 1 ] && { err "Install the core tools above, then re-run."; exit 1; }

# --- optional components
# None of these stop a run. The MSRC build comparison is the authoritative
# source for Windows patch level and needs only python3 and a registry read,
# so WES-NG is a second opinion rather than a requirement -- and exiting 1
# over a missing second opinion is how a usable assessment gets refused.
WES=""; for c in wes wes.py; do command -v "$c" >/dev/null 2>&1 && { WES="$c"; break; }; done
HAVE_TESTSSL=0; HAVE_SNMP=0; HAVE_CURL=0; HAVE_NUCLEI=0; HAVE_WES=0
command -v testssl.sh   >/dev/null 2>&1 && HAVE_TESTSSL=1
command -v onesixtyone  >/dev/null 2>&1 && HAVE_SNMP=1
command -v curl         >/dev/null 2>&1 && HAVE_CURL=1
command -v nuclei       >/dev/null 2>&1 && HAVE_NUCLEI=1
[ -n "$WES" ] && HAVE_WES=1
printf "    %-14s %s\n" "wes" "$([ "$HAVE_WES" -eq 1 ] && echo "ok ($WES)" || echo "absent, MSRC alone")"
printf "    %-14s %s\n" "nuclei" "$([ "$HAVE_NUCLEI" -eq 1 ] && echo "ok" || echo "absent, no web scan")"
echo "    ${DIM}optional: testssl.sh $HAVE_TESTSSL  onesixtyone $HAVE_SNMP${RST}"
[ "$HAVE_WES" -eq 0 ]    && dim "wes missing -> pipx install wesng && wes --update"
[ "$HAVE_NUCLEI" -eq 0 ] && dim "nuclei missing -> github.com/projectdiscovery/nuclei/releases"
RUN_SA=1

# nmap needs raw sockets for the ICMP, ACK and UDP probes in Stage 1 and for
# -sS and -O in Stage 2. Unprivileged it silently falls back to TCP connect,
# so the run undercounts live hosts and skips OS detection while still looking
# like it completed. Say so rather than letting it pass unnoticed.
UNPRIV=0
if [ "$(id -u)" -ne 0 ]; then
  UNPRIV=1
  echo
  err "running without root, the scan cannot proceed:"
  dim "Stage 1 sends ICMP, ACK and UDP pings, which need raw sockets. nmap"
  dim "exits without scanning rather than degrading, so nothing is discovered."
  dim "Stage 2 would also lose -sS and OS detection entirely."
  dim "re-run as: sudo $0 run"
  echo
  exit 1
fi

# =====================================================================
#  2. Inputs
# =====================================================================
for f in targets.txt user.txt pass.txt; do
  [ -s "$f" ] || { err "Missing or empty: $f"; exit 1; }
done
UC=$(nblines user.txt); PC=$(nblines pass.txt)
NTARGETS=$(nblines targets.txt)

if [ "$UC" -eq 1 ] && [ "$PC" -eq 1 ]; then
  U=$(head -n1 user.txt | tr -d '\r\n'); P=$(head -n1 pass.txt | tr -d '\r\n')
  CREDLBL="$U"; MULTI=0
else
  U="user.txt"; P="pass.txt"; CREDLBL="$UC user x $PC pass"; MULTI=1
  # Every supplied pair is tried in turn.
  if [ "$MULTI" -eq 1 ] && [ "$RUN_SA" -eq 1 ]; then
    echo; warn "Multi-credential: $(( UC * PC * NTARGETS )) attempts. This is a spray and can lock accounts."
    read -rp "    Type YES to continue: " C; [ "$C" = "YES" ] || { err "Aborted."; exit 1; }
  fi
fi

SSH_ON=0
if [ -s ssh-user.txt ] && [ -s ssh-pass.txt ]; then
  SU=$(head -n1 ssh-user.txt | tr -d '\r\n'); SP=$(head -n1 ssh-pass.txt | tr -d '\r\n')
  SSH_ON=1
fi
for f in user.txt pass.txt ssh-user.txt ssh-pass.txt; do
  [ -f "$f" ] && [ "$(stat -c '%a' "$f")" != "600" ] && warn "$f is mode $(stat -c '%a' "$f"), run: chmod 600 $f"
done

mkdir -p "$RAW"/{sysinfo,wes,linux,tls,mods,nse,ports,ad}
info "profile $PROFILE   jobs $JOBS   targets $NTARGETS   windows creds $CREDLBL"
[ "$SSH_ON" -eq 1 ] && info "linux creds supplied"

# =====================================================================
#  3. CISA KEV catalogue
# =====================================================================
KEV_FILE="$HOME/.kameki-kev.json"; KEV_OK=0
if [ "$HAVE_CURL" -eq 1 ]; then
  if [ ! -f "$KEV_FILE" ] || find "$KEV_FILE" -mtime +7 2>/dev/null | grep -q .; then
    curl -s --max-time 45 -o "$KEV_FILE.tmp" "$KEV_URL" 2>/dev/null && mv "$KEV_FILE.tmp" "$KEV_FILE" || rm -f "$KEV_FILE.tmp"
  fi
fi
if [ -s "$KEV_FILE" ]; then
  jq -r '.vulnerabilities[].cveID' "$KEV_FILE" 2>/dev/null | sort -u > "$RAW/kev-all.txt"
  [ -s "$RAW/kev-all.txt" ] && KEV_OK=1
fi
[ "$KEV_OK" -eq 1 ] && info "KEV catalogue: $(cnt "$RAW/kev-all.txt") actively exploited CVEs" \
                    || warn "KEV catalogue unavailable, exploitation flags disabled"

# # =====================================================================
#  Stage 1  Discovery
# =====================================================================
step "Stage 1  Discovery"
if is_done discovery; then info "skipped (resume)"; else
  nmap -sn -PE -PP -PM -PS21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,3306,3389,5985,8080 \
       -PA80,443,3389 -PU161 --min-rate "$NMAP_RATE" \
       -iL targets.txt -oG "$RAW/discovery.gnmap" -oN "$RAW/discovery.txt" >/dev/null 2>&1
  if [ ! -s "$RAW/discovery.gnmap" ]; then
    err "discovery produced no output, nmap did not run"
    dim "re-run with: sudo $0 run     and check: ip a"
    exit 1
  fi
  awk '/Up$/{print $2}' "$RAW/discovery.gnmap" | sort -uV > "$RAW/live.txt"
  grep -vxFf "$RAW/live.txt" targets.txt 2>/dev/null | grep -ve '^\s*$' > "$RAW/no-response.txt" || true
  mark_done discovery
fi
LIVE=$(cnt "$RAW/live.txt")
info "live $LIVE of $NTARGETS"
[ "$LIVE" -eq 0 ] && { err "No live hosts. Check network position: ip a"; exit 1; }

# =====================================================================
#  Stage 2  Port and service scan   (single pass, reused everywhere)
# =====================================================================
step "Stage 2  Port and service enumeration"
if is_done portscan; then info "skipped (resume)"; else
  dim "one pass, $PORTSPEC, results drive every later stage"
  nmap -sS -sV -O --osscan-guess --version-intensity 5 -Pn $PORTSPEC \
       --min-rate "$NMAP_RATE" --max-retries 2 --host-timeout "$HOST_TIMEOUT" --open \
       -iL "$RAW/live.txt" -oN "$RAW/services.txt" -oG "$RAW/services.gnmap" \
       -oX "$RAW/services.xml" >/dev/null 2>&1
  mark_done portscan
fi
awk '/Ports:/{ip=$2; ports="";
      for(i=1;i<=NF;i++) if($i ~ /\/open\//){split($i,b,"/"); gsub(/,/,"",b[1]); ports=ports b[1] ","}
      if(ports!=""){sub(/,$/,"",ports); print ip" "ports}}' \
    "$RAW/services.gnmap" 2>/dev/null > "$RAW/ports/map.txt" || true
HOSTS_OPEN=$(cnt "$RAW/ports/map.txt")
TOTAL_PORTS=$(awk '{n=split($2,a,","); s+=n} END{print s+0}' "$RAW/ports/map.txt" 2>/dev/null)
grep -E '^Nmap scan report|^Running:|^OS details:|^Service Info:|^Aggressive OS guesses:' \
     "$RAW/services.txt" > "$RAW/os-inventory.txt" 2>/dev/null || true
# End-of-life detection, attributed per host and read only from the answer
# nmap commits to.
#
# "Aggressive OS guesses" is a RANKED LIST, and the old pattern matched
# anywhere in it. A host whose top guess was "Windows Server 2022 (96%)" was
# reported end-of-life because "Windows Vista Home Premium SP1 (86%)" sat in
# the tail. On one engagement all 13 end-of-life findings came from that tail
# and not one from a committed line, while the SMB banners for the same hosts
# read Build 20348 and Build 26100 -- both supported.
#
# Two further defects went with it: the count was of LINES but printed as
# hosts, and the file held no IP addresses at all, so the +200 end-of-life
# weight in the risk score could never match a host. The file is now
# "<ip>\t<evidence>", which fixes the count and the scoring together.
# "Windows Server 2008 R2" was never matched: the old alternation required the
# version to follow "Windows " directly, so it caught the client editions and
# silently missed every end-of-life SERVER edition -- the ones that matter most
# in a Windows estate. The optional "Server " fixes a false negative that sat
# underneath the false positives.
EOL_RE='Windows (Server )?(XP|Vista|7|8|2000|2003|2008|2012)|Ubuntu (1[0-6]|18)\.|CentOS [5-7]|Debian [5-9] '
awk -v re="$EOL_RE" '
  /^Nmap scan report for/ {
    ip=$NF; gsub(/[()]/,"",ip); next
  }
  # Committed answers only. A guess list is weighed separately below.
  /^(Running|OS details|Service Info):/ {
    if (ip != "" && $0 ~ re) print ip "\t" $0
    next
  }
  # The leading entry of a guess list is usable when nmap is near certain of
  # it; everything after the first comma is the tail that caused the problem.
  /^Aggressive OS guesses:/ {
    if (ip == "") next
    line=$0; sub(/^Aggressive OS guesses: */,"",line)
    split(line, parts, ",")
    top=parts[1]
    if (top ~ /\(9[5-9]%\)|\(100%\)/ && top ~ re)
      print ip "\t" "top guess " top
  }
' "$RAW/services.txt" 2>/dev/null | sort -u > "$RAW/eol-os.txt" || : > "$RAW/eol-os.txt"
# An SMB banner states the exact build and outranks any fingerprint. Drop any
# host the credentialed sweep showed running a supported build.
if [ -s "$RAW/auth-smb.txt" ] && [ -s "$RAW/eol-os.txt" ]; then
  grep -oE '^SMB[[:space:]]+[0-9.]+.*Build (20348|22000|22621|22631|26100|17763|14393)' \
       "$RAW/auth-smb.txt" 2>/dev/null | awk '{print $2}' | sort -u > "$RAW/.supported-build.txt" || true
  if [ -s "$RAW/.supported-build.txt" ]; then
    grep -vFf "$RAW/.supported-build.txt" "$RAW/eol-os.txt" > "$RAW/.eol.tmp" 2>/dev/null \
      && mv "$RAW/.eol.tmp" "$RAW/eol-os.txt" || rm -f "$RAW/.eol.tmp"
  fi
  rm -f "$RAW/.supported-build.txt"
fi
EOL=$(awk -F'\t' '{print $1}' "$RAW/eol-os.txt" 2>/dev/null | sort -u | grep -c . | head -1 | tr -cd '0-9')
EOL="${EOL:-0}"
info "hosts with open ports $HOSTS_OPEN   total open ports $TOTAL_PORTS   possible EOL $EOL"

# =====================================================================
#  Stage 3  Vulnerability scripts
# =====================================================================
NSE_HITS=0; SVC_CVES=0; WIN_CVES=0; WIN_CRIT=0; SYSOK=0
# Pre-set every counter and state the final summary reads. The script runs
# under `set -u`, so a variable that a skipped or short-circuited stage never
# assigned aborts the run at the last line, after the whole scan -- which is
# how an earlier unbound variable wasted a full engagement.
MOD_VULN=0; MOD_NOTRUN=0; MOD_TOTAL=0
ADCS_H=0; KERB_H=0; ASREP_H=0; DELEG_H=0; LDAPSIGN=0; LDAPCB=0; PWDNR=0
ADCS_ST=missing; KERB_ST=missing; ASREP_ST=missing; DELEG_ST=missing
LDAPSIGN_ST=missing; PWDNR_ST=missing
WCC_FAIL=0; GPP=0; WRITABLE=0
WCC_ST=missing; GPP_ST=missing; SHARES_ST=missing
AUTH_GATE=pass
: > "$RAW/cve-service.txt"; : > "$RAW/cve-windows.txt"; : > "$RAW/nse-all.txt"

if [ "$RUN_SA" -eq 1 ]; then
step "Stage 3  NSE vulnerability scripts"
if is_done nse; then info "skipped (resume)"; else
  dim "targeting only discovered ports, $JOBS parallel workers"
  : > "$RAW/nse-failed.txt"; : > "$RAW/nse-degraded.txt"
  # nmap's exit status was discarded, so a scan that crashed on every host
  # still reported "NSE vulnerable states 0  service CVEs 0" -- a tool failure
  # presented as a finding of absence. On a real engagement nmap segfaulted on
  # all 39 hosts and the stage reported zero as though it had looked.
  #
  # There used to be a retry here with the service-CVE script dropped, which
  # was the usual cause of that crash. The script is gone, so there is one
  # script set and nothing to fall back to: a host either completes or is
  # recorded as a coverage gap.
  # The same test the counting uses throughout: nmap's own footer, not the
  # file's existence, because -oN creates the file before it scans anything.
  nse_done(){ grep -qE '^#?[[:space:]]*Nmap done' "$1" 2>/dev/null; }

  nse_host(){
    local ip="$1" ports="$2" out="$RAW/nse/$1.txt" rc
    nmap -sV -Pn -n -p "$ports" --script "$NSE_SET" --script-timeout 90s \
         --host-timeout "$HOST_TIMEOUT" "$ip" -oN "$out" >/dev/null 2>&1
    rc=$?
    { [ "$rc" -eq 0 ] && nse_done "$out"; } && return 0

    # Exit 139 is a segmentation fault inside nmap, and it is a property of
    # the script set and the nmap build rather than of the host: on one
    # engagement it hit all 32 hosts and Stage 3 assessed nothing at all.
    #
    # The `safe` category is large and is the usual culprit, so a crashed host
    # is retried once with `vuln` alone. That salvages real coverage from a
    # run that would otherwise have none, and it also diagnoses: if the retry
    # succeeds the crash is in `safe`, and if it crashes too the nmap or Lua
    # build on this machine is broken and no profile change will help.
    #
    # A retried host is recorded as degraded, never as fully scanned, because
    # it carries less coverage than the rest of the estate and the report has
    # to say so.
    if [ "$rc" -eq 139 ] && [ "$NSE_SET" != vuln ]; then
      nmap -sV -Pn -n -p "$ports" --script vuln --script-timeout 90s \
           --host-timeout "$HOST_TIMEOUT" "$ip" -oN "$out" >/dev/null 2>&1
      rc=$?
      if [ "$rc" -eq 0 ] && nse_done "$out"; then
        printf '%s\n' "$ip" >> "$RAW/nse-degraded.txt"
        return 0
      fi
    fi
    printf '%s\trc=%s\n' "$ip" "$rc" >> "$RAW/nse-failed.txt"
    return 0
  }
  N=0
  while read -r ip ports; do
    [ -z "$ip" ] && continue
    N=$((N+1)); printf "\r    scanning %d/%d" "$N" "$HOSTS_OPEN"
    pool nse_host "$ip" "$ports"
  done < "$RAW/ports/map.txt"
  finish; echo
  # Only mark the stage done if it produced something. Marking a stage that
  # failed on every host means a resumed run skips it and keeps the empty
  # output, which is how a crash becomes a permanent clean result.
  if grep -lqE '^#?[[:space:]]*Nmap done' "$RAW"/nse/*.txt >/dev/null 2>&1; then mark_done nse
  else warn "no host produced NSE output, not marking the stage done so a"
       dim "re-run will attempt it again rather than skipping it"; fi
fi
cat "$RAW"/nse/*.txt > "$RAW/nse-all.txt" 2>/dev/null || : > "$RAW/nse-all.txt"
NSE_HITS=$(gcntiE 'VULNERABLE' "$RAW/nse-all.txt")
grep -oE 'CVE-[0-9]{4}-[0-9]+' "$RAW/nse-all.txt" 2>/dev/null | sort -u > "$RAW/cve-service.txt" || true
SVC_CVES=$(cnt "$RAW/cve-service.txt")
NSE_FAILED=$(cnt "$RAW/nse-failed.txt")
# Count hosts nmap FINISHED, not files it created. -oN opens the file before
# scanning and writes its "# Nmap done at ..." footer only on a clean exit, so
# a segfault leaves a file behind that is not a scan. Counting files made 39
# crashed hosts read as "hosts with output 39 of 39" and the disclaimer below
# never fired -- the hole this check existed to close, still open.
NSE_SCANNED=$(grep -lE '^#?[[:space:]]*Nmap done' "$RAW"/nse/*.txt 2>/dev/null \
              | wc -l | tr -d ' ')
NSE_PRESENT=$(ls -1 "$RAW"/nse/*.txt 2>/dev/null | wc -l | tr -d ' ')
NSE_PARTIAL=$(( NSE_PRESENT - NSE_SCANNED )); [ "$NSE_PARTIAL" -lt 0 ] && NSE_PARTIAL=0
NSE_DEGRADED=$(cnt "$RAW/nse-degraded.txt")
info "NSE vulnerable states $NSE_HITS   CVEs named by NSE $SVC_CVES"
info "hosts nmap finished $NSE_SCANNED of $HOSTS_OPEN"
if [ "$NSE_DEGRADED" -gt 0 ]; then
  warn "$NSE_DEGRADED host(s) crashed on the full script set and were"
  dim "re-scanned with the vuln category alone, so they carry LESS coverage"
  dim "than the rest of the estate. They are listed in nse-degraded.txt."
  dim "That the retry succeeded locates the crash in the safe category:"
  dim "running the whole estate with PROFILE=quick gives every host the same"
  dim "coverage as these, which is the comparable result."
fi
[ "$NSE_PARTIAL" -gt 0 ] && \
  warn "$NSE_PARTIAL host file(s) exist but carry no completion marker, so nmap died mid-scan"
if [ "$NSE_SCANNED" -eq 0 ] && [ "$HOSTS_OPEN" -gt 0 ]; then
  err "Stage 3 finished on no host at all. The zeros above are not a"
  dim "result: nothing was assessed. Do not report them as an absence of"
  dim "findings."
  [ "$NSE_PARTIAL" -gt 0 ] && \
    dim "$NSE_PARTIAL file(s) were created and then abandoned mid-scan."
  dim "nmap exiting 139 is a segmentation fault. Every crashed host was"
  dim "already retried with the vuln category alone and crashed again, so"
  dim "the nmap or Lua build on this machine is broken rather than the"
  dim "script set being too wide. PROFILE=quick will not help. Check:"
  dim "  nmap --script vuln -p 445 <one-host>     does nmap itself survive?"
  dim "  nmap --version                           and which build is it?"
  if is_done nse; then
    dim ""
    dim "this stage was SKIPPED by RESUME=1 and its stored output is unusable."
    dim "the marker is from the failed run. clear it and scan again:"
    dim "  rm -f $RAW/.done-nse && sudo RESUME=1 $0 run"
  else
    dim "exit status per host in $RAW/nse-failed.txt"
  fi
elif [ "$NSE_FAILED" -gt 0 ]; then
  warn "nmap failed on $NSE_FAILED of $HOSTS_OPEN host(s)"
  dim "those hosts have no NSE coverage and are reported as a gap, not as"
  dim "clean. exit status per host in $RAW/nse-failed.txt; 139 is a"
  dim "segmentation fault"
fi

fi

# =====================================================================
#  Stage 4  Authentication across protocols
# =====================================================================
step "Stage 4  Authentication"
SMB_T=$(proto_list smb 445 139)
LDAP_T=$(proto_list ldap 389 636)
MSSQL_T=$(proto_list mssql 1433)
WINRM_T=$(proto_list winrm 5985 5986)
RDP_T=$(proto_list rdp 3389)
dim "targets by protocol, from the stage 2 port map"
printf "    %-8s%-6s%-8s%-6s%-8s%-6s%-8s%-6s%-8s%s\n" \
  "smb" "$SMB_T" "ldap" "$LDAP_T" "mssql" "$MSSQL_T" \
  "winrm" "$WINRM_T" "rdp" "$RDP_T"
dim "each call is capped at $NXC_CAP"
ap(){ local pr="$1" t="$RAW/targets/$1.txt"
      if [ ! -s "$t" ]; then
        printf 'no live host answered on the %s port, so this protocol was not attempted\n' \
               "$pr" > "$RAW/auth-$pr.txt"
        return 0
      fi
      nxcq "$pr" "$t" -u "$U" -p "$P" --continue-on-success \
           -t "$NXC_THREADS" > "$RAW/auth-$pr.txt" 2>&1; }
for pr in smb ldap mssql winrm rdp; do pool ap "$pr"; done
nullsess(){
  if [ ! -s "$RAW/targets/smb.txt" ]; then
    echo 'no live host answered on 445' > "$RAW/null-session.txt"; return 0
  fi
  nxcq smb "$RAW/targets/smb.txt" -u '' -p '' --shares \
       > "$RAW/null-session.txt" 2>&1
}
pool nullsess
finish

# A [+] marker alone does not mean the credential worked. NetExec uses it for
# an anonymous null bind, which prints the principal with an EMPTY account
# ("domain\:"), and for module progress lines such as
# "[+] Enumerated users of local groups:". Treating either as a logon reports
# authenticated coverage that never happened -- including, on one engagement,
# two domain controllers.
#
# A credentialed success names an account: the token after the marker carries
# a backslash or a colon, and something non-empty after the backslash.
awk '
  /\[\+\]/ {
    tok=""
    for (i=1; i<=NF; i++) if ($i == "[+]" && i < NF) { tok=$(i+1); break }
    if (tok == "") next
    if (tok !~ /[\\:]/) next                 # a progress sentence, not a principal
    split(tok, c, ":"); principal=c[1]
    n=split(principal, d, "\\")
    user = (n > 1) ? d[n] : principal
    if (user != "") print $2
  }' "$RAW/auth-smb.txt" 2>/dev/null | sort -uV > "$RAW/auth-ok.txt" || : > "$RAW/auth-ok.txt"
grep '\[-\]' "$RAW/auth-smb.txt" | awk '{print $2}' | sort -uV > "$RAW/auth-fail-raw.txt" || : > "$RAW/auth-fail-raw.txt"
if [ -s "$RAW/auth-ok.txt" ]; then
  grep -vxFf "$RAW/auth-ok.txt" "$RAW/auth-fail-raw.txt" > "$RAW/auth-fail.txt" 2>/dev/null || : > "$RAW/auth-fail.txt"
else cp "$RAW/auth-fail-raw.txt" "$RAW/auth-fail.txt" 2>/dev/null || : > "$RAW/auth-fail.txt"; fi
grep '\[+\]' "$RAW/auth-smb.txt" | sed -E 's/.*\[\+\][[:space:]]*//' | sort -u > "$RAW/working-creds.txt" || true

AUTH_OK=$(cnt "$RAW/auth-ok.txt"); AUTH_FAIL=$(cnt "$RAW/auth-fail.txt")
NOSIGN=$(gcnt 'signing:False' "$RAW/auth-smb.txt")
SMBV1=$(gcnt 'SMBv1:True' "$RAW/auth-smb.txt")
NULLS=$(gcnt '\[+\]' "$RAW/null-session.txt")
MSSQL_OK=$(gcnt '\[+\]' "$RAW/auth-mssql.txt")
WINRM_OK=$(gcnt '\[+\]' "$RAW/auth-winrm.txt")
info "smb $AUTH_OK ok / $AUTH_FAIL fail   no-signing $NOSIGN   smbv1 $SMBV1   null $NULLS   mssql $MSSQL_OK   winrm $WINRM_OK"
# A locked account is not a failed login, it is an incident in progress.
# Continuing sprays a locked account across the rest of the estate, and every
# attempt restarts the lockout window, so the run stops here.
LOCKED=$(gcnt 'STATUS_ACCOUNT_LOCKED_OUT' "$RAW/auth-smb.txt")
LOCKED_H=$(grep 'STATUS_ACCOUNT_LOCKED_OUT' "$RAW/auth-smb.txt" 2>/dev/null \
           | awk '{print $2}' | sort -u | wc -l | tr -cd '0-9')
LOCKED_H="${LOCKED_H:-0}"
if [ "$LOCKED" -gt 0 ]; then
  echo
  err "STOPPING: the account is locked out on ${LOCKED_H} host(s)"
  dim "$LOCKED lockout response(s) in this stage alone. Every further attempt"
  dim "extends the lockout window and delays recovery."
  dim ""
  dim "1. tell the client now, the account needs unlocking"
  dim "2. confirm the lockout threshold and observation window before retrying"
  dim "3. then: $0 preflight    to find the format against ONE host"
  dim ""
  dim "partial evidence kept in $RAW/"
  exit 1
fi
[ "$AUTH_OK" -eq 0 ] && { warn "No SMB authentication succeeded."; dim "try DOMAIN\\\\user, user@domain, or the NETBIOS name"; }

# =====================================================================
#  Stage 5  Exploit modules
# =====================================================================
step "Stage 5  Windows exploit modules"
MODS="ms17-010 zerologon petitpotam nopac smbghost printnightmare spooler webdav coerce_plus"
runmod(){ nxcq smb "$RAW/targets/smb.txt" -u "$U" -p "$P" -M "$1" \
                -t "$NXC_THREADS" > "$RAW/mods/$1.txt" 2>&1; }
if [ -s "$RAW/targets/smb.txt" ]; then
  for m in $MODS; do pool runmod "$m"; done
  finish
else
  dim "no live host answered on 445, so no module was attempted"
  for m in $MODS; do echo 'no SMB host in scope' > "$RAW/mods/$m.txt"; done
fi
: > "$RAW/vuln-summary.txt"; : > "$RAW/vuln-detail.txt"; : > "$RAW/mods-state.txt"
# Every module here except ms17-010 needs a credentialed session. With none,
# each one writes the connection banner and exits, and a match count of zero
# then means "never looked" rather than "not vulnerable". Printing that as
# "clear" tells the reader the estate was tested for zerologon when it was
# not, which is the single most misleading line this tool can emit.
MOD_NOTRUN=0
for m in $MODS; do
  st=$(nxc_state "$RAW/mods/$m.txt")
  printf '%s\t%s\n' "$m" "$st" >> "$RAW/mods-state.txt"
  if ! state_is_measured "$st"; then
    MOD_NOTRUN=$((MOD_NOTRUN+1))
    printf "    %-16s ${YEL}%s${RST}\n" "$m" "$(state_label "$st")"
    continue
  fi
  H=$(gcntiE 'VULNERABLE|is vulnerable' "$RAW/mods/$m.txt")
  if [ "$H" -gt 0 ]; then
    printf "    %-16s ${RED}%s vulnerable${RST}\n" "$m" "$H"
    echo "$m: $H" >> "$RAW/vuln-summary.txt"
    { echo "--- $m ---"; grep -iE 'VULNERABLE|is vulnerable' "$RAW/mods/$m.txt" | head -25; } >> "$RAW/vuln-detail.txt"
  else printf "    %-16s clear\n" "$m"; fi
done
MOD_VULN=$(awk -F': ' '{s+=$2} END{print s+0}' "$RAW/vuln-summary.txt" 2>/dev/null || echo 0)
MOD_TOTAL=$(echo "$MODS" | wc -w | tr -d ' ')
if [ "$MOD_NOTRUN" -eq "$MOD_TOTAL" ]; then
  warn "No exploit module produced a verdict. These are not clear results:"
  dim "nothing was assessed, because every module needs a credentialed"
  dim "session and none was established. See mods-state.txt."
elif [ "$MOD_NOTRUN" -gt 0 ]; then
  warn "$MOD_NOTRUN of $MOD_TOTAL module(s) produced no verdict, listed in mods-state.txt"
fi

# =====================================================================
#  Stage 6  Active Directory
# =====================================================================
step "Stage 6  Active Directory"
adr(){ local pr="$1" t="$RAW/targets/$1.txt"
       if [ ! -s "$t" ]; then
         printf 'no live host answered on the %s port\n' "$pr" > "$RAW/ad/$3.txt"
         return 0
       fi
       nxcq "$pr" "$t" -u "$U" -p "$P" $2 > "$RAW/ad/$3.txt" 2>&1; }
pool adr ldap "-M adcs"                    adcs
pool adr ldap "-M ldap-checker"            ldap-signing
pool adr ldap "--kerberoasting $RAW/ad/kerberoast-tickets.txt" kerberoast
pool adr ldap "--asreproast $RAW/ad/asrep-tickets.txt"         asreproast
# find-delegation was removed from NetExec; the invocation is rejected with
# "invalid choice" and the error text contains the word "delegation", so the
# counter below scored the crash as one finding. Delegation is covered by the
# native --trusted-for-delegation flag two lines down, which is read instead.
pool adr ldap "-M maq"                     machine-quota
pool adr ldap "-M user-desc"               user-descriptions
pool adr ldap "--password-not-required"    pwd-not-required
pool adr ldap "--trusted-for-delegation"   trusted-delegation
finish
# Every AD counter below now reports through its file's state. A connection
# banner is not a verdict: nxc prints one for each host it reaches whether or
# not the credential was accepted, so a count of zero over banner-only output
# means the check never ran. These are reported as coverage gaps, not as zero.
ADCS_ST=$(nxc_state "$RAW/ad/adcs.txt")
KERB_ST=$(nxc_state "$RAW/ad/kerberoast.txt")
ASREP_ST=$(nxc_state "$RAW/ad/asreproast.txt")
DELEG_ST=$(nxc_state "$RAW/ad/trusted-delegation.txt")
LDAPSIGN_ST=$(nxc_state "$RAW/ad/ldap-signing.txt")
PWDNR_ST=$(nxc_state "$RAW/ad/pwd-not-required.txt")
ADCS_H=$(gcntiE 'ESC[0-9]|Found PKI Enrollment Server|Certificate Authority' "$RAW/ad/adcs.txt")
KERB_H=$(cat "$RAW/ad/kerberoast.txt" "$RAW/ad/kerberoast-tickets.txt" 2>/dev/null | grep -c 'krb5tgs' | head -1 | tr -cd '0-9')
KERB_H="${KERB_H:-0}"
ASREP_H=$(cat "$RAW/ad/asreproast.txt" "$RAW/ad/asrep-tickets.txt" 2>/dev/null | grep -c 'krb5asrep' | head -1 | tr -cd '0-9')
ASREP_H="${ASREP_H:-0}"
DELEG_H=$(gcntiE 'TRUSTED_FOR_DELEGATION|unconstrained delegation' "$RAW/ad/trusted-delegation.txt")
# The old pattern matched "channel binding", which appears in EVERY nxc LDAP
# connection banner as "(channel binding:No TLS cert)" -- including banners
# from hosts where the bind failed and ldap-checker never ran. On one run that
# counted two banners as two findings and produced the report's only attack
# path, "LDAP signing not enforced", from hosts whose banners said
# signing:Enforced.
#
# Match ldap-checker's own verdict wording, and never a banner line. The two
# conditions are also separated: signing not enforced is a relay path, while
# an absent LDAPS certificate means channel binding cannot be evaluated or
# enforced. They carry different severities and different remediation.
LDAPSIGN=$(grep -v '\[\*\]' "$RAW/ad/ldap-signing.txt" 2>/dev/null \
           | gcntiE 'signing (is )?not (being )?enforced|signing: *not' || echo 0)
LDAPCB=$(gcnti 'channel binding:No TLS cert' "$RAW/ad/ldap-signing.txt")
PWDNR=$(grep -v '\[\*\]' "$RAW/ad/pwd-not-required.txt" 2>/dev/null \
        | gcntiE 'password not required|PASSWD_NOTREQD' || echo 0)
ad_cell(){ # count state -> a number, or the reason there is no number
  if state_is_measured "$2"; then echo "$1"; else echo "n/a"; fi
}
info "adcs $(ad_cell "$ADCS_H" "$ADCS_ST")   kerberoast $(ad_cell "$KERB_H" "$KERB_ST")   asrep $(ad_cell "$ASREP_H" "$ASREP_ST")   delegation $(ad_cell "$DELEG_H" "$DELEG_ST")   ldap-signing $(ad_cell "$LDAPSIGN" "$LDAPSIGN_ST")"
for _pair in "adcs:$ADCS_ST" "kerberoast:$KERB_ST" "asrep:$ASREP_ST" \
             "delegation:$DELEG_ST" "ldap-signing:$LDAPSIGN_ST" \
             "pwd-not-required:$PWDNR_ST"; do
  _n=${_pair%%:*}; _s=${_pair#*:}
  state_is_measured "$_s" || dim "$_n: $(state_label "$_s")"
done

# =====================================================================
#  Stage 7  Configuration audit
# =====================================================================
step "Stage 7  Configuration audit"
cf(){ nxcq smb "$RAW/targets/smb.txt" -u "$U" -p "$P" $1 \
           -t "$NXC_THREADS" > "$RAW/$2.txt" 2>&1; }
pool cf "--pass-pol"                     password-policy
pool cf "--local-groups Administrators"  local-admins
pool cf "--shares"                       shares
pool cf "--users"                        domain-users
pool cf "-M wcc"                         config-check
pool cf "-M enum_av"                     endpoint-protection
pool cf "-M gpp_password"                gpp-password
pool cf "-M gpp_autologin"               gpp-autologin
pool cf "-M laps"                        laps
finish
# Each of these needs a credentialed session. Without one the file holds the
# connection banner and a zero count means "never looked", which this stage
# used to print as "config failures 0   writable shares 0   gpp 0" -- read by
# any client as a clean configuration baseline across the estate.
WCC_ST=$(nxc_state "$RAW/config-check.txt")
GPP_ST=$(nxc_state "$RAW/gpp-password.txt")
SHARES_ST=$(nxc_state "$RAW/shares.txt")
WCC_FAIL=$(gcntiE '\bFAIL\b|not compliant' "$RAW/config-check.txt")
# 'password' alone also matches the gpp_password module's own banner text, so
# the match is tied to the shape of a recovered credential.
GPP=$(grep -v '\[\*\]' "$RAW/gpp-password.txt" 2>/dev/null \
      | gcntiE 'Found credentials|cpassword|decrypted' || echo 0)
WRITABLE=$(gcnti 'READ,WRITE' "$RAW/shares.txt")
state_is_measured "$WCC_ST"    || WCC_FAIL=0
state_is_measured "$GPP_ST"    || GPP=0
state_is_measured "$SHARES_ST" || WRITABLE=0
cfg_cell(){ if state_is_measured "$2"; then echo "$1"; else echo "n/a"; fi; }
info "config failures $(cfg_cell "$WCC_FAIL" "$WCC_ST")   writable shares $(cfg_cell "$WRITABLE" "$SHARES_ST")   gpp $(cfg_cell "$GPP" "$GPP_ST")"
for _pair in "config baseline:$WCC_ST" "shares:$SHARES_ST" "gpp:$GPP_ST"; do
  _n=${_pair%%:*}; _s=${_pair#*:}
  state_is_measured "$_s" || dim "$_n: $(state_label "$_s")"
done

# =====================================================================
#  Stage 8  Patch level
# =====================================================================
if [ "$RUN_SA" -eq 1 ]; then
step "Stage 8  Patch level collection and Windows CVE mapping"
if [ -s "$RAW/auth-ok.txt" ]; then
  grab(){ local h="$1" o="$RAW/sysinfo/$1.txt"
    nxc smb "$h" -u "$U" -p "$P" -x 'systeminfo' 2>/dev/null \
      | sed -E 's/^SMB[[:space:]]+\S+[[:space:]]+[0-9]+[[:space:]]+\S+[[:space:]]+//' \
      | grep -v '^\[' > "$o"
    grep -qi 'OS Name' "$o" 2>/dev/null || rm -f "$o"; }
  N=0; TOT=$(cnt "$RAW/auth-ok.txt")
  while read -r h; do [ -z "$h" ] && continue
    N=$((N+1)); printf "\r    collecting %d/%d" "$N" "$TOT"; pool grab "$h"
  done < "$RAW/auth-ok.txt"
  finish; echo
  SYSOK=$(ls -1 "$RAW"/sysinfo/*.txt 2>/dev/null | wc -l)
fi
info "systeminfo collected $SYSOK of $AUTH_OK authenticated"
: > "$RAW/windows-cves.csv"
if [ "$SYSOK" -gt 0 ]; then
  if [ "$HAVE_WES" -eq 0 ]; then
    dim "WES-NG absent, Windows patch level comes from the MSRC comparison alone"
  else
    { [ -f definitions.zip ] || [ -f "$HOME/definitions.zip" ]; } || { warn "fetching WES-NG definitions"; "$WES" --update >/dev/null 2>&1 || warn "definition update failed"; }
    echo "Host,CVE,Severity,AffectedProduct,MissingKB,Title" > "$RAW/windows-cves.csv"
    wr(){ "$WES" "$1" -o "$RAW/wes/$(basename "$1" .txt).csv" >/dev/null 2>&1; }
    for f in "$RAW"/sysinfo/*.txt; do [ -e "$f" ] && pool wr "$f"; done
    finish
    for c in "$RAW"/wes/*.csv; do [ -e "$c" ] || continue
      h=$(basename "$c" .csv)
      tail -n +2 "$c" | awk -F',' -v H="$h" '{print H","$3","$7","$2","$8","$4}' >> "$RAW/windows-cves.csv" 2>/dev/null || true
    done
    WIN_CVES=$(( $(wc -l < "$RAW/windows-cves.csv") - 1 )); [ "$WIN_CVES" -lt 0 ] && WIN_CVES=0
    WIN_CRIT=$(gcnti 'critical' "$RAW/windows-cves.csv")
    grep -oE 'CVE-[0-9]{4}-[0-9]+' "$RAW/windows-cves.csv" 2>/dev/null | sort -u > "$RAW/cve-windows.txt" || true
    info "windows CVEs $WIN_CVES   critical $WIN_CRIT"
  fi
fi
fi

# ---------------------------------------------------------------------------
#  Windows patch level from Microsoft's own data
#
#  Runs alongside WES-NG rather than instead of it, because the two answer
#  different questions and have opposite error profiles:
#
#    WES-NG reads the hotfix list out of systeminfo and maps it against the
#    MSRC bulletin feed. It covers more than the OS -- Office, .NET, drivers --
#    but its own documentation says so plainly: "the data provided by
#    Microsoft's MSRC feed is frequently incomplete and false positives are
#    reported by wes.py". Its wiki shows a fully patched Windows 10 1803
#    reporting 97 vulnerabilities.
#
#    This compares the OS build the host itself reports against the build
#    Microsoft states fixes each CVE. For cumulative-update Windows that is
#    the supersedence check, complete, so it cannot report a patch the host
#    already has. It covers the OS only.
#
#  Both are recorded, each labelled with its method, so a reader can tell
#  an authoritative finding from an inferred one instead of having to trust
#  the pair equally.
# ---------------------------------------------------------------------------
MSRC_ASSESSED=0; MSRC_BEHIND=0; MSRC_CVES=0; MSRC_EXPL=0; MSRC_UNASSESSED=0
: > "$RAW/windows-patch-msrc.csv"
: > "$RAW/windows-patch-coverage.txt"
if [ "$AUTH_OK" -gt 0 ] && msrc_ready; then
  step "Stage 5B  Windows patch level  (Microsoft MSRC build comparison)"
  mkdir -p "$RAW/msrc"
  if is_done msrc; then info "skipped (resume)"; else
    echo "Host,Product,Build,InstalledUBR,RequiredUBR,Method,Assessed,Behind,CVEs,MaxCVSS,Exploited,CountIsFloor" \
      > "$RAW/windows-patch-coverage.csv"
    msrc_one(){
      local h="$1" facts base ubr kind product method out
      out="$RAW/msrc/$h.json"
      if ! facts=$(win_facts "$h"); then
        # Recorded, not dropped: a host that could not be read is a coverage
        # gap and belongs in the figures. PCI 11.3.1.2.a asks what was
        # collected per host, and "nothing" is an answer the report must carry.
        printf '%s,,,,,none,no,,,,,\n' "$h" >> "$RAW/windows-patch-coverage.csv"
        printf '%s\tno registry read\n' "$h" >> "$RAW/windows-patch-coverage.txt"
        return 0
      fi
      base=$(printf '%s' "$facts" | cut -d'|' -f1)
      ubr=$(printf  '%s' "$facts" | cut -d'|' -f2)
      kind=$(printf '%s' "$facts" | cut -d'|' -f3)
      product=$(printf '%s' "$facts" | cut -d'|' -f4)
      method=$(printf '%s' "$facts" | cut -d'|' -f5)
      # An unknown installation type is not guessed at. Server and client are
      # separate cumulative lines and picking the wrong one invents findings,
      # so the host is reported as unassessed instead.
      [ -n "$kind" ] || kind=unknown
      if [ "$kind" = unknown ]; then
        printf '%s,%s,%s.%s,%s,,%s,no,,,,,\n' \
          "$h" "$product" "$base" "$ubr" "$ubr" "$method" \
          >> "$RAW/windows-patch-coverage.csv"
        printf '%s\tinstallation type unknown, cumulative line undetermined\n' \
          "$h" >> "$RAW/windows-patch-coverage.txt"
        return 0
      fi
      msrc_py assess --db "$MSRC_DB" --base "$base" \
        ${ubr:+--ubr "$ubr"} --kind "$kind" --host "$h" > "$out" 2>/dev/null || true
      [ -s "$out" ] || { printf '%s\tassessment produced nothing\n' "$h" \
                           >> "$RAW/windows-patch-coverage.txt"; return 0; }
      python3 - "$h" "$product" "$method" "$out" \
        "$RAW/windows-patch-msrc.csv" "$RAW/windows-patch-coverage.csv" <<'PYROW'
import csv, json, sys
host, product, method, path, findings_csv, coverage_csv = sys.argv[1:7]
with open(path, encoding='utf-8') as fh:
    d = json.load(fh)
with open(coverage_csv, 'a', newline='', encoding='utf-8') as fh:
    csv.writer(fh).writerow([
        host, product,
        '%s.%s' % (d.get('base_build') or '', d.get('installed_ubr') or ''),
        d.get('installed_ubr') or '', d.get('required_ubr') or '', method,
        'yes' if d.get('assessed') else 'no',
        d.get('behind_by_levels') if d.get('assessed') else '',
        d.get('cve_count') if d.get('assessed') else '',
        d.get('max_cvss') if d.get('assessed') else '',
        len(d.get('exploited_cves') or []),
        'yes' if d.get('counts_are_a_floor') else '',
    ])
rows = d.get('findings') or []
if rows:
    with open(findings_csv, 'a', newline='', encoding='utf-8') as fh:
        w = csv.writer(fh)
        for f in rows:
            w.writerow([host, f.get('cve'), f.get('cvss'), f.get('severity'),
                        f.get('impact'), f.get('kb'), f.get('fixed_ubr'),
                        'yes' if f.get('exploited') else '',
                        'MSRC build comparison', f.get('vector')])
PYROW
    }
    N=0; TOT=$(cnt "$RAW/auth-ok.txt")
    while read -r h; do [ -z "$h" ] && continue
      N=$((N+1)); printf "\r    reading build %d/%d" "$N" "$TOT"
      pool msrc_one "$h"
    done < "$RAW/auth-ok.txt"
    finish; echo
    mark_done msrc
  fi

  # A header only once, and only if there are rows to head.
  if [ -s "$RAW/windows-patch-msrc.csv" ]; then
    { echo "Host,CVE,CVSS,Severity,Impact,MissingKB,FixedUBR,Exploited,Method,Vector"
      cat "$RAW/windows-patch-msrc.csv"; } > "$RAW/windows-patch-msrc.csv.tmp" \
      && mv -f "$RAW/windows-patch-msrc.csv.tmp" "$RAW/windows-patch-msrc.csv"
  fi
  if [ -s "$RAW/windows-patch-coverage.csv" ]; then
    MSRC_ASSESSED=$(awk -F',' 'NR>1 && $7=="yes"' "$RAW/windows-patch-coverage.csv" | wc -l | tr -d ' ')
    MSRC_UNASSESSED=$(awk -F',' 'NR>1 && $7!="yes"' "$RAW/windows-patch-coverage.csv" | wc -l | tr -d ' ')
    MSRC_BEHIND=$(awk -F',' 'NR>1 && $7=="yes" && $8+0>0' "$RAW/windows-patch-coverage.csv" | wc -l | tr -d ' ')
  fi
  MSRC_CVES=$(awk -F',' 'NR>1{print $2}' "$RAW/windows-patch-msrc.csv" 2>/dev/null | sort -u | grep -c . | tr -d ' ')
  MSRC_EXPL=$(awk -F',' 'NR>1 && $8=="yes"{print $2}' "$RAW/windows-patch-msrc.csv" 2>/dev/null | sort -u | grep -c . | tr -d ' ')
  info "assessed $MSRC_ASSESSED of $AUTH_OK authenticated, $MSRC_BEHIND behind"
  info "distinct CVEs $MSRC_CVES   actively exploited per Microsoft $MSRC_EXPL"
  [ "$MSRC_UNASSESSED" -gt 0 ] && \
    dim "$MSRC_UNASSESSED host(s) not assessed by this method, see windows-patch-coverage.csv"
  if awk -F',' 'NR>1 && $12=="yes"' "$RAW/windows-patch-coverage.csv" 2>/dev/null | grep -q .; then
    dim "some hosts sit below the oldest month held, so their CVE counts are a"
    dim "floor rather than a total. widen it with: MSRC_MONTHS=12 sudo $0 update"
  fi
elif [ "$AUTH_OK" -gt 0 ]; then
  if msrc_py_find >/dev/null 2>&1; then
    warn "Microsoft patch data not compiled, Windows patch level rests on WES-NG alone"
    dim "WES-NG reports false positives by its own documentation. fix with:"
    dim "  sudo $0 update"
  fi
fi

# =====================================================================
#  Stage 9  Linux
# =====================================================================
step "Stage 9  Linux authenticated collection"
LINUX_OK=0; LINUX_EOL=0
if [ "$SSH_ON" -eq 1 ]; then
  SSH_T=$(proto_list ssh 22)
  dim "ssh targets $SSH_T"
  nxcq ssh "$RAW/targets/ssh.txt" -u "$SU" -p "$SP" --continue-on-success \
       -t "$NXC_THREADS" > "$RAW/auth-ssh.txt" 2>&1
  grep '\[+\]' "$RAW/auth-ssh.txt" | awk '{print $2}' | sort -uV > "$RAW/ssh-ok.txt" || : > "$RAW/ssh-ok.txt"
  lg(){ nxc ssh "$1" -u "$SU" -p "$SP" -x 'cat /etc/os-release 2>/dev/null; echo ---KERNEL---; uname -r; echo ---SUDO---; sudo -n -l 2>/dev/null; echo ---SUID---; find / -perm -4000 -type f 2>/dev/null | head -40; echo ---PKGS---; (dpkg -l 2>/dev/null || rpm -qa 2>/dev/null)' 2>/dev/null > "$RAW/linux/$1.txt"; }
  while read -r h; do [ -n "$h" ] && pool lg "$h"; done < "$RAW/ssh-ok.txt"
  finish
  LINUX_OK=$(ls -1 "$RAW"/linux/*.txt 2>/dev/null | wc -l)
  grep -lriE 'VERSION_ID="?(1[0-8]\.|6|7)' "$RAW"/linux/ 2>/dev/null > "$RAW/linux-eol.txt" || : > "$RAW/linux-eol.txt"
  LINUX_EOL=$(cnt "$RAW/linux-eol.txt")
  info "linux collected $LINUX_OK   possible EOL $LINUX_EOL"
else
  warn "no SSH credentials, Linux hosts assessed unauthenticated only"
fi

# =====================================================================
#  Stage 10  TLS, SNMP, web
# =====================================================================
step "Stage 10  TLS, SNMP and web"
awk '{split($2,p,","); for(i in p) if(p[i]=="443"||p[i]=="8443"||p[i]=="636"||p[i]=="993"||p[i]=="995"||p[i]=="3389") print $1":"p[i]}' \
    "$RAW/ports/map.txt" 2>/dev/null | sort -u > "$RAW/tls-endpoints.txt" || : > "$RAW/tls-endpoints.txt"
TLSN=$(cnt "$RAW/tls-endpoints.txt"); TLS_ISSUES=0
if [ "$TLSN" -gt 0 ]; then
  if [ "$HAVE_TESTSSL" -eq 1 ]; then
    : > "$RAW/tls-timeout.txt"
    tl(){
      local e="$1" f rc
      f="$RAW/tls/$(echo "$e" | tr ':' '_').txt"
      if have timeout; then
        timeout -k 20 "$TLS_CAP" testssl.sh --quiet --color 0 --severity MEDIUM \
          --sneaky "$e" > "$f" 2>&1
        rc=$?
      else
        testssl.sh --quiet --color 0 --severity MEDIUM --sneaky "$e" > "$f" 2>&1
        rc=$?
      fi
      # 124 is timeout(1) killing it. An endpoint that was cut short has NOT
      # been assessed, and must not be read as one with no issues.
      [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] && printf '%s\n' "$e" >> "$RAW/tls-timeout.txt"
      return 0
    }
    dim "each endpoint capped at $TLS_CAP"
    while read -r e; do [ -n "$e" ] && pool tl "$e"; done < "$RAW/tls-endpoints.txt"
    finish
    TLS_ISSUES=$(grep -rhE 'VULNERABLE|NOT ok' "$RAW/tls/" 2>/dev/null | wc -l)
    TLS_CUT=$(cnt "$RAW/tls-timeout.txt")
    if [ "$TLS_CUT" -gt 0 ]; then
      warn "$TLS_CUT of $TLSN TLS endpoint(s) hit the ${TLS_CAP} cap and are not assessed"
      dim "listed in $RAW/tls-timeout.txt. raise with TLS_CAP=20m, or the"
      dim "endpoint is accepting connections and never completing a handshake"
    fi
  else
    nmap -Pn -n --script ssl-enum-ciphers,ssl-cert,ssl-dh-params,sslv2,ssl-heartbleed,ssl-poodle,ssl-ccs-injection,rdp-enum-encryption \
         --script-timeout 90s --host-timeout "$HOST_TIMEOUT" \
         -p 443,8443,636,993,995,3389 -iL "$RAW/live.txt" -oN "$RAW/tls/nmap-ssl.txt" >/dev/null 2>&1
    TLS_ISSUES=$(gcntE 'VULNERABLE|SSLv2|SSLv3|TLSv1\.0|weak' "$RAW/tls/nmap-ssl.txt")
  fi
fi
SNMPN=0
if [ "$HAVE_SNMP" -eq 1 ]; then
  printf 'public\nprivate\ncisco\nmanager\nadmin\ncommunity\nsecret\n' > "$RAW/snmp-strings.txt"
  if have timeout; then
    timeout -k 20 "$SNMP_CAP" onesixtyone -c "$RAW/snmp-strings.txt" \
      -i "$RAW/live.txt" > "$RAW/snmp.txt" 2>&1 || true
  else
    onesixtyone -c "$RAW/snmp-strings.txt" -i "$RAW/live.txt" > "$RAW/snmp.txt" 2>&1 || true
  fi
  SNMPN=$(gcnt '^\[' "$RAW/snmp.txt")
fi
awk '{split($2,p,","); for(i in p) if(p[i]=="80"||p[i]=="443"||p[i]=="8000"||p[i]=="8080"||p[i]=="8443"||p[i]=="9443"){print $1; break}}' \
    "$RAW/ports/map.txt" 2>/dev/null | sort -u > "$RAW/web-hosts.txt" || : > "$RAW/web-hosts.txt"
WEBN=$(cnt "$RAW/web-hosts.txt"); NC=0; NH=0; NM=0; NL=0; : > "$RAW/cve-web.txt"
if [ "$WEBN" -gt 0 ] && [ "$HAVE_NUCLEI" -eq 0 ]; then
  warn "$WEBN host(s) serve web ports but nuclei is not installed"
  dim "the web application assessment did not run. this is a coverage gap,"
  dim "not an absence of web findings"
elif [ "$WEBN" -gt 0 ]; then
  WEB_CUT=0
  if have timeout; then
    timeout -k 20 "$WEB_CAP" nuclei -l "$RAW/web-hosts.txt" \
      -severity critical,high,medium,low -j -o "$RAW/nuclei.json" \
      -rl 100 -c "$JOBS" -timeout 10 -retries 1 -silent >/dev/null 2>&1
    [ "$?" -eq 124 ] && WEB_CUT=1
  else
    nuclei -l "$RAW/web-hosts.txt" -severity critical,high,medium,low -j \
      -o "$RAW/nuclei.json" -rl 100 -c "$JOBS" -timeout 10 -retries 1 \
      -silent >/dev/null 2>&1 || true
  fi
  [ "$WEB_CUT" -eq 1 ] && {
    warn "the web scan hit the ${WEB_CAP} cap, its findings are partial"
    dim "raise with WEB_CAP=60m"
  }
  if [ -s "$RAW/nuclei.json" ]; then
    NC=$(jq -r 'select(.info.severity=="critical")|.host' "$RAW/nuclei.json" 2>/dev/null | wc -l)
    NH=$(jq -r 'select(.info.severity=="high")|.host'     "$RAW/nuclei.json" 2>/dev/null | wc -l)
    NM=$(jq -r 'select(.info.severity=="medium")|.host'   "$RAW/nuclei.json" 2>/dev/null | wc -l)
    NL=$(jq -r 'select(.info.severity=="low")|.host'      "$RAW/nuclei.json" 2>/dev/null | wc -l)
    jq -r '.info.reference[]?' "$RAW/nuclei.json" 2>/dev/null | grep -oE 'CVE-[0-9]{4}-[0-9]+' | sort -u > "$RAW/cve-web.txt" || true
  fi
fi
info "tls $TLSN endpoints / $TLS_ISSUES issues   snmp $SNMPN   web $WEBN hosts  C:$NC H:$NH M:$NM"

# =====================================================================
#  Correlation
# =====================================================================
step "Correlation and scoring"
cat "$RAW"/cve-*.txt 2>/dev/null | grep -E '^CVE-' | sort -u > "$RAW/cve-all.txt" || : > "$RAW/cve-all.txt"
ALL_CVES=$(cnt "$RAW/cve-all.txt")
KEV_HITS=0; : > "$RAW/cve-kev.txt"
if [ "$KEV_OK" -eq 1 ] && [ -s "$RAW/cve-all.txt" ]; then
  comm -12 "$RAW/cve-all.txt" "$RAW/kev-all.txt" > "$RAW/cve-kev.txt" 2>/dev/null || true
  KEV_HITS=$(cnt "$RAW/cve-kev.txt")
  [ "$KEV_HITS" -gt 0 ] && warn "CVEs on the CISA actively exploited list: $KEV_HITS"
fi

: > "$RAW/risk-scores.txt"
while read -r ip _; do
  [ -z "$ip" ] && continue; s=0
  # Two bugs lived in this block and both inflated the ranking.
  #
  # 1. The IP was matched unanchored, so 198.51.100.1 scored on every line
  #    holding 198.51.100.10, 198.51.100.12 or 198.51.100.15. Hosts that were
  #    never even probed picked up points from their neighbours' output.
  # 2. Matching the IP anywhere in null-session.txt scored every SMB-reachable
  #    host, because nxc prints a connection banner for all of them. On one
  #    engagement 21 hosts carried the null-session penalty and 4 permitted a
  #    null session, which flattened the whole table to the same number and
  #    made "highest risk" meaningless.
  #
  # Both are fixed by matching a whole IP field, and by scoring the condition
  # the file reports rather than the host's presence in it.
  ipre=$(printf '%s' "$ip" | sed 's/\./\\./g')
  hasip(){ gcntE "(^|[[:space:]])${ipre}([[:space:]]|,|$)" "$1"; }
  s=$((s + $(gcnt "^$ip," "$RAW/windows-cves.csv") * 2))
  [ "$(hasip "$RAW/vuln-detail.txt")" -gt 0 ] && s=$((s+300))
  [ "$(gcntE "(^|[[:space:]])${ipre}[[:space:]].*signing:False" "$RAW/auth-smb.txt")" -gt 0 ] && s=$((s+80))
  [ "$(gcntE "(^|[[:space:]])${ipre}[[:space:]].*SMBv1:True"    "$RAW/auth-smb.txt")" -gt 0 ] && s=$((s+120))
  [ "$(gcntE "(^|[[:space:]])${ipre}[[:space:]].*Null Auth:True" "$RAW/null-session.txt")" -gt 0 ] && s=$((s+60))
  [ "$(hasip "$RAW/eol-os.txt")" -gt 0 ] && s=$((s+200))
  s=$((s + $(gcntiE 'VULNERABLE' "$RAW/nse/${ip}.txt") * 40))
  s=$((s + $(jq -r --arg h "$ip" 'select(.host|test($h))|select(.info.severity=="critical" or .info.severity=="high")|.host' "$RAW/nuclei.json" 2>/dev/null | wc -l) * 50))
  [ "$s" -gt 1000 ] && s=1000
  [ "$s" -gt 0 ] && echo "$s $ip" >> "$RAW/risk-scores.txt"
done < "$RAW/ports/map.txt"
sort -rn "$RAW/risk-scores.txt" -o "$RAW/risk-scores.txt" 2>/dev/null || true

: > "$RAW/attack-paths.txt"
[ "$NOSIGN" -gt 0 ] && [ "$AUTH_OK" -gt 0 ] && echo "NTLM relay: $NOSIGN host(s) without SMB signing plus working domain credentials allows relay to those hosts." >> "$RAW/attack-paths.txt"
[ "$KERB_H" -gt 0 ]   && echo "Kerberoasting: $KERB_H service ticket(s) retrievable for offline cracking." >> "$RAW/attack-paths.txt"
[ "$ASREP_H" -gt 0 ]  && echo "AS-REP roasting: $ASREP_H account(s) without Kerberos pre-authentication." >> "$RAW/attack-paths.txt"
[ "$ADCS_H" -gt 0 ]   && echo "ADCS: certificate template or CA misconfiguration, review for ESC1 to ESC8 escalation." >> "$RAW/attack-paths.txt"
[ "$GPP" -gt 0 ]      && echo "Group Policy Preferences: credentials recoverable from SYSVOL, decryptable with the public Microsoft key." >> "$RAW/attack-paths.txt"
[ "$WRITABLE" -gt 0 ] && [ "$NOSIGN" -gt 0 ] && echo "Writable share plus unsigned SMB: enables SCF or LNK planting to coerce authentication." >> "$RAW/attack-paths.txt"
# Signing and channel binding are separate conditions with separate paths.
# The old single line fired on a counter that matched connection banners, so
# it asserted "signing not enforced" against domain controllers whose banners
# read signing:Enforced -- and it was the only path the run derived.
[ "$LDAPSIGN" -gt 0 ] && echo "LDAP signing not enforced on $LDAPSIGN host(s): relay to LDAP enables domain object modification." >> "$RAW/attack-paths.txt"
# An absent LDAPS certificate is a real but lesser finding, and only reaches
# relay territory when signing is also off. Stated as what was observed.
[ "$LDAPCB" -gt 0 ] && [ "$LDAPSIGN" -gt 0 ] && echo "LDAP channel binding cannot be enforced on $LDAPCB host(s), which present no LDAPS certificate, and signing is not enforced there either." >> "$RAW/attack-paths.txt"
[ "$MOD_VULN" -gt 0 ] && echo "Confirmed exploitable services identified by module checks, see the exploit module section." >> "$RAW/attack-paths.txt"
PATHS=$(cnt "$RAW/attack-paths.txt")

T1=$(date +%s); MINS=$(( (T1-T0)/60 ))

# =====================================================================
#  Self check: did this scan actually assess anything?
# =====================================================================
step "Self check"
AUTH_FINDINGS=0; AUTH_DEPTH=0; DEPTH_VERDICT="unknown"
if [ "$RUN_SA" -eq 1 ]; then
  AUTH_FINDINGS="$WIN_CVES"
  [ "$SYSOK" -gt 0 ] && AUTH_DEPTH=$(( AUTH_FINDINGS * 100 / SYSOK ))
fi
DEPTH_H=$(( AUTH_DEPTH / 100 ))
APCT=0; SPCT=0
[ "$LIVE" -gt 0 ] && { APCT=$(( AUTH_OK*100/LIVE )); SPCT=$(( SYSOK*100/LIVE )); }
COVER_PCT="$SPCT"

if [ "$AUTH_FINDINGS" -eq 0 ]; then
  DEPTH_VERDICT="none"
  err "no authenticated findings were produced"
  dim "credentials may have authenticated but the authenticated check set did not run"
  dim "diagnose with: $0 preflight"
elif [ "$DEPTH_H" -lt "$DEPTH_WARN" ]; then
  DEPTH_VERDICT="shallow"
  warn "authentication depth is ${DEPTH_H}.$(printf '%02d' $((AUTH_DEPTH % 100))) findings per authenticated host"
  dim "a real authenticated assessment of a Windows estate yields many per host"
  dim "this looks like a scan that logged in but never examined patch level"
else
  DEPTH_VERDICT="ok"
  info "authentication depth ${DEPTH_H}.$(printf '%02d' $((AUTH_DEPTH % 100))) findings per authenticated host"
fi

# ---------------------------------------------------------------------
#  Credentialed coverage gate
#
#  kameKi exists to produce an AUTHENTICATED assessment. A run where the
#  credential reached nothing is not a weak authenticated assessment, it is an
#  unauthenticated one, and every "0" it reports for a credentialed check
#  means "never looked". Until now such a run produced a full report, exited
#  0, and buried the caveat in this self-check -- so it read downstream as a
#  clean estate.
#
#  The gate makes that outcome loud and machine-detectable. Set
#  MIN_AUTH_PCT=0 to suppress it when an unauthenticated sweep is what was
#  actually wanted.
MIN_AUTH_PCT="${MIN_AUTH_PCT:-1}"
AUTH_GATE="pass"
if [ "$MIN_AUTH_PCT" -gt 0 ] && [ "$APCT" -lt "$MIN_AUTH_PCT" ]; then
  AUTH_GATE="fail"
  echo
  err "CREDENTIALED COVERAGE GATE FAILED: ${APCT}% of live hosts authenticated (floor ${MIN_AUTH_PCT}%)"
  dim "This run cannot support an authenticated assessment claim. Every"
  dim "credentialed check reported zero because it never ran, not because"
  dim "the estate is clean. Do not report these zeros as findings of absence."
  if [ "$AUTH_FAIL" -gt 0 ]; then
    dim ""
    dim "Why each host refused the account is in auth-status.txt. The status"
    dim "code names the cause and they are not interchangeable:"
    for _st in STATUS_LOGON_FAILURE STATUS_ACCOUNT_LOCKED_OUT \
               STATUS_ACCOUNT_DISABLED STATUS_PASSWORD_EXPIRED \
               STATUS_NO_LOGON_SERVERS; do
      _n=$(gcnt "$_st" "$RAW/auth-smb.txt")
      [ "$_n" -gt 0 ] && dim "  $_st on $_n attempt(s)"
    done
    dim ""
    dim "A uniform STATUS_LOGON_FAILURE against hosts reporting the same"
    dim "domain the account was presented to means the credential itself is"
    dim "wrong, disabled or expired -- not that it belongs to another"
    dim "directory. Confirm the account, then re-run."
  fi
fi
# Hosts in scope that could not be assessed with credentials, and why. PCI
# wants these documented rather than quietly omitted.
: > "$RAW/credentialed-coverage-gap.txt"
if [ -s "$RAW/auth-fail.txt" ]; then
  while read -r _ip; do
    [ -z "$_ip" ] && continue
    _ipre=$(printf '%s' "$_ip" | sed 's/\./\\./g')
    _why=$(grep -E "(^|[[:space:]])${_ipre}[[:space:]]" "$RAW/auth-smb.txt" 2>/dev/null \
           | grep -oE 'STATUS_[A-Z_]+|The NETBIOS connection[^.]*' | sort -u | tr '\n' ' ')
    printf '%s\t%s\n' "$_ip" "${_why:-no status recorded}" \
      >> "$RAW/credentialed-coverage-gap.txt"
  done < "$RAW/auth-fail.txt"
fi

# =====================================================================
#  LLM annotation  (optional, local by default, never creates findings)
# =====================================================================
LLM_FP_COUNT=0; LLM_HOSTS=0
: > "$RAW/llm-triage.md"; : > "$RAW/llm-narrative.md"; : > "$RAW/llm-paths.md"
: > "$RAW/llm-fp-candidates.txt"

if llm_init; then
step "LLM annotation"

# ---- 1. false positive triage on Windows patch findings -------------
#  This is the highest value use. WES-NG does not model cumulative
#  update supersedence, so fully patched hosts get flagged. The model
#  reasons over build, UBR and the installed hotfix list, which no rule
#  in this script can do. It classifies only the CVEs it is given.
if [ -s "$RAW/windows-cves.csv" ] && [ "$WIN_CVES" -gt 0 ]; then
  info "triaging Windows patch findings for supersedence"
  SYS_PROMPT='You analyse Windows patch data for a vulnerability assessment.

You receive a host OS caption, build number, UBR, the installed hotfix IDs, and a list of CVEs a scanner claims are unpatched. Microsoft ships cumulative updates that supersede individual security updates, so scanners that compare against a per-CVE patch list produce false positives on fully patched hosts.

Classify each supplied CVE. Rules you must follow:
- Only classify CVE identifiers present in the input. Never introduce another identifier.
- If a later cumulative update in the installed list plausibly supersedes the fix, classify it likely_false_positive.
- If the OS build predates the fix and no superseding update is installed, classify it likely_genuine.
- If you cannot determine it from the data given, classify it uncertain. Prefer uncertain over guessing.

Respond with JSON only, no prose outside it:
{"likely_false_positive":[],"likely_genuine":[],"uncertain":[],"reasoning":"two sentences"}'

  {
    echo "## Patch Finding Triage"
    echo
    echo "Supersedence analysis per host. This addresses the known WES-NG"
    echo "limitation where cumulative updates are not modelled."
    echo
  } >> "$RAW/llm-triage.md"

  for f in "$RAW"/sysinfo/*.txt; do
    [ -e "$f" ] || continue
    [ "$LLM_CALLS" -ge "$LLM_MAX_CALLS" ] && break
    h=$(basename "$f" .txt)
    hc=$(gcnt "^$h," "$RAW/windows-cves.csv")
    [ "$hc" -eq 0 ] && continue

    osline=$(grep -i '^OS Name' "$f" | head -1)
    osver=$(grep -i '^OS Version' "$f" | head -1)
    kbs=$(grep -oE 'KB[0-9]{6,7}' "$f" | sort -u | tr '\n' ' ')
    cves=$(grep "^$h," "$RAW/windows-cves.csv" | cut -d',' -f2 | grep '^CVE-' | sort -u | head -40 | tr '\n' ' ')
    [ -z "$cves" ] && continue

    USR="Host: $h
$osline
$osver
Installed hotfixes: ${kbs:-none listed}
CVEs the scanner claims are unpatched: $cves"

    printf "    %-18s " "$h"
    if ANS=$(llm_ask "$SYS_PROMPT" "$USR"); then
      CLEAN=$(printf '%s' "$ANS" | sed -n '/{/,/}/p')
      FP=$(printf '%s' "$CLEAN" | jq -r '.likely_false_positive[]?' 2>/dev/null)
      GEN=$(printf '%s' "$CLEAN" | jq -r '.likely_genuine[]?' 2>/dev/null)
      UNC=$(printf '%s' "$CLEAN" | jq -r '.uncertain[]?' 2>/dev/null)
      RSN=$(printf '%s' "$CLEAN" | jq -r '.reasoning // empty' 2>/dev/null)

      # refuse any identifier the model introduced that was not in the input
      VALID_FP=""
      for c in $FP; do
        case " $cves " in *" $c "*) VALID_FP="$VALID_FP $c" ;; esac
      done
      NFP=$(printf '%s' "$VALID_FP" | wc -w)
      LLM_FP_COUNT=$((LLM_FP_COUNT + NFP))
      LLM_HOSTS=$((LLM_HOSTS + 1))
      for c in $VALID_FP; do echo "$h,$c" >> "$RAW/llm-fp-candidates.txt"; done

      {
        echo "### $h"
        echo
        [ -n "$osline" ] && echo "\`$(echo "$osline" | tr -s ' ')\`"
        echo
        echo "| Class | Count | CVEs |"
        echo "| --- | ---: | --- |"
        echo "| Likely false positive | $NFP | $(echo $VALID_FP | tr ' ' ', ') |"
        echo "| Likely genuine | $(echo $GEN | wc -w) | $(echo $GEN | tr ' ' ', ') |"
        echo "| Uncertain | $(echo $UNC | wc -w) | $(echo $UNC | tr ' ' ', ') |"
        echo
        [ -n "$RSN" ] && { echo "> $RSN"; echo; }
      } >> "$RAW/llm-triage.md"
      echo "${GRN}$NFP likely FP${RST} of $hc"
    else
      echo "${DIM}skipped${RST}"
    fi
  done
  [ "$LLM_FP_COUNT" -gt 0 ] && warn "$LLM_FP_COUNT finding(s) flagged as likely false positives, verify before reporting"
fi

# ---- 2. executive narrative -----------------------------------------
#  Fed metrics only, never raw findings, to keep the hallucination
#  surface as small as possible.
if [ "$LLM_CALLS" -lt "$LLM_MAX_CALLS" ]; then
  info "drafting executive narrative"
  NAR_SYS='You write the executive summary of a vulnerability assessment for a technical audience such as a CISO or head of infrastructure.

Rules:
- Use only the figures supplied. Never state a number that is not in the input.
- If authentication depth is low, say plainly that the assessment did not verify patch level and the findings below it are therefore incomplete. Do not soften this.
- Three short paragraphs maximum. No headings, no bullet points, no preamble.
- Plain professional English. No marketing language, no filler.'

  NAR_USR="Hosts in scope: $NTARGETS
Hosts responding: $LIVE
Hosts where credentials took effect: $SYSOK
Authenticated coverage: ${COVER_PCT}%
Authenticated findings per authenticated host: ${DEPTH_H}.$(printf '%02d' $((AUTH_DEPTH % 100)))
Depth verdict: $DEPTH_VERDICT
Unique CVEs: $ALL_CVES
CVEs on the CISA actively exploited list: $KEV_HITS
Confirmed exploitable services: $MOD_VULN
Attack paths identified: $PATHS
Hosts without SMB signing: $NOSIGN
Hosts with SMBv1: $SMBV1
Kerberoastable accounts: $KERB_H
AS-REP roastable accounts: $ASREP_H
ADCS findings: $ADCS_H
End of life systems: $EOL
Hosts that failed authentication: $AUTH_FAIL"

  if NAR=$(llm_ask "$NAR_SYS" "$NAR_USR"); then
    printf '%s\n' "$NAR" > "$RAW/llm-narrative.md"
    info "narrative drafted"
  fi
fi

# ---- 3. attack path expansion ---------------------------------------
#  The hardcoded rules cover the common chains. This looks for
#  combinations the rules do not encode.
if [ "$PATHS" -gt 0 ] && [ "$LLM_CALLS" -lt "$LLM_MAX_CALLS" ]; then
  info "expanding attack path analysis"
  PATH_SYS='You are a penetration tester reviewing internal vulnerability assessment output.

Given a list of conditions found on a Windows domain estate, identify realistic attack chains that combine two or more of them. 

Rules:
- Base every chain only on the conditions listed. Do not assume conditions that are not stated.
- For each chain give: the conditions it combines, the sequence, and the outcome.
- Maximum five chains, ordered by likelihood of success.
- Be specific about technique names where they apply.
- Markdown bullet points. No preamble.'

  PATH_USR="Conditions found:
$(cat "$RAW/attack-paths.txt")
Hosts without SMB signing: $NOSIGN
Hosts with SMBv1 enabled: $SMBV1
Hosts allowing null sessions: $NULLS
Writable shares: $WRITABLE
Kerberoastable accounts: $KERB_H
AS-REP roastable accounts: $ASREP_H
ADCS findings: $ADCS_H
LDAP signing not enforced: $LDAPSIGN
GPP credential exposure: $GPP
Confirmed exploitable services: $MOD_VULN
Accounts with password not required: $PWDNR
Hosts where our credentials are local admin: $AUTH_OK"

  if EXP=$(llm_ask "$PATH_SYS" "$PATH_USR"); then
    printf '%s\n' "$EXP" > "$RAW/llm-paths.md"
    info "attack path analysis drafted"
  fi
fi

info "LLM calls used: $LLM_CALLS of $LLM_MAX_CALLS"
fi

# =====================================================================
#  Report
# =====================================================================
step "Building report"
{
echo "# Authenticated Vulnerability Assessment"
echo
echo "**Generated:** $STAMP  "
echo "**Runtime:** ${MINS} minutes  "
[ "$UNPRIV" -eq 1 ] && echo "**Scan privilege:** unprivileged. nmap used TCP connect probes, so live-host discovery undercounts and OS detection did not run.  "
echo "**Profile:** \`$PROFILE\` ($PORTSPEC, $JOBS workers)  "
echo "**Windows credentials:** $CREDLBL  "
echo "**Linux credentials:** $([ "$SSH_ON" -eq 1 ] && echo supplied || echo "not supplied")  "
echo "**Evidence:** \`$RAW/\`"
echo
# The verdict belongs where a reader starts, not in a self-check section
# after the findings. A run that authenticated nowhere produced a full
# report with the caveat buried, and downstream it read as a clean estate.
if [ "$AUTH_GATE" = fail ]; then
  echo "---"
  echo
  echo "> ## This is not an authenticated assessment"
  echo ">"
  echo "> Credentials took effect on **${APCT}% of ${LIVE} live hosts**. Every"
  echo "> credentialed check below reports zero because it never ran, not"
  echo "> because the estate is clean. Patch level, configuration baseline,"
  echo "> Active Directory posture and the exploit modules were **not"
  echo "> assessed**, and the zeros against them are not findings of absence."
  echo ">"
  echo "> The hosts that refused the account, and the status code for each,"
  echo "> are in \`$RAW/credentialed-coverage-gap.txt\`. Resolve"
  echo "> authentication and re-run before this is used to evidence an"
  echo "> authenticated internal scan."
  echo
fi
echo "---"
echo
echo "## 1. Executive Summary"
echo
echo "| | |"
echo "| --- | --- |"
echo "| Hosts in scope | $NTARGETS |"
echo "| Hosts responding | $LIVE |"
echo "| SMB authenticated | $AUTH_OK (${APCT}% of live) |"
[ "$RUN_SA" -eq 1 ]  && echo "| Patch level collected | $SYSOK (${SPCT}% of live) |"
echo "| Unique CVEs | $ALL_CVES |"
echo "| **Actively exploited (CISA KEV)** | **$KEV_HITS** |"
echo "| Confirmed exploitable services | $MOD_VULN |"
echo "| Attack paths identified | $PATHS |"
echo
echo "### Did this assessment actually authenticate?"
echo
echo "Two axes. Breadth without depth is the failure mode that looks like success."
echo
echo '```'
printf "  breadth  %5s%%   hosts where credentials took effect\n" "$COVER_PCT"
printf "  depth    %2d.%02d     authenticated findings per such host\n" "$DEPTH_H" "$((AUTH_DEPTH % 100))"
echo '```'
echo
case "$DEPTH_VERDICT" in
  none)
    echo "> **No authenticated findings were produced.** Credentials may have been"
    echo "> accepted, but the authenticated check set did not execute. Patch level"
    echo "> was not examined on any host. This assessment is unauthenticated in"
    echo "> substance regardless of how it was configured."
    echo ;;
  shallow)
    echo "> **Authentication was shallow.** Credentials took effect on ${COVER_PCT}% of"
    echo "> hosts but produced only ${DEPTH_H}.$(printf '%02d' $((AUTH_DEPTH % 100))) authenticated finding(s) per host. A genuine"
    echo "> authenticated assessment of a Windows estate surfaces missing cumulative"
    echo "> updates, registry configuration and installed software on every host."
    echo "> Treat the patch-level conclusions in this report as unverified."
    echo ;;
esac
if [ "$COVER_PCT" -lt 80 ]; then
  echo "> **Coverage warning.** Authenticated assessment reached ${COVER_PCT}% of hosts."
  echo "> Patch level was not verified on the remainder."
  echo
fi
if [ "$PATHS" -gt 0 ]; then
  echo "### Attack paths"; echo
  while read -r l; do [ -n "$l" ] && echo "- $l"; done < "$RAW/attack-paths.txt"; echo
fi
if [ "$KEV_HITS" -gt 0 ]; then
  echo "### Actively exploited CVEs, remediate first"; echo
  echo '```'; cat "$RAW/cve-kev.txt"; echo '```'; echo
fi
echo "### Highest risk hosts"; echo
if [ -s "$RAW/risk-scores.txt" ]; then
  echo "| Risk | Host |"; echo "| --- | --- |"
  head -20 "$RAW/risk-scores.txt" | while read -r s h; do echo "| $s / 1000 | $h |"; done
else echo "_No scored hosts._"; fi
echo

echo "---"; echo
echo "## 2. Assessment Coverage"; echo
echo "| Check | Method | Result |"
echo "| --- | --- | --- |"
[ "$RUN_SA" -eq 1 ]  && echo "| Windows patch level | WES-NG vs MSRC | $WIN_CVES CVEs, $WIN_CRIT critical |"
[ "$RUN_SA" -eq 1 ]  && echo "| NSE vulnerability scripts | nmap \`$NSE_SET\` | $NSE_HITS vulnerable states |"
# This table is the one a reader scans to decide what was covered, so a
# check that never ran must say so HERE and not only in a later section.
# "ADCS | NetExec adcs | 0 findings" is read as "assessed, nothing found";
# writing "not assessed" in the result column is the whole point of the
# state tracking above.
res(){ # count, unit, state
  if state_is_measured "$3"; then echo "$1 $2"; else echo "**$(state_label "$3")**"; fi
}
MODS_ST=$([ "${MOD_NOTRUN:-0}" -lt "${MOD_TOTAL:-0}" ] && echo assessed || echo bannered)
echo "| Windows exploit modules | NetExec, $MOD_TOTAL modules | $(res "$MOD_VULN" vulnerable "$MODS_ST") |"
echo "| ADCS | NetExec adcs | $(res "$ADCS_H" findings "$ADCS_ST") |"
echo "| Kerberoasting | NetExec | $(res "$KERB_H" accounts "$KERB_ST") |"
echo "| AS-REP roasting | NetExec | $(res "$ASREP_H" accounts "$ASREP_ST") |"
echo "| Delegation | NetExec --trusted-for-delegation | $(res "$DELEG_H" findings "$DELEG_ST") |"
echo "| LDAP signing | NetExec ldap-checker | $(res "$LDAPSIGN" findings "$LDAPSIGN_ST") |"
echo "| LDAP channel binding | NetExec connection banner | $LDAPCB host(s) present no LDAPS certificate |"
echo "| SMB signing | NetExec | $NOSIGN unsigned |"
echo "| SMBv1 | NetExec | $SMBV1 hosts |"
echo "| Null sessions | NetExec | $NULLS hosts |"
echo "| GPP credentials | NetExec | $(res "$GPP" findings "$GPP_ST") |"
echo "| Config baseline | NetExec wcc | $(res "$WCC_FAIL" failures "$WCC_ST") |"
echo "| Writable shares | NetExec | $(res "$WRITABLE" shares "$SHARES_ST") |"
echo "| TLS | $([ "$HAVE_TESTSSL" -eq 1 ] && echo testssl.sh || echo "nmap ssl scripts") | $TLS_ISSUES issues, $TLSN endpoints |"
[ "$HAVE_NUCLEI" -eq 1 ] && echo "| Web applications | nuclei | C:$NC H:$NH M:$NM L:$NL |"
[ "$HAVE_NUCLEI" -eq 0 ] && echo "| Web applications | **not assessed, nuclei absent** | - |"
echo "| SNMP | onesixtyone | $SNMPN default strings |"
echo "| End of life OS | nmap committed fingerprint, or a 95%+ top guess | $EOL windows, $LINUX_EOL linux |"
echo "| Linux inventory | SSH | $LINUX_OK hosts |"
echo
[ "$RUN_SA" -eq 1 ] && { echo "> **Validation note.** WES-NG infers missing patches from the installed hotfix"; \
  echo "> list and does not fully model cumulative update supersedence. Fully patched"; \
  echo "> hosts can be reported as vulnerable. Validate against build and UBR."; echo; }

if [ "$RUN_SA" -eq 1 ]; then
echo "---"; echo
echo "## 3. Windows Patch Level"; echo
echo "Two methods are reported separately because they have opposite error"
echo "profiles and must not be read as one number."; echo
echo "**MSRC build comparison** compares the OS build each host reports against"
echo "the build Microsoft states fixes each CVE. For cumulative-update Windows"
echo "that is the complete supersedence check, so it cannot report a patch the"
echo "host already has. It covers the operating system only."; echo
echo "**WES-NG** maps the hotfix list from \`systeminfo\` against the MSRC"
echo "bulletin feed. It reaches beyond the OS, but its own documentation states"
echo "that \"the data provided by Microsoft's MSRC feed is frequently incomplete"
echo "and false positives are reported by wes.py\". Treat its output as leads to"
echo "confirm, not as confirmed findings."; echo
echo "---"; echo
echo "### MSRC build comparison"; echo
if [ "$MSRC_ASSESSED" -gt 0 ]; then
  echo "Hosts assessed: **$MSRC_ASSESSED** of $AUTH_OK authenticated  "
  echo "Hosts behind the required build: **$MSRC_BEHIND**  "
  echo "Distinct CVEs: **$MSRC_CVES**  "
  echo "Actively exploited per Microsoft: **$MSRC_EXPL**"; echo
  if [ -s "$RAW/windows-patch-msrc.csv" ]; then
    echo "#### Highest scoring, with the KB that fixes each"; echo
    echo '```'
    { head -1 "$RAW/windows-patch-msrc.csv"
      tail -n +2 "$RAW/windows-patch-msrc.csv" \
        | sort -t',' -k3 -rn | head -40; } | cut -d',' -f1-9
    echo '```'; echo
  fi
  if awk -F',' 'NR>1 && $8=="yes"' "$RAW/windows-patch-msrc.csv" 2>/dev/null | grep -q .; then
    echo "#### Microsoft records these as exploited in the wild"; echo
    echo '```'
    awk -F',' 'NR>1 && $8=="yes"{print $1","$2","$3","$6}' \
      "$RAW/windows-patch-msrc.csv" | sort -u | head -40
    echo '```'; echo
  fi
  echo "#### Per-host coverage, including what could not be assessed"; echo
  echo "A host that could not be read is a coverage gap, not an absence of"
  echo "findings, and is listed here for that reason."; echo
  echo '```'; cat "$RAW/windows-patch-coverage.csv" | head -60; echo '```'; echo
  if awk -F',' 'NR>1 && $12=="yes"' "$RAW/windows-patch-coverage.csv" 2>/dev/null | grep -q .; then
    echo "> Some hosts sit below the oldest month in the data window, so their"
    echo "> CVE counts are a floor and not a total: updates released before the"
    echo "> window are missing as well and are not counted."; echo
  fi
else
  echo "_Not assessed. Either no host authenticated, or Microsoft's patch data"
  echo "was not compiled on this machine (\`sudo $0 update\`)._"; echo
fi
echo "### WES-NG, hotfix-list inference"; echo
if [ "$WIN_CVES" -gt 0 ]; then
  echo "### CVE count by host"; echo
  echo '```'; tail -n +2 "$RAW/windows-cves.csv" | cut -d',' -f1 | sort | uniq -c | sort -rn | head -40; echo '```'; echo
  echo "### Critical severity"; echo
  echo '```'; head -1 "$RAW/windows-cves.csv"; grep -i critical "$RAW/windows-cves.csv" | head -50; echo '```'
else echo "_No data. No hosts authenticated, or remote command execution was blocked._"; fi
echo
echo "## 3C. NSE Vulnerability Findings"; echo
if [ "$NSE_HITS" -gt 0 ]; then echo '```'; grep -B6 'VULNERABLE' "$RAW/nse-all.txt" 2>/dev/null | head -150; echo '```'
elif [ "${NSE_SCANNED:-0}" -eq 0 ] && [ "$HOSTS_OPEN" -gt 0 ]; then
  # Never "nothing found" when nothing was looked at. nmap segfaulted on
  # every host once and this section said no vulnerable state was reported,
  # which a reader would take as an assessment rather than a tool failure.
  echo "**Not assessed.** nmap did not complete on any of the $HOSTS_OPEN hosts"
  echo "with open ports, so this is a coverage gap and not a finding of"
  echo "absence. ${NSE_PARTIAL:-0} output file(s) were created and abandoned"
  echo "mid-scan. Per-host exit status is in \`$RAW/nse-failed.txt\`; status 139"
  echo "is a segmentation fault."
else
  echo "_No NSE script reported a vulnerable state on the ${NSE_SCANNED:-0} host(s) assessed._"
  [ "${NSE_FAILED:-0}" -gt 0 ] && { echo; echo "${NSE_FAILED} host(s) failed; see \`$RAW/nse-failed.txt\`."; }
fi
echo
fi

echo "---"; echo
echo "## 4. Confirmed Exploitable"; echo
if [ -s "$RAW/vuln-summary.txt" ]; then
  echo '```'; cat "$RAW/vuln-summary.txt"; echo '```'; echo
  echo '```'; head -80 "$RAW/vuln-detail.txt"; echo '```'
else echo "_No hosts flagged by ms17-010, zerologon, petitpotam, nopac, smbghost, printnightmare, spooler, webdav or coerce_plus._"; fi
echo

echo "## 5. Active Directory"; echo
echo "### ADCS"; echo '```'; head -40 "$RAW/ad/adcs.txt" 2>/dev/null || echo "No data"; echo '```'; echo
echo "### Kerberoastable accounts"; echo '```'; grep -iE 'krb5tgs|sAMAccountName|\[\+\]' "$RAW/ad/kerberoast.txt" 2>/dev/null | head -30 || echo "None"; echo '```'; echo
echo "### AS-REP roastable accounts"; echo '```'; grep -iE 'krb5asrep|\[\+\]' "$RAW/ad/asreproast.txt" 2>/dev/null | head -30 || echo "None"; echo '```'; echo
echo "### Delegation"; echo '```'; head -30 "$RAW/ad/delegation.txt" 2>/dev/null || echo "No data"; echo '```'; echo
echo "### LDAP signing and channel binding"; echo '```'; head -30 "$RAW/ad/ldap-signing.txt" 2>/dev/null || echo "No data"; echo '```'; echo
echo "### Machine account quota"; echo '```'; grep -i quota "$RAW/ad/machine-quota.txt" 2>/dev/null | head -10 || echo "No data"; echo '```'; echo
echo "### Password not required"; echo '```'; head -20 "$RAW/ad/pwd-not-required.txt" 2>/dev/null || echo "None"; echo '```'; echo
echo "### Credentials in user descriptions"; echo '```'; grep -iE 'pass|pwd' "$RAW/ad/user-descriptions.txt" 2>/dev/null | head -20 || echo "None"; echo '```'; echo

echo "## 6. TLS"; echo
echo '```'
if [ "$HAVE_TESTSSL" -eq 1 ]; then grep -rhE 'VULNERABLE|NOT ok' "$RAW/tls/" 2>/dev/null | sort | uniq -c | sort -rn | head -60 || echo "No issues"
else grep -E 'VULNERABLE|SSLv2|SSLv3|TLSv1\.0|weak|expired' "$RAW/tls/nmap-ssl.txt" 2>/dev/null | head -60 || echo "No issues"; fi
echo '```'; echo

echo "## 7. Web Applications"; echo
echo "| Severity | Count |"; echo "| --- | --- |"
echo "| Critical | $NC |"; echo "| High | $NH |"; echo "| Medium | $NM |"; echo "| Low | $NL |"; echo
if [ -s "$RAW/nuclei.json" ]; then
  echo '```'
  jq -r 'select(.info.severity=="critical" or .info.severity=="high" or .info.severity=="medium")|"\(.info.severity|ascii_upcase)  \(.host)  \(.info.name)"' "$RAW/nuclei.json" 2>/dev/null | head -100
  echo '```'
else echo "_No web findings._"; fi
echo

echo "---"; echo
echo "## 8. Configuration"; echo
echo "SMB signing not required: **$NOSIGN**  "
echo "SMBv1 enabled: **$SMBV1**  "
echo "Null sessions permitted: **$NULLS**  "
echo "Writable shares: **$WRITABLE**"; echo
echo "### Hosts without SMB signing"; echo
echo '```'; grep 'signing:False' "$RAW/auth-smb.txt" 2>/dev/null | awk '{print $2,$4}' | sort -u | head -60 || echo "None"; echo '```'; echo
echo "### Configuration baseline failures"; echo '```'; head -100 "$RAW/config-check.txt" 2>/dev/null || echo "No data"; echo '```'; echo
echo "### Group Policy credential exposure"; echo '```'; grep -iE 'password|username' "$RAW/gpp-password.txt" "$RAW/gpp-autologin.txt" 2>/dev/null | head -30 || echo "None"; echo '```'; echo
echo "### Writable shares"; echo '```'; grep -i 'READ,WRITE' "$RAW/shares.txt" 2>/dev/null | head -60 || echo "None"; echo '```'; echo
echo "### Password policy"; echo '```'; head -60 "$RAW/password-policy.txt" 2>/dev/null; echo '```'; echo
echo "### Local administrators"; echo '```'; head -80 "$RAW/local-admins.txt" 2>/dev/null; echo '```'; echo
echo "### Endpoint protection"; echo '```'; head -60 "$RAW/endpoint-protection.txt" 2>/dev/null; echo '```'; echo

echo "## 9. End of Life Systems"; echo
echo "### Windows"; echo '```'; [ -s "$RAW/eol-os.txt" ] && cat "$RAW/eol-os.txt" || echo "None detected"; echo '```'; echo
echo "### Linux"; echo '```'; [ -s "$RAW/linux-eol.txt" ] && cat "$RAW/linux-eol.txt" || echo "None detected"; echo '```'; echo

echo "## 10. Other Protocols"; echo
echo "MSSQL authenticated: **$MSSQL_OK**  "
echo "WinRM authenticated: **$WINRM_OK**  "
echo "SNMP default strings: **$SNMPN**"; echo
[ "$SNMPN" -gt 0 ] && { echo '```'; cat "$RAW/snmp.txt"; echo '```'; echo; }

if [ "${NSE_FAILED:-0}" -gt 0 ] || [ "${TLS_CUT:-0}" -gt 0 ]; then
  echo "### Tooling that did not complete"; echo
  [ "${NSE_FAILED:-0}" -gt 0 ] && {
    echo "nmap failed on ${NSE_FAILED} of $HOSTS_OPEN host(s), which therefore"
    echo "have no NSE coverage at all."; echo; }
  [ "${TLS_CUT:-0}" -gt 0 ] && {
    echo "${TLS_CUT} TLS endpoint(s) exceeded the ${TLS_CAP} cap and were not"
    echo "assessed; they are listed in \`$RAW/tls-timeout.txt\`."; echo; }
fi

echo "---"; echo
echo "## 10B. Vulnerability Data Provenance"; echo
echo "PCI DSS v4.0.1 requirement 11.3.1 requires that the scan tool \"is kept up"
echo "to date with the latest vulnerability information\", and testing procedure"
echo "11.3.1.c has the assessor examine that it is. This is that evidence: what"
echo "each data source was, when it was fetched, and the digest of the exact"
echo "bytes used."; echo
echo "| Source | Version or window | Fetched | Size | SHA-256 |"
echo "|---|---|---|---|---|"
if msrc_ready; then
  msrc_py window --db "$MSRC_DB" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
w = d.get("window") or {}
rows = d.get("provenance") or []
months = ", ".join(w.get("months_with_windows_data") or []) or "none"
print("| MSRC CVRF (compiled table) | %s | %s | %d documents | - |"
      % (months, (rows[0].get("fetched") if rows else None) or "-", len(rows)))
for p in sorted(rows, key=lambda r: r.get("month") or ""):
    print("| %s | document v%s, released %s | %s | %s bytes | `%s` |"
          % (p.get("source") or "-", p.get("document_version") or "?",
             (p.get("current_release") or "?")[:10], p.get("fetched") or "-",
             p.get("bytes") or "?", (p.get("sha256") or "-")[:16] + "..."))
if w.get("empty_months"):
    print()
    print("Months fetched that carried no Windows build data: %s. These are"
          % ", ".join(w["empty_months"]))
    print("published before their Patch Tuesday; they are recorded so the window")
    print("is not narrowed without the reader being told.")
' 2>/dev/null
else
  echo "| MSRC CVRF | not compiled | - | - | - |"
fi
for _f in "$HOME/.kameki-kev.json:CISA KEV catalogue" \
          "$HOME/definitions.zip:WES-NG definitions"; do
  _p="${_f%%:*}"; _n="${_f#*:}"
  if [ -s "$_p" ]; then
    printf "| %s | - | %s | %s bytes | \`%s...\` |\n" "$_n" \
      "$(date -u -r "$_p" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo -)" \
      "$(wc -c < "$_p" | tr -d ' ')" \
      "$(sha256sum "$_p" 2>/dev/null | cut -c1-16 || echo '-')"
  else
    printf "| %s | absent | - | - | - |\n" "$_n"
  fi
done
echo
echo "---"; echo
echo "## 11. Coverage Gaps"; echo
echo "### SMB authentication failed"; echo
if [ -s "$RAW/auth-fail.txt" ]; then
  echo "No configuration or patch level assessment exists for these hosts."; echo
  echo '```'; cat "$RAW/auth-fail.txt"; echo '```'
else echo "_All reachable hosts authenticated._"; fi
echo
if [ "$RUN_SA" -eq 1 ] && [ "$AUTH_OK" -gt "$SYSOK" ]; then
  echo "### Authenticated but command execution blocked"; echo
  echo "$(( AUTH_OK - SYSOK )) host(s) authenticated but returned no systeminfo, likely EDR or policy restriction. Configuration data exists for them, patch level does not."; echo
fi
echo "### No response to discovery"; echo
if [ -s "$RAW/no-response.txt" ]; then echo '```'; cat "$RAW/no-response.txt"; echo '```'
else echo "_All targets responded._"; fi
echo
if [ "$MULTI" -eq 1 ] && [ -s "$RAW/working-creds.txt" ]; then
  echo "### Successful credential pairs"; echo; echo '```'; head -100 "$RAW/working-creds.txt"; echo '```'; echo
fi

echo "---"; echo
if [ "$LLM_ON" -eq 1 ]; then
echo "---"; echo
echo "## 11B. Machine Assisted Analysis"; echo
echo "> Everything in this section was produced by a language model"
echo "> (\`$LLM_MODEL\`) reasoning over the findings above. It annotates"
echo "> results the scanners produced and cannot introduce findings of its"
echo "> own. Sections 1 through 11 are deterministic and reproduce"
echo "> identically on a rerun; this section does not. Treat it as analyst"
echo "> assistance, verify before it reaches a client."
echo
if [ -s "$RAW/llm-narrative.md" ]; then
  echo "### Executive narrative"; echo
  cat "$RAW/llm-narrative.md"; echo
fi
if [ "$LLM_FP_COUNT" -gt 0 ]; then
  echo "### Suspected false positives"; echo
  echo "**$LLM_FP_COUNT finding(s)** across $LLM_HOSTS host(s) may be false"
  echo "positives caused by cumulative update supersedence, which WES-NG does"
  echo "not model. Verify each against the host build and UBR before removing"
  echo "or reporting it."
  echo
  echo '```'
  head -60 "$RAW/llm-fp-candidates.txt" 2>/dev/null
  echo '```'
  echo
  echo "Per host reasoning: \`$RAW/llm-triage.md\`"
  echo
fi
if [ -s "$RAW/llm-paths.md" ]; then
  echo "### Extended attack path analysis"; echo
  echo "Chains beyond the rules encoded in section 1."; echo
  cat "$RAW/llm-paths.md"; echo
fi
fi

echo "---"; echo
echo "## 12. OS Inventory"; echo
echo '```'; head -250 "$RAW/os-inventory.txt" 2>/dev/null; echo '```'; echo

echo "## 13. Evidence"; echo; echo "| File | Contents |"; echo "| --- | --- |"
echo "| \`$RAW/cve-all.txt\` | Every unique CVE, all sources |"
echo "| \`$RAW/cve-kev.txt\` | CVEs on the CISA exploited list |"
echo "| \`$RAW/risk-scores.txt\` | Per host risk score |"
echo "| \`$RAW/attack-paths.txt\` | Correlated attack paths |"
[ "$RUN_SA" -eq 1 ]  && echo "| \`$RAW/windows-cves.csv\` | WES-NG Windows CVEs per host |"
[ "$RUN_SA" -eq 1 ]  && echo "| \`$RAW/sysinfo/\` | Raw systeminfo per host |"
[ "$RUN_SA" -eq 1 ]  && echo "| \`$RAW/nse/\` | NSE output per host |"
echo "| \`$RAW/mods/\` | Exploit module output |"
echo "| \`$RAW/ad/\` | Active Directory findings |"
echo "| \`$RAW/linux/\` | Linux inventory per host |"
echo "| \`$RAW/tls/\` | TLS assessment per endpoint |"
echo "| \`$RAW/nuclei.json\` | Web findings, JSON |"
echo "| \`$RAW/services.xml\` | Full nmap XML |"
echo "| \`$RAW/ports/map.txt\` | Open ports per host |"
echo
echo "## 14. Recommended Order of Work"; echo
N=1
[ "$KEV_HITS" -gt 0 ]  && { echo "$N. Remediate the $KEV_HITS actively exploited CVEs."; N=$((N+1)); }
[ "$MOD_VULN" -gt 0 ]  && { echo "$N. Patch the confirmed exploitable services."; N=$((N+1)); }
[ "$PATHS" -gt 0 ]     && { echo "$N. Break the attack paths in section 1."; N=$((N+1)); }
[ "$AUTH_FAIL" -gt 0 ] && { echo "$N. Resolve authentication on $AUTH_FAIL host(s), they are unassessed."; N=$((N+1)); }
[ "$RUN_SA" -eq 1 ]    && { echo "$N. Validate WES-NG findings against build and UBR before reporting."; N=$((N+1)); }
[ "$SSH_ON" -eq 0 ]    && echo "$N. Supply SSH credentials to assess Linux hosts at package level."
echo
} > "$MD"

# =====================================================================
#  Deliverables, and what happens to the evidence
# =====================================================================
DELIVERABLES=""
if [ "${REPORT:-1}" -eq 1 ] && [ -n "${ORG:-}" ]; then
  step "Deliverables"
  if report_deps_ok; then
    DELIVERABLES="${ORG// /-}-deliverables-${DATE}"
    if build_deliverables "$RAW" "$DELIVERABLES" "$ORG" "${LABEL:-}" \
                           targets.txt "${EXPECT:-}"; then
      info "four files written to $DELIVERABLES/"
    else
      warn "the deliverables could not be built; the evidence is intact"
      DELIVERABLES=""
    fi
  else
    report_missing_note
  fi
elif [ "${REPORT:-1}" -eq 1 ]; then
  step "Deliverables"
  dim "set ORG to the client name to build the four client files, e.g."
  dim "  sudo ORG='Acme Bank' $0 run"
  dim "or build them later:  $0 report --raw $RAW --org 'Acme Bank'"
fi

# The evidence is removed only when the deliverables that replace it were
# actually produced. Deleting it after a failed build would leave nothing at
# all, and deleting it when no report was requested would throw away the only
# output the run made.
#
# Note what this costs: every finding in those four files names the evidence
# file behind it, and those citations no longer resolve. PCI DSS expects scan
# records to be retained, and an assessor asking to see the raw output cannot
# be answered. KEEP_EVIDENCE=1 retains it.
if [ -n "$DELIVERABLES" ] && [ "${KEEP_EVIDENCE:-0}" -eq 0 ]; then
  rm -rf "${RAW:?}" "${MD:?}"
  EVIDENCE_NOTE="removed (KEEP_EVIDENCE=1 to retain)"
else
  EVIDENCE_NOTE="$RAW/"
fi

echo
info "complete in ${MINS} minutes"
if [ -n "$DELIVERABLES" ]; then
  echo "    deliverables $DELIVERABLES/"
  [ "${KEEP_EVIDENCE:-0}" -eq 0 ] && \
    echo "    ${YEL}evidence${RST}     $EVIDENCE_NOTE"
  [ "${KEEP_EVIDENCE:-0}" -eq 1 ] && echo "    evidence     $RAW/"
else
  echo "    report   $MD"
  echo "    evidence $RAW/"
fi
echo
echo "    coverage  live $LIVE/$NTARGETS   smb-auth $AUTH_OK (${APCT}%)$([ "$RUN_SA" -eq 1 ] && echo "   patch-data $SYSOK")"
echo "    findings  cve $ALL_CVES   ${RED}kev $KEV_HITS${RST}   exploitable $(cfg_cell "$MOD_VULN" "$([ "$MOD_NOTRUN" -lt "$MOD_TOTAL" ] && echo assessed || echo bannered)")   web $((NC+NH+NM))   tls $TLS_ISSUES"
echo "    ad        adcs $(ad_cell "$ADCS_H" "$ADCS_ST")   kerberoast $(ad_cell "$KERB_H" "$KERB_ST")   asrep $(ad_cell "$ASREP_H" "$ASREP_ST")   ldap-sign $(ad_cell "$LDAPSIGN" "$LDAPSIGN_ST")"
echo "    paths     $PATHS attack path(s)"

# Exit non-zero when the run cannot support the claim it was commissioned to
# make, so a pipeline or a scheduled job notices. The evidence and the report
# are still written: a failed gate is a result worth keeping, not a crash.
if [ "$AUTH_GATE" = fail ]; then
  echo
  err "exit 3: credentialed coverage gate failed, see the Self check above"
  exit 3
fi
