#!/usr/bin/env bash
# External assessment: the stages that make findings, plus the driver.
# Sourced by kameki.sh after lib/external.sh.
#
# Everything here runs against live production on somebody's perimeter, with a
# comprehensive default. That makes being blocked part way the normal case, so
# each stage carries a canary: a URL that answered 200 before the stage began is
# re-checked after it. If the canary stops answering, a control in the path cut
# the stage short and whatever the stage did not find is NOT ASSESSED. Without
# that, "no administrative path was found" and "we were blocked after fifty
# requests" are the same empty file.

# Status code for one URL, or 000 when nothing answered.
ext_canary(){
  curl -s -o /dev/null -w '%{http_code}' --max-time 12 \
       ${EXT_HTTP_AUTH:+-H "$EXT_HTTP_AUTH"} "$1" 2>/dev/null || echo 000
}

# Pick the canary: the first URL that answered 200 in the HTTP surface.
ext_pick_canary(){
  awk -F'\t' '$2==200{print $1; exit}' "$RAW/http-surface.txt" 2>/dev/null
}

# Run a stage body between two canary checks and record which of the three
# states the stage ended in.
ext_guarded(){          # check-name, url, command...
  local check="$1" url="$2"; shift 2
  local before after
  before=$(ext_canary "$url")
  "$@"
  after=$(ext_canary "$url")
  if [ "$before" = "200" ] && [ "$after" != "200" ]; then
    ext_state "$check" "$url" not-assessed "canary fell from $before to $after mid-stage"
    printf '%s\t%s\t%s\n' "$url" "$before" "$after" >> "$RAW/${check}-blocked.txt"
    warn "$check on $url: a control in the path cut it short ($before -> $after)"
    dim "recorded as NOT ASSESSED, not as nothing found"
    return 1
  fi
  ext_state "$check" "$url" done "canary $before -> $after"
  return 0
}

# ---------------------------------------------------------------------------
#  Stage E4  Vulnerability detection
# ---------------------------------------------------------------------------
ext_nuclei(){
  step "Stage E4  Vulnerability detection"
  if is_done extnuclei; then info "skipped (resume)"; else
    : > "$RAW/nuclei-blocked.txt"
    if ! have nuclei; then
      warn "nuclei absent: no template-based detection ran"
      ext_state nuclei scope not-assessed "nuclei absent"
      mark_done extnuclei
      return 0
    fi
    [ -s "$RAW/http-urls.txt" ] || cut -f1 "$RAW/http-surface.txt" 2>/dev/null > "$RAW/http-urls.txt"
    local canary; canary=$(ext_pick_canary)
    # Comprehensive by default: the whole template set, severity floor at info so
    # the inventory entries have evidence too. Rate limited per host, because a
    # perimeter that rate-limits is more likely to block the scan than to answer
    # it, and a blocked scan assesses nothing.
    ext_guarded nuclei "${canary:-http://localhost}" \
      nuclei -list "$RAW/http-urls.txt" -jsonl -o "$RAW/nuclei.jsonl" \
             -severity "$EXT_NUCLEI_SEVERITY" -rate-limit "$EXT_HTTP_RATE" \
             -concurrency 10 -timeout 10 -retries 1 -stats -silent \
             ${EXT_HTTP_AUTH:+-H "$EXT_HTTP_AUTH"} \
             ${EXT_NUCLEI_TEMPLATES:+-templates "$EXT_NUCLEI_TEMPLATES"} \
      </dev/null >/dev/null 2>&1 || true
    # nuclei writes JSONL and report/kameki_parse.py reads JSONL, so there is
    # nothing to convert. An earlier version here parsed the lines and wrote a
    # pretty-printed array instead, which the parser then read line by line and
    # found no objects in -- every template match silently discarded.
    [ -f "$RAW/nuclei.jsonl" ] && mv "$RAW/nuclei.jsonl" "$RAW/nuclei.json"
    [ -f "$RAW/nuclei.json" ] || : > "$RAW/nuclei.json"
    mark_done extnuclei
  fi
  local n; n=$(cnt "$RAW/nuclei.json")
  info "template matches: ${n:-0}"
  [ -s "$RAW/nuclei-blocked.txt" ] && \
    warn "$(cnt "$RAW/nuclei-blocked.txt") target(s) stopped answering mid-scan: NOT assessed"
  return 0
}

# ---------------------------------------------------------------------------
#  Stage E5  Transport security
# ---------------------------------------------------------------------------
ext_tls(){
  step "Stage E5  Transport security"
  if is_done exttls; then info "skipped (resume)"; else
    mkdir -p "$RAW/tls"
    : > "$RAW/tls-timeout.txt"
    # A port allowlist cannot know which ports a client chose. On a real
    # perimeter the one interesting service answered TLS on 10443 -- a common
    # SSL-VPN port, absent from this list -- so it was never reviewed, while
    # nmap had already labelled it ssl/. The list stays as the floor, because
    # a port can speak TLS without nmap recognising the service, and anything
    # nmap called ssl/ or tls/ is added to it.
    awk -F: '{print $1":"$2}' "$RAW/open-ports.txt" \
      | grep -E ':(443|8443|9443|10443|636|993|995|465|587|990|3389|5986)$' \
      > "$RAW/tls-endpoints.txt" 2>/dev/null || : > "$RAW/tls-endpoints.txt"
    awk '/^Nmap scan report for /{ip=$NF; gsub(/[()]/,"",ip); next}
         /^[0-9]+\/tcp[[:space:]]+open[[:space:]]+(ssl|tls)\//{
           split($1,a,"/"); if (ip!="") print ip":"a[1] }' \
        "$RAW/service-cves.txt" 2>/dev/null >> "$RAW/tls-endpoints.txt" || true
    sort -u -o "$RAW/tls-endpoints.txt" "$RAW/tls-endpoints.txt"
    if have tlsx && [ -s "$RAW/tls-endpoints.txt" ]; then
      tlsx -list "$RAW/tls-endpoints.txt" -json -silent -expired -self-signed \
           -mismatched -untrusted -cipher -tls-version -o "$RAW/tlsx.json" \
           </dev/null >/dev/null 2>&1 || ext_note "tlsx exited non-zero"
    fi
    if have testssl.sh && [ -s "$RAW/tls-endpoints.txt" ]; then
      while read -r e; do
        [ -z "$e" ] && continue
        f="$RAW/tls/$(printf '%s' "$e" | tr ':' '_').txt"
        if have timeout; then
          timeout -k 20 "$EXT_TLS_CAP" testssl.sh --quiet --color 0 \
            --severity MEDIUM --sneaky "$e" > "$f" 2>&1
          rc=$?
        else
          testssl.sh --quiet --color 0 --severity MEDIUM --sneaky "$e" </dev/null > "$f" 2>&1
          rc=$?
        fi
        # 124 and 137 are the timeout killing it. An endpoint cut short has NOT
        # been assessed and must never be read as one with no issues.
        if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
          printf '%s\n' "$e" >> "$RAW/tls-timeout.txt"
          ext_state tls "$e" not-assessed "testssl.sh timed out at ${EXT_TLS_CAP}"
        else
          ext_state tls "$e" done ""
        fi
      done < "$RAW/tls-endpoints.txt"
    elif [ -s "$RAW/tls-endpoints.txt" ]; then
      # "comes from tlsx only" is true only when tlsx is there. With neither
      # tool the stage still prints its endpoint count, so the report shows
      # TLS endpoints with nothing behind them and a warning that named a
      # source that also did not run.
      if have tlsx; then
        warn "testssl.sh absent: TLS detail comes from tlsx only"
      else
        warn "neither tlsx nor testssl.sh: NO TLS endpoint was assessed"
        ext_state tooling scope not-assessed "neither tlsx nor testssl.sh is installed, so the endpoints listed as speaking TLS had no certificate, protocol version or cipher suite examined at all"
      fi
    fi
    mark_done exttls
  fi
  info "TLS endpoints: $(cnt "$RAW/tls-endpoints.txt")"
  [ -s "$RAW/tls-timeout.txt" ] && \
    warn "$(cnt "$RAW/tls-timeout.txt") endpoint(s) timed out: NOT assessed"
  return 0
}

# ffuf records url, status, length, words and content type -- and no body. One
# tab-separated row per hit, so an entry parses a stable format rather than
# ffuf's JSON shape.
ext_content_normalise(){
  python3 - "$1" "$2" <<'PY' 2>/dev/null || : > "$2"
import json, os, sys
src, dst = sys.argv[1], sys.argv[2]
rows = []
if os.path.exists(src):
    try:
        d = json.load(open(src, encoding='utf-8', errors='replace'))
    except ValueError:
        d = {}
    for r in d.get('results', []):
        rows.append('\t'.join(str(r.get(k, '')) for k in
                    ('url', 'status', 'length', 'words', 'lines', 'content-type')))
open(dst, 'w').write('\n'.join(rows) + ('\n' if rows else ''))
PY
}

# A status of 200 on .git/config is not evidence that a repository is exposed:
# a catch-all route returns 200 for every path, which is why ffuf is run with
# -ac. For the paths a finding would actually rest on, the first two kilobytes
# are fetched once and kept, so the finding cites content rather than a status
# code. Bounded at forty paths per host: this is evidence for a report, not a
# mirror of the site.
ext_content_evidence(){
  [ -s "$1" ] || return 0
  awk -F'\t' '$2==200 && $3+0>0 {print $1}' "$1" \
    | grep -iE '\.(git|svn|hg|env|bak|old|sql|zip|config|json|ya?ml)|/actuator|/swagger|server-status|phpinfo|\.tar\.gz' \
    | head -40 | while read -r hit; do
        hk="$(printf '%s' "$hit" | tr -c 'A-Za-z0-9._-' '_')"
        curl -s --max-time 10 --range 0-2047 \
             ${EXT_HTTP_AUTH:+-H "$EXT_HTTP_AUTH"} "$hit" \
             > "$RAW/content-evidence/$hk.head" 2>/dev/null || true
      done
  return 0
}

# ---------------------------------------------------------------------------
#  Stage E6  Content discovery
#
#  The stage most likely to be stopped by a control, and the one where being
#  stopped is most easily mistaken for a clean result.
# ---------------------------------------------------------------------------
ext_content(){
  step "Stage E6  Content discovery"
  if [ "${EXT_CONTENT:-1}" -eq 0 ]; then
    info "skipped (EXT_CONTENT=0)"
    while read -r u; do [ -n "$u" ] && ext_state content "$u" not-assessed "disabled by operator"; done \
      < "$RAW/http-urls.txt"
    return 0
  fi
  if is_done extcontent; then info "skipped (resume)"; else
    mkdir -p "$RAW/content"
    : > "$RAW/content-blocked.txt"
    if ! have ffuf; then
      warn "ffuf absent: no content discovery ran"
      while read -r u; do [ -n "$u" ] && ext_state content "$u" not-assessed "ffuf absent"; done \
        < "$RAW/http-urls.txt"
      mark_done extcontent
      return 0
    fi
    [ -f "$EXT_WORDLIST" ] || { warn "wordlist not found: $EXT_WORDLIST"; mark_done extcontent; return 0; }
    mkdir -p "$RAW/content-evidence"
    while read -r u; do
      [ -z "$u" ] && continue
      key="$(printf '%s' "$u" | tr -c 'A-Za-z0-9._-' '_')"
      f="$RAW/content/$key.json"
      ext_guarded content "$u" \
        ffuf -u "${u%/}/FUZZ" -w "$EXT_WORDLIST" -o "$f" -of json \
             -rate "$EXT_HTTP_RATE" -t 20 -timeout 10 -ac -s \
             ${EXT_HTTP_AUTH:+-H "$EXT_HTTP_AUTH"} </dev/null >/dev/null 2>&1 || true
      ext_content_normalise "$f" "$RAW/content/$key.txt"
      ext_content_evidence "$RAW/content/$key.txt"
    done < "$RAW/http-urls.txt"
    mark_done extcontent
  fi
  local hits; hits=$(cat "$RAW"/content/*.txt 2>/dev/null | grep -c . | tr -d ' ')
  info "paths answering: ${hits:-0}"
  if [ -s "$RAW/content-blocked.txt" ]; then
    warn "$(cnt "$RAW/content-blocked.txt") target(s) blocked mid-discovery: NOT assessed"
    dim "the report says so per asset; it does not say no path was found"
  fi
  return 0
}

# ---------------------------------------------------------------------------
#  Stage E7  Credentialed collection against internet-facing hosts
#
#  Most external estates expose none of this, and that is the healthy case. An
#  estate where a domain account authenticates from the internet is a finding in
#  its own right, separate from whatever the session then reveals, so the stage
#  records the fact of success as loudly as its contents.
# ---------------------------------------------------------------------------
ext_credentialed(){
  step "Stage E7  Credentialed collection"
  mkdir -p "$RAW/ad"
  for f in auth-status.txt auth-ok.txt auth-fail.txt shares.txt smb-security.txt \
           null-session.txt local-admins.txt password-policy.txt; do
    [ -f "$RAW/$f" ] || : > "$RAW/$f"
  done

  SMB_HOSTS="$RAW/smb-hosts.txt"; WINRM_HOSTS="$RAW/winrm-hosts.txt"; SSH_HOSTS="$RAW/ssh-hosts.txt"
  grep -E ':445$'  "$RAW/open-ports.txt" 2>/dev/null | cut -d: -f1 | sort -uV > "$SMB_HOSTS"  || : > "$SMB_HOSTS"
  grep -E ':5985$|:5986$' "$RAW/open-ports.txt" 2>/dev/null | cut -d: -f1 | sort -uV > "$WINRM_HOSTS" || : > "$WINRM_HOSTS"
  grep -E ':22$'   "$RAW/open-ports.txt" 2>/dev/null | cut -d: -f1 | sort -uV > "$SSH_HOSTS"  || : > "$SSH_HOSTS"
  info "internet-facing SMB $(cnt "$SMB_HOSTS")  WinRM $(cnt "$WINRM_HOSTS")  SSH $(cnt "$SSH_HOSTS")"
  if [ "$(cnt "$SMB_HOSTS")" -gt 0 ]; then
    warn "SMB is answering from the internet on $(cnt "$SMB_HOSTS") host(s)"
    dim "that is a finding whatever the credentialed stage goes on to show"
  fi

  if [ ! -s "$EXT_USER_FILE" ] || [ ! -s "$EXT_PASS_FILE" ]; then
    info "no credentials supplied: this is an unauthenticated assessment"
    dim "every host answering SMB, WinRM or SSH is recorded as NOT ASSESSED for"
    dim "patch state and configuration, which is the honest statement and the"
    dim "one an unauthenticated external report most needs to make"
    while read -r h; do [ -n "$h" ] && ext_state credentialed "$h" not-assessed "no credentials supplied"; done \
      < <(cat "$SMB_HOSTS" "$WINRM_HOSTS" "$SSH_HOSTS" 2>/dev/null | sort -uV)
    return 0
  fi
  if ! have nxc; then
    warn "netexec absent: credentials were supplied but cannot be used"
    while read -r h; do [ -n "$h" ] && ext_state credentialed "$h" not-assessed "netexec absent"; done \
      < <(cat "$SMB_HOSTS" "$WINRM_HOSTS" "$SSH_HOSTS" 2>/dev/null | sort -uV)
    return 0
  fi

  if is_done extcred; then info "skipped (resume)"; else
    U=$(head -1 "$EXT_USER_FILE"); P=$(head -1 "$EXT_PASS_FILE")
    for proto in smb winrm; do
      hostfile="$SMB_HOSTS"; [ "$proto" = winrm ] && hostfile="$WINRM_HOSTS"
      [ -s "$hostfile" ] || continue
      nxc "$proto" "$hostfile" -u "$U" -p "$P" >> "$RAW/auth-status.txt" 2>&1 || true
    done
    if [ -s "$SSH_HOSTS" ] && [ -s "$EXT_SSH_USER_FILE" ]; then
      nxc ssh "$SSH_HOSTS" -u "$(head -1 "$EXT_SSH_USER_FILE")" \
          -p "$(head -1 "$EXT_SSH_PASS_FILE")" >> "$RAW/auth-status.txt" 2>&1 || true
    fi
    if [ -s "$SMB_HOSTS" ]; then
      nxc smb "$SMB_HOSTS" -u "$U" -p "$P" --shares >> "$RAW/shares.txt" 2>&1 || true
      nxc smb "$SMB_HOSTS" -u "$U" -p "$P" --pass-pol >> "$RAW/password-policy.txt" 2>&1 || true
      nxc smb "$SMB_HOSTS" -u "$U" -p "$P" --local-groups >> "$RAW/local-admins.txt" 2>&1 || true
      nxc smb "$SMB_HOSTS" -u '' -p '' --shares >> "$RAW/null-session.txt" 2>&1 || true
      cp "$RAW/auth-status.txt" "$RAW/smb-security.txt" 2>/dev/null || true
    fi
    mark_done extcred
  fi

  # A credentialed logon needs a non-empty account AND a domain separator. An
  # anonymous null bind prints the same [+] marker with an empty account, and
  # counting those as logons fabricated four authenticated hosts on one
  # engagement, two of them domain controllers.
  AUTH_OK=$(awk '/\[\+\]/{for(i=1;i<=NF;i++) if ($i ~ /[\\:]/) {
                   split($i,a,/[\\:]/); if (a[2] != "") {print $2; break}}}' \
                 "$RAW/auth-status.txt" 2>/dev/null | sort -uV | tee "$RAW/auth-ok.txt" | wc -l | tr -d ' ')
  if [ "${AUTH_OK:-0}" -gt 0 ]; then
    err "CREDENTIALS ACCEPTED FROM THE INTERNET on ${AUTH_OK} host(s)"
    dim "recorded as a finding in its own right, not only as a collection result"
  fi
  info "credentialed hosts: ${AUTH_OK:-0} of $(cnt "$SMB_HOSTS") SMB-reachable"
  return 0
}

# ---------------------------------------------------------------------------
#  Stage E8  Cloud posture, read-only
# ---------------------------------------------------------------------------
ext_cloud(){
  step "Stage E8  Cloud posture"
  if [ -z "${EXT_CLOUD:-}" ]; then
    info "no cloud profile supplied (--cloud aws:<profile>)"
    return 0
  fi
  mkdir -p "$RAW/cloud"
  provider="${EXT_CLOUD%%:*}"; profile="${EXT_CLOUD#*:}"
  if have prowler; then
    prowler "$provider" --profile "$profile" --output-formats json-ocsf \
            --output-directory "$RAW/cloud" --status FAIL >/dev/null 2>&1 || \
      ext_note "prowler exited non-zero"
    ext_state cloud "$provider:$profile" done prowler
  elif have scout; then
    scout "$provider" --profile "$profile" --report-dir "$RAW/cloud" \
          --no-browser >/dev/null 2>&1 || ext_note "scout exited non-zero"
    ext_state cloud "$provider:$profile" done scoutsuite
  else
    warn "neither prowler nor scoutsuite is installed: cloud posture NOT assessed"
    dim "install with: $0 install --cloud     (pip install prowler)"
    ext_state cloud "$provider:$profile" not-assessed "no cloud audit tool installed"
    return 0
  fi
  info "cloud findings written to $RAW/cloud/"
  return 0
}

# ---------------------------------------------------------------------------
#  Coverage
#
#  What was assessed, what was not, and why -- per asset, from check-state.txt.
#  An external assessment is mostly unauthenticated by nature, so the gate here
#  does not fail a run for low credentialed coverage the way the internal one
#  does. It fails when a CONTROL stopped the assessment, because that is the
#  case a reader cannot tell from a clean result.
# ---------------------------------------------------------------------------
ext_coverage(){
  step "Coverage"
  : > "$RAW/external-coverage-gap.txt"
  for st in not-assessed; do
    awk -F'\t' -v s="$st" '$3==s{printf "%s\t%s\t%s\n",$1,$2,$4}' "$RAW/check-state.txt" \
      >> "$RAW/external-coverage-gap.txt" 2>/dev/null || true
  done
  NA=$(cnt "$RAW/external-coverage-gap.txt")
  BLOCKED=$(cat "$RAW"/*-blocked.txt 2>/dev/null | grep -c . | tr -d ' ')
  printf '  %-34s %s\n' "assets in authorised scope" "$(cnt "$RAW/in-scope.txt")"
  printf '  %-34s %s\n' "answered on at least one port" "$(cnt "$RAW/live.txt")"
  printf '  %-34s %s\n' "not probed, outside authorisation" "$(cnt "$RAW/third-party.txt")"
  printf '  %-34s %s\n' "checks ending NOT ASSESSED" "${NA:-0}"
  printf '  %-34s %s\n' "stages a control cut short" "${BLOCKED:-0}"
  # Everything ext_note recorded. These are tool failures, and a tool that did
  # not run is not a finding of nothing -- it is the absence of a measurement,
  # which is the one thing this report must never present as a clean result.
  if [ -s "$RAW/external-notes.txt" ]; then
    warn "$(cnt "$RAW/external-notes.txt") tool failure(s) during this run:"
    sed 's/^/      /' "$RAW/external-notes.txt"
    dim "each one means a check did not complete. The assets it covered are"
    dim "reported as NOT ASSESSED, not as assessed and clean."
    EXT_GATE_FAILED=1
  fi
  if [ "${BLOCKED:-0}" -gt 0 ]; then
    warn "a control in the path stopped ${BLOCKED} stage(s) part way"
    dim "those assets are reported as NOT ASSESSED. Re-run from an allowlisted"
    dim "source address, or lower EXT_HTTP_RATE, before treating them as clean."
    EXT_GATE_FAILED=1
  fi
  return 0
}

# ---------------------------------------------------------------------------
#  Driver
# ---------------------------------------------------------------------------
cmd_external(){
  local out="" label="" expect=""
  EXT_SCOPE_FILE="${EXT_SCOPE_FILE:-scope.txt}"
  EXT_USER_FILE="${EXT_USER_FILE:-user.txt}"
  EXT_PASS_FILE="${EXT_PASS_FILE:-pass.txt}"
  EXT_SSH_USER_FILE="${EXT_SSH_USER_FILE:-ssh-user.txt}"
  EXT_SSH_PASS_FILE="${EXT_SSH_PASS_FILE:-ssh-pass.txt}"

  while [ $# -gt 0 ]; do
    case "$1" in
      --org)           ORG="$2"; shift 2 ;;
      --label)         label="$2"; shift 2 ;;
      --scope)         EXT_SCOPE_FILE="$2"; shift 2 ;;
      --out)           out="$2"; shift 2 ;;
      --user)          EXT_USER_FILE="$2"; shift 2 ;;
      --pass|--secret) EXT_PASS_FILE="$2"; shift 2 ;;
      --ssh-user)      EXT_SSH_USER_FILE="$2"; shift 2 ;;
      --ssh-pass)      EXT_SSH_PASS_FILE="$2"; shift 2 ;;
      --http-auth)     EXT_HTTP_AUTH="$2"; shift 2 ;;
      --cloud)         EXT_CLOUD="$2"; shift 2 ;;
      --authorization) EXT_AUTHORIZATION="$2"; shift 2 ;;
      --expect)        expect="$2"; shift 2 ;;
      --safe)          EXT_CONTENT=0; EXT_NUCLEI_SEVERITY="low,medium,high,critical"
                       EXT_HTTP_RATE=20; shift ;;
      --ports)         EXT_PORTS="$2"; shift 2 ;;
      # Flags, not only environment variables. sudo on a default Debian
      # sudoers refuses -E with "preserving the entire environment is not
      # supported", and then ORG=... EXT_HTTP_RATE=25 sudo -E ./kameki.sh
      # loses BOTH. ORG failed loudly because it is required. The rate limit
      # failed silently and the run went out at the default -- which is the
      # one setting whose whole purpose is not to overwhelm a live perimeter.
      --branding)      KAMEKI_BRANDING="$2"; export KAMEKI_BRANDING; shift 2 ;;
      --expected)      KAMEKI_EXPECTED="$2"; export KAMEKI_EXPECTED; shift 2 ;;
      --rate)          EXT_RATE="$2"; shift 2 ;;
      --http-rate)     EXT_HTTP_RATE="$2"; shift 2 ;;
      --max-assets)    EXT_MAX_ASSETS="$2"; shift 2 ;;
      --max-inscope)   EXT_MAX_INSCOPE="$2"; shift 2 ;;
      --no-discover)   EXT_DISCOVER=0; shift ;;
      --connect)       EXT_SCAN_TYPE=c; shift ;;
      --syn)           EXT_SCAN_TYPE=s; shift ;;
      --keep-evidence) KEEP_EVIDENCE=1; shift ;;
      -h|--help)       cmd_usage ;;
      --*)             err "unknown option: $1"
                       dim "run '$0 --help' for the options this accepts"
                       exit 1 ;;
      *) shift ;;
    esac
  done

  # Comprehensive by default, as configured. Each of these is the knob to turn
  # when a perimeter starts refusing, and lowering the rate is almost always
  # better than losing coverage.
  EXT_PORTS="${EXT_PORTS:-1-65535}"
  EXT_RATE="${EXT_RATE:-1000}"
  # CONNECT by default. SYN is faster and is the conventional privileged sweep,
  # but it needs a raw socket, and the one failure it produces is the one this
  # tool exists to prevent: on a NAT'd virtual interface the SYN/ACK may never
  # reach that socket, every port reads filtered, and a live estate is reported
  # as not responding. CONNECT uses the ordinary socket path, so a filtered
  # result means the path really is filtered. --syn opts back in where the
  # extra speed over 65535 ports matters.
  EXT_SCAN_TYPE="${EXT_SCAN_TYPE:-c}"
  case "$EXT_SCAN_TYPE" in
    c|s) ;;
    *) err "--connect or --syn, not '$EXT_SCAN_TYPE'"; exit 1 ;;
  esac
  EXT_HTTP_RATE="${EXT_HTTP_RATE:-50}"
  EXT_VERSION_INTENSITY="${EXT_VERSION_INTENSITY:-7}"
  EXT_MINCVSS="${EXT_MINCVSS:-5.0}"
  EXT_HOST_TIMEOUT="${EXT_HOST_TIMEOUT:-20m}"
  EXT_TLS_CAP="${EXT_TLS_CAP:-300}"
  EXT_CRAWL_DEPTH="${EXT_CRAWL_DEPTH:-3}"
  EXT_NUCLEI_SEVERITY="${EXT_NUCLEI_SEVERITY:-info,low,medium,high,critical}"
  EXT_WORDLIST="${EXT_WORDLIST:-$(kameki_self_dir)/wordlists/content.txt}"
  EXT_MAX_ASSETS="${EXT_MAX_ASSETS:-2000}"
  EXT_MAX_INSCOPE="${EXT_MAX_INSCOPE:-1024}"
  EXT_GATE_FAILED=0
  # build_deliverables redacts the engagement credential out of the
  # evidence before the generator sees it, and reads PASS_FILE to know
  # what to redact.
  PASS_FILE="$EXT_PASS_FILE"
  RAW="kameki-ext-raw-${DATE}"
  MD="kameki-external-${DATE}.md"

  [ -s "$EXT_SCOPE_FILE" ] || {
    err "no scope file: $EXT_SCOPE_FILE"
    dim "one domain, host, address or network per line, e.g."
    dim "  printf 'example.com\\n198.51.100.0/24\\n' > scope.txt"
    exit 1; }
  [ -n "${ORG:-}" ] || { err "--org is required: it names the client on the cover"; exit 1; }

  # An aggressive run against somebody's production perimeter is an action with a
  # consequence, so the authorisation reference is recorded in the evidence
  # beside the findings rather than left in an email.
  if [ "${EXT_CONTENT:-1}" -eq 1 ] && [ -z "${EXT_AUTHORIZATION:-}" ]; then
    err "a comprehensive run needs --authorization <reference>"
    dim "content discovery and the full template set generate thousands of"
    dim "requests against a live perimeter. Pass the engagement reference, which"
    dim "is written into the evidence, or run with --safe."
    exit 1
  fi

  step "kameki external  v$VERSION"
  dim "scope file       $EXT_SCOPE_FILE"
  dim "authorisation    ${EXT_AUTHORIZATION:-none (--safe)}"
  dim "ports            $EXT_PORTS at $EXT_RATE pps"
  dim "http rate        $EXT_HTTP_RATE rps   templates ${EXT_NUCLEI_SEVERITY}"
  # If this says 50 when you asked for 25, sudo dropped the environment. The
  # header is printed before anything is probed precisely so that is catchable.
  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ -z "${KAMEKI_ENV_OK:-}" ]; then
    dim "running under sudo: check the rates above are the ones you asked for."
    dim "sudo may drop environment variables entirely; --rate and --http-rate"
    dim "are flags for that reason, or use: sudo env VAR=value $0 external ..."
  fi
  dim "content discov.  $([ "${EXT_CONTENT:-1}" -eq 1 ] && echo on || echo off)"
  # Said before anything is probed, because the deliverables are built ninety
  # minutes later and an unbranded set is only discovered when they are opened.
  # This is the third thing sudo silently dropped from a documented invocation,
  # after the client name and the rate limit.
  if [ -n "${KAMEKI_BRANDING:-}" ] && [ -f "${KAMEKI_BRANDING}" ]; then
    dim "branding         ${KAMEKI_BRANDING}"
  else
    warn "no branding configured: the four files will carry no logo and no"
    warn "contact address. Pass --branding <file>, or accept an unbranded set."
    dim "sudo drops environment variables, so KAMEKI_BRANDING set in your shell"
    dim "does not reach a run started with sudo -- hence the flag."
  fi

  mkdir -p "$RAW"
  {
    printf 'organisation: %s\n' "$ORG"
    printf 'authorization: %s\n' "${EXT_AUTHORIZATION:-none}"
    printf 'started: %s\n' "$(date -u +%FT%TZ)"
    printf 'scope-file: %s\n' "$EXT_SCOPE_FILE"
    printf 'profile: %s\n' "$([ "${EXT_CONTENT:-1}" -eq 1 ] && echo comprehensive || echo safe)"
  } > "$RAW/engagement.txt"

  ext_scope
  ext_ports
  ext_http
  ext_nuclei
  ext_tls
  ext_content
  ext_credentialed
  ext_cloud
  ext_coverage

  printf 'finished: %s\n' "$(date -u +%FT%TZ)" >> "$RAW/engagement.txt"

  step "Deliverables"
  [ -n "$out" ] || out="${ORG// /-}-external-${DATE}"
  if report_deps_ok; then
    if build_deliverables "$RAW" "$out" "$ORG" "${label:-External Perimeter}" \
                          "$RAW/in-scope.txt" "$expect"; then
      info "four files written to $out/"
    else
      warn "the deliverables could not be built; the evidence is intact at $RAW/"
    fi
  else
    report_missing_note
  fi

  if [ "${EXT_GATE_FAILED:-0}" -eq 1 ]; then
    err "exit 3: a control cut at least one stage short, see Coverage above"
    exit 3
  fi
  exit 0
}
