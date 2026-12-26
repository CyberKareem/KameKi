#!/usr/bin/env bash
# External assessment stages, sourced by kameki.sh for the `external` subcommand.
#
# kameKi proper assesses an internal estate with domain credentials. This file
# assesses what the internet can reach, which is a different problem in three
# ways that shape everything below.
#
# SCOPE IS NOT GIVEN, IT IS DISCOVERED, AND DISCOVERY CAN LEAVE SCOPE. An
# internal run is handed a target list. Here a domain is handed over and the
# assessment finds what is published under it -- and a published name routinely
# resolves to somebody else's address: a CDN edge, a SaaS tenant, a shared host.
# Scanning those is outside the authorisation and may be outside the law, so
# ext_scope() is a gate, not a stage. An address that cannot be shown to be in
# scope is recorded and never probed.
#
# A CONTROL IN THE PATH MAKES ABSENCE OF EVIDENCE LOOK LIKE EVIDENCE OF ABSENCE.
# A WAF that blocks content discovery after fifty requests produces exactly the
# same empty result as a host with nothing to find. So every check here records
# how it ENDED -- done, blocked, rate-limited, timed out -- per asset, and the
# coverage table reports that. The run is comprehensive by default, which makes
# being blocked part way the normal case rather than the exception.
#
# CREDENTIALS ARE THE EXCEPTION, NOT THE RULE. Where they are supplied and a host
# exposes SMB, WinRM or SSH, the NetExec collection kameKi already has is reused.
# Most external estates expose none of that, and an estate where a domain account
# authenticates from the internet is itself a finding.

# ---------------------------------------------------------------------------
#  Completion state
#
#  Three states, as everywhere else in this tool: assessed, not assessed, and a
#  finding. "Blocked" and "timeout" are both NOT ASSESSED and must never be
#  counted as a clean result. ext_state writes one line per asset per check so
#  the coverage table can say which, rather than leaving a reader to assume.
# ---------------------------------------------------------------------------
ext_state(){            # check, asset, state, detail
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >> "$RAW/check-state.txt"
}

# A response that means "a control stopped us", not "there is nothing here".
# 429 is explicit; 403 on EVERY request after some succeeded is a WAF; a
# connection reset mid-run is the same thing by another route.
ext_blocked_code(){ case "$1" in 429|406|503) return 0 ;; esac; return 1; }

# Written AND read. This was write-only: every tool failure it recorded went
# into a file nothing ever opened, so a stage that did not run looked exactly
# like a stage that found nothing. ext_coverage now prints them.
ext_note(){ printf '%s\n' "$*" >> "$RAW/external-notes.txt"; }

# ---------------------------------------------------------------------------
#  Stage E1  Attribution
#
#  Turn the scope into addresses, and decide which of them this assessment is
#  allowed to touch. Nothing after this stage reads targets.txt; everything
#  reads in-scope.txt, which is the subset this stage could justify.
# ---------------------------------------------------------------------------
ext_scope(){
  step "Stage E1  Attribution and scope"
  mkdir -p "$RAW"
  : > "$RAW/check-state.txt"

  # The scope file holds domains, hostnames, addresses, CIDRs or URLs, one per
  # line. Split them, because each needs a different route to an address.
  : > "$RAW/scope-domains.txt"; : > "$RAW/scope-hosts.txt"; : > "$RAW/scope-nets.txt"
  while read -r line; do
    line="${line%%#*}"; line="$(printf '%s' "$line" | tr -d '[:space:]')"
    [ -z "$line" ] && continue
    line="${line#http://}"; line="${line#https://}"; line="${line%%/*}"
    case "$line" in
      */*)                       printf '%s\n' "$line" >> "$RAW/scope-nets.txt" ;;
      *[0-9].[0-9]*[0-9].[0-9]*) case "$line" in
                                   *[a-zA-Z]*) printf '%s\n' "$line" >> "$RAW/scope-domains.txt" ;;
                                   *)          printf '%s\n' "$line" >> "$RAW/scope-hosts.txt" ;;
                                 esac ;;
      *)                         printf '%s\n' "$line" >> "$RAW/scope-domains.txt" ;;
    esac
  done < "$EXT_SCOPE_FILE"
  dim "scope: $(cnt "$RAW/scope-domains.txt") domain(s), $(cnt "$RAW/scope-hosts.txt") host(s), $(cnt "$RAW/scope-nets.txt") network(s)"

  # Passive enumeration only. Brute-forcing a zone is noisy, slow and finds
  # little that certificate transparency has not already published.
  : > "$RAW/assets.txt"
  if [ -s "$RAW/scope-domains.txt" ] && [ "${EXT_DISCOVER:-1}" -eq 1 ]; then
    if have subfinder; then
      subfinder -dL "$RAW/scope-domains.txt" -all -silent 2>/dev/null \
        </dev/null >> "$RAW/assets.txt" || ext_note "subfinder exited non-zero"
      ext_state discovery scope "$([ -s "$RAW/assets.txt" ] && echo done || echo empty)" subfinder
    else
      warn "subfinder absent: only the names given are assessed"
      ext_state discovery scope not-assessed "subfinder absent"
    fi
    if have amass && [ "${EXT_AMASS:-1}" -eq 1 ]; then
      amass enum -passive -df "$RAW/scope-domains.txt" -silent 2>/dev/null \
        </dev/null >> "$RAW/assets.txt" || ext_note "amass exited non-zero"
    fi
  fi
  cat "$RAW/scope-domains.txt" "$RAW/scope-hosts.txt" >> "$RAW/assets.txt"
  sort -u -o "$RAW/assets.txt" "$RAW/assets.txt"
  info "assets published under the scope: $(cnt "$RAW/assets.txt")"

  # A ceiling, even on a comprehensive run. Passive enumeration of one ordinary
  # domain returned 20,760 names in testing -- certificate transparency carries
  # a great deal that no longer exists -- and resolving then full-range scanning
  # that many assets is not thoroughness, it is a runaway that will be cut off
  # part way with no record of where it stopped. The overflow is written out and
  # counted as NOT ASSESSED rather than silently dropped, because a truncated
  # asset list that looks complete is the same defect as a blocked scan that
  # looks clean.
  if [ "$(cnt "$RAW/assets.txt")" -gt "$EXT_MAX_ASSETS" ]; then
    warn "discovery returned $(cnt "$RAW/assets.txt") assets, above the ceiling of $EXT_MAX_ASSETS"
    tail -n +"$((EXT_MAX_ASSETS + 1))" "$RAW/assets.txt" > "$RAW/assets-not-assessed.txt"
    head -n "$EXT_MAX_ASSETS" "$RAW/assets.txt" > "$RAW/assets.head" && mv "$RAW/assets.head" "$RAW/assets.txt"
    while read -r a; do
      [ -n "$a" ] && ext_state discovery "$a" not-assessed "above the EXT_MAX_ASSETS ceiling of $EXT_MAX_ASSETS"
    done < "$RAW/assets-not-assessed.txt"
    dim "the remainder is listed in assets-not-assessed.txt and reported as a"
    dim "coverage gap. Narrow the scope, or raise EXT_MAX_ASSETS deliberately."
  fi

  # Resolve. dnsx keeps the name -> address mapping, which matters later:
  # a finding is reported against the name a client publishes, not the address
  # a CDN happens to answer on today.
  : > "$RAW/resolved.txt"; : > "$RAW/takeover-candidates.txt"
  if have dnsx; then
    dnsx -l "$RAW/assets.txt" -a -cname -resp -silent </dev/null 2>/dev/null > "$RAW/dnsx.txt" || true
    awk '/\[A\]/{gsub(/[][]/,"",$3); print $1"\t"$3}' "$RAW/dnsx.txt" 2>/dev/null \
      | sort -u > "$RAW/resolved.txt"
    # A CNAME that resolves to nothing is a takeover CANDIDATE. It is not a
    # confirmed takeover: confirming one means registering the dangling name,
    # which is a change to a third party's service and not an assessment.
    awk '/\[CNAME\]/{gsub(/[][]/,"",$3); print $1"\t"$3}' "$RAW/dnsx.txt" 2>/dev/null \
      | while read -r name target; do
          if ! dnsx -d "$target" -a -silent 2>/dev/null | grep -q .; then
            printf '%s\t%s\tcname target does not resolve\n' "$name" "$target" \
              >> "$RAW/takeover-candidates.txt"
          fi
        done
  else
    warn "dnsx absent: resolution falls back to the system resolver"
    # The fallback returns addresses but does not follow CNAME chains, so the
    # dangling-name check above never runs and takeover-candidates.txt stays
    # empty. An empty file reads as "looked and found none"; record that the
    # check did not happen, or the whole class is absent without explanation.
    ext_state tooling scope not-assessed "dnsx is not installed, so names resolved through the system resolver, CNAME chains were not followed, and no subdomain-takeover candidate was looked for anywhere in this scope"
    while read -r a; do
      ip=$(getent hosts "$a" 2>/dev/null | awk '{print $1; exit}')
      [ -n "$ip" ] && printf '%s\t%s\n' "$a" "$ip"
    done < "$RAW/assets.txt" | sort -u > "$RAW/resolved.txt"
  fi
  cut -f2 "$RAW/resolved.txt" | sort -uV > "$RAW/resolved-ips.txt"
  # An address given literally, and every address in a declared network, is a
  # candidate in its own right. Building the candidate set from resolved NAMES
  # alone meant `--scope 198.51.100.7` and `--scope 198.51.100.0/24` both probed
  # nothing at all -- the most basic use of an external assessment, handed a
  # list of addresses, did nothing and said "no address could be shown to be in
  # scope". Found by running the subcommand end to end for the first time.
  cat "$RAW/scope-hosts.txt" >> "$RAW/resolved-ips.txt"
  while read -r net; do
    net="${net%%#*}"; net="$(printf '%s' "$net" | tr -d '[:space:]')"
    [ -z "$net" ] && continue
    ext_expand_net "$net" >> "$RAW/resolved-ips.txt"
  done < "$RAW/scope-nets.txt"
  sort -uV -o "$RAW/resolved-ips.txt" "$RAW/resolved-ips.txt"
  # address -> the name(s) published for it. A finding is reported against the
  # name a client publishes, not the address a provider answers on today, and
  # every entry that interpolates {hostname} reads this file.
  awk -F'\t' '{m[$2]=(m[$2]?m[$2]","$1:$1)} END{for(a in m) print a"\t"m[a]}' \
      "$RAW/resolved.txt" 2>/dev/null | sort -V > "$RAW/ip-names.txt"
  info "resolving names: $(cnt "$RAW/resolved.txt") -> $(cnt "$RAW/resolved-ips.txt") address(es)"
  [ -s "$RAW/takeover-candidates.txt" ] && \
    warn "dangling CNAME target(s): $(cnt "$RAW/takeover-candidates.txt") -- candidates, not confirmed"

  # The gate. An address is in scope when the operator declared it: a literal
  # host, inside a declared network, or inside a declared ASN. A name being in
  # scope does NOT put its address in scope, because the name may be pointed at
  # infrastructure the client does not own and cannot authorise.
  : > "$RAW/in-scope.txt"; : > "$RAW/third-party.txt"; : > "$RAW/cdn-fronted.txt"
  if have cdncheck; then
    cdncheck -silent -resp -i "$RAW/resolved-ips.txt" </dev/null 2>/dev/null > "$RAW/cdncheck.txt" || true
    awk 'NF>1{print $1"\t"$2}' "$RAW/cdncheck.txt" 2>/dev/null | sort -u > "$RAW/cdn-fronted.txt"
  else
    # cdn-fronted.txt stays empty, which is indistinguishable from "no address
    # is behind a provider". The origin-direct probe below is gated on that
    # file, so it does not run either, and the highest value finding an
    # external assessment produces cannot be reached. Say so in the evidence.
    warn "cdncheck absent: no provider attribution, and the origin probe cannot run"
    ext_state tooling scope not-assessed "cdncheck is not installed, so no address was attributed to a content delivery or scrubbing provider, and the origin-direct reachability probe that depends on that attribution did not run against any address in this scope"
  fi
  while read -r ip; do
    [ -z "$ip" ] && continue
    if grep -qxF "$ip" "$RAW/scope-hosts.txt" 2>/dev/null; then
      printf '%s\n' "$ip" >> "$RAW/in-scope.txt"; continue
    fi
    if [ -s "$RAW/scope-nets.txt" ] && ext_ip_in_nets "$ip" "$RAW/scope-nets.txt"; then
      printf '%s\n' "$ip" >> "$RAW/in-scope.txt"; continue
    fi
    reason=third-party-address
    grep -q "^${ip}	" "$RAW/cdn-fronted.txt" 2>/dev/null && reason=cdn-or-waf-edge
    # Keyed by the NAME a client publishes as well as the address. A single name
    # answered by four provider edges is one coverage statement about that name,
    # not four about addresses the client has never heard of.
    names=$(awk -F'\t' -v a="$ip" '$2==a{print $1}' "$RAW/resolved.txt" | paste -sd, -)
    printf '%s\t%s\t%s\n' "$ip" "$reason" "${names:-unnamed}" >> "$RAW/third-party.txt"
    for n in $(printf '%s' "${names:-unnamed}" | tr ',' ' '); do
      ext_state scope "$n" not-assessed "$reason ($ip)"
    done
  done < "$RAW/resolved-ips.txt"
  sort -uV -o "$RAW/in-scope.txt" "$RAW/in-scope.txt"

  # The ceiling bounds what is PROBED, never what is COUNTED. Truncating
  # in-scope.txt in place would delete the very addresses the coverage section
  # has to report as unassessed, so the full list stays and the stages read the
  # assessed subset instead.
  cp "$RAW/in-scope.txt" "$RAW/in-scope-assessed.txt"
  if [ "$(cnt "$RAW/in-scope.txt")" -gt "$EXT_MAX_INSCOPE" ]; then
    warn "$(cnt "$RAW/in-scope.txt") in-scope addresses, above the ceiling of $EXT_MAX_INSCOPE"
    tail -n +"$((EXT_MAX_INSCOPE + 1))" "$RAW/in-scope.txt" | while read -r ip; do
      [ -n "$ip" ] && ext_state scope "$ip" not-assessed "above the EXT_MAX_INSCOPE ceiling of $EXT_MAX_INSCOPE"
    done
    tail -n +"$((EXT_MAX_INSCOPE + 1))" "$RAW/in-scope.txt" >> "$RAW/assets-not-assessed.txt"
    head -n "$EXT_MAX_INSCOPE" "$RAW/in-scope.txt" > "$RAW/in-scope-assessed.txt"
  fi
  info "in authorised scope: $(cnt "$RAW/in-scope.txt") address(es), probing $(cnt "$RAW/in-scope-assessed.txt")"
  if [ -s "$RAW/third-party.txt" ]; then
    warn "NOT probed, outside the authorisation: $(cnt "$RAW/third-party.txt") address(es)"
    dim "listed in third-party.txt with a reason each; they appear in the report as"
    dim "coverage statements, never as hosts that were checked and found clean"
  fi
  if [ ! -s "$RAW/in-scope.txt" ]; then
    err "no address could be shown to be in scope"
    dim "declare the addresses or networks you are authorised to test, e.g."
    dim "  echo '198.51.100.0/24' >> $EXT_SCOPE_FILE"
    dim "a domain alone authorises enumeration, not scanning of wherever it points"
    exit 2
  fi
}

# Every address in a declared network, so a scope of nothing but a CIDR has
# something to probe. Bounded: a prefix shorter than EXT_MIN_PREFIX is not
# expanded, because /8 is sixteen million addresses and an operator who wrote
# one has almost certainly made a mistake. The refusal is loud rather than a
# silent empty set.
ext_expand_net(){
  local net="$1" base bits n first last i
  case "$net" in
    *:*) warn "IPv6 network not expanded: $net"; return 0 ;;
    */*) base="${net%%/*}"; bits="${net##*/}" ;;
    *)   printf '%s\n' "$net"; return 0 ;;
  esac
  case "$bits" in ''|*[!0-9]*) warn "unparseable prefix, not expanded: $net"; return 0 ;; esac
  if [ "$bits" -lt "${EXT_MIN_PREFIX:-20}" ]; then
    warn "$net is larger than /${EXT_MIN_PREFIX:-20} and was NOT expanded"
    dim "declare narrower networks, or raise EXT_MIN_PREFIX deliberately"
    ext_state scope "$net" not-assessed "network wider than /${EXT_MIN_PREFIX:-20}"
    return 0
  fi
  n=$(ext_ip2int "$base") || { warn "unparseable network: $net"; return 0; }
  first=$(( n & (0xFFFFFFFF << (32 - bits) & 0xFFFFFFFF) ))
  last=$(( first + (1 << (32 - bits)) - 1 ))
  i=$first
  while [ "$i" -le "$last" ]; do
    printf '%d.%d.%d.%d\n' $(( (i >> 24) & 255 )) $(( (i >> 16) & 255 )) \
                            $(( (i >> 8) & 255 )) $(( i & 255 ))
    i=$(( i + 1 ))
  done
}

# Is an address inside any CIDR in a file? Pure shell: no python dependency in
# the gate that decides what gets probed.
ext_ip_in_nets(){
  local ip="$1" f="$2" net bits base ipn netn mask
  ipn=$(ext_ip2int "$ip") || return 1
  while read -r net; do
    net="${net%%#*}"; net="$(printf '%s' "$net" | tr -d '[:space:]')"
    [ -z "$net" ] && continue
    case "$net" in *:*) continue ;; esac      # IPv6 handled by literal match only
    base="${net%%/*}"; bits="${net##*/}"
    # A prefix this cannot parse admits nothing. Reading /abc as /32 would be a
    # silent reinterpretation of a typo, and in a gate that decides whose
    # network gets probed, the safe reading of an unparseable line is none.
    case "$net" in
      */*) case "$bits" in ''|*[!0-9]*) continue ;; esac ;;
      *)   bits=32 ;;
    esac
    [ "$bits" -gt 32 ] && continue
    netn=$(ext_ip2int "$base") || continue
    if [ "$bits" -eq 0 ]; then return 0; fi
    mask=$(( 0xFFFFFFFF << (32 - bits) & 0xFFFFFFFF ))
    [ $(( ipn & mask )) -eq $(( netn & mask )) ] && return 0
  done < "$f"
  return 1
}

ext_ip2int(){
  local o1 o2 o3 o4 IFS=.
  case "$1" in *:*) return 1 ;; esac
  set -- $1
  [ $# -eq 4 ] || return 1
  o1=$1 o2=$2 o3=$3 o4=$4
  for o in "$o1" "$o2" "$o3" "$o4"; do
    case "$o" in ''|*[!0-9]*) return 1 ;; esac
    [ "$o" -gt 255 ] && return 1
  done
  echo $(( (o1 << 24) + (o2 << 16) + (o3 << 8) + o4 ))
}

# ---------------------------------------------------------------------------
#  Stage E2  Ports and services
#
#  naabu finds what answers, nmap says what it is. Two tools because a full
#  65535-port sweep with nmap -sV against an internet host takes hours, and a
#  naabu sweep followed by nmap on only the open ports takes minutes and
#  produces the same service detail. The output is written in nmap's own format
#  so the report layer's existing parser reads it unchanged.
# ---------------------------------------------------------------------------
ext_ports(){
  step "Stage E2  Ports and services"
  mkdir -p "$RAW/ports"
  if is_done extports; then info "skipped (resume)"; else
    : > "$RAW/open-ports.txt"
    if have naabu; then
      # -s is passed explicitly, never left to the default. naabu's default has
      # been both "s" and "c" across releases and it also depends on whether
      # the process is privileged, so a run that does not say which it used
      # cannot report which it used -- and the two fail in different ways. A
      # SYN sweep needs a raw socket, and on a NAT'd virtual interface, which
      # is what WSL2 gives you, the SYN/ACK can fail to come back to that
      # socket: every port then reads as filtered and the estate looks dead.
      # CONNECT goes through the ordinary socket path and is immune to that.
      printf 'port scan type: %s\n' "$EXT_SCAN_TYPE" >> "$RAW/engagement.txt"
      if ! naabu -list "$RAW/in-scope-assessed.txt" -p "$EXT_PORTS" -rate "$EXT_RATE" \
                 -s "$EXT_SCAN_TYPE" \
                 -silent -o "$RAW/naabu.txt" </dev/null 2>"$RAW/naabu.err" >/dev/null; then
        EXT_SCANNER_FAILED=1
        err "the port scanner exited non-zero -- NOTHING was scanned"
        say_err "$(tail -8 "$RAW/naabu.err" 2>/dev/null)" \
                "naabu printed nothing; it usually needs root for SYN scanning and libpcap to build"
      fi
      sort -u "$RAW/naabu.txt" 2>/dev/null > "$RAW/open-ports.txt" || true
    else
      warn "naabu absent: falling back to nmap on the top 1000 ports"
      ext_state ports scope not-assessed "naabu absent, only the top 1000 ports were scanned"
      # The fallback honours the same choice, for the same reason: unqualified,
      # nmap picks SYN when privileged, which is the mode that a NAT'd virtual
      # interface can break.
      local _nmap_scan='-sS'
      [ "$EXT_SCAN_TYPE" = "c" ] && _nmap_scan='-sT'
      printf 'port scan type: %s (nmap %s)\n' "$EXT_SCAN_TYPE" "$_nmap_scan" >> "$RAW/engagement.txt"
      nmap -Pn -n "$_nmap_scan" --top-ports 1000 --min-rate "$EXT_RATE" -iL "$RAW/in-scope-assessed.txt" \
           -oG "$RAW/naabu-fallback.gnmap" 2>"$RAW/nmap.err" >/dev/null \
        || { EXT_SCANNER_FAILED=1; err "the fallback port scan also failed"
             say_err "$(tail -8 "$RAW/nmap.err" 2>/dev/null)" "nmap printed nothing"; }
      awk '/Ports:/{split($0,a,"Ports: ");n=split(a[2],p,", ");
                    for(i=1;i<=n;i++){split(p[i],f,"/"); if(f[2]=="open") print $2":"f[1]}}' \
          "$RAW/naabu-fallback.gnmap" 2>/dev/null | sort -u > "$RAW/open-ports.txt" || true
    fi

    # live.txt and no-response.txt carry the meanings the report layer expects:
    # an address that answered on at least one port, and one that answered on
    # none. "Answered on none" is NOT "has nothing exposed" -- a filtering
    # device in front of a host produces exactly this result, and the knowledge
    # base has an entry that says so rather than letting it read as clean.
    cut -d: -f1 "$RAW/open-ports.txt" | sort -uV > "$RAW/live.txt"

    # Per-protocol host lists, which the evidence adapter reads as its record of
    # ports a completed handshake proved open. kameKi's internal run writes
    # these from its own protocol sweeps; the external path has strictly better
    # evidence for the same thing -- a naabu-proven open port -- and simply did
    # not write it in the shape the adapter looks for, so the adapter counted
    # zero proven ports for a scan that had found them.
    mkdir -p "$RAW/targets"
    for _pp in ldap:389 smb:445 mssql:1433 rdp:3389 winrm:5985; do
      _name="${_pp%%:*}"; _port="${_pp##*:}"
      grep -E ":${_port}\$" "$RAW/open-ports.txt" 2>/dev/null | cut -d: -f1 \
        | sort -uV > "$RAW/targets/${_name}.txt" || : > "$RAW/targets/${_name}.txt"
    done
    grep -vxFf "$RAW/live.txt" "$RAW/in-scope-assessed.txt" 2>/dev/null \
      | grep -ve '^[[:space:]]*$' > "$RAW/no-response.txt" || true
    # "No port answered" and "the scanner never ran" produce the same empty
    # file and mean opposite things. The first is a measurement; the second is
    # the absence of one, and reporting it as the first tells a client their
    # live hosts are decommissioned. The state carries which it was.
    _why="no port answered"
    [ "${EXT_SCANNER_FAILED:-0}" -eq 1 ] && _why="THE PORT SCANNER DID NOT RUN -- nothing is known about this address"
    while read -r ip; do [ -n "$ip" ] && ext_state ports "$ip" not-assessed "$_why"; done \
      < "$RAW/no-response.txt"

    # One nmap pass per host, only over the ports naabu proved open.
    : > "$RAW/service-cves.txt"
    while read -r ip; do
      [ -z "$ip" ] && continue
      ports=$(grep "^${ip}:" "$RAW/open-ports.txt" | cut -d: -f2 | paste -sd, -)
      [ -z "$ports" ] && continue
      printf '%s\n' "$ip	$ports" >> "$RAW/ports/map.txt"
      nmap -sV -Pn -n -p "$ports" --version-intensity "$EXT_VERSION_INTENSITY" \
           --script vulners --script-args mincvss="$EXT_MINCVSS" \
           --script-timeout 90s --host-timeout "$EXT_HOST_TIMEOUT" "$ip" \
           >> "$RAW/service-cves.txt" 2>&1 || ext_note "nmap -sV non-zero on $ip"
      ext_state services "$ip" done "$(printf '%s' "$ports" | tr ',' '\n' | grep -c .) port(s)"
    done < "$RAW/live.txt"
    grep -ohE 'CVE-[0-9]{4}-[0-9]+' "$RAW/service-cves.txt" 2>/dev/null \
      | sort -u > "$RAW/service-cve-list.txt" || : > "$RAW/service-cve-list.txt"
    mark_done extports
  fi
  info "answering: $(cnt "$RAW/live.txt") of $(cnt "$RAW/in-scope.txt") in-scope address(es)"
  if [ "$(cnt "$RAW/live.txt")" -eq 0 ]; then
    if [ "${EXT_SCANNER_FAILED:-0}" -eq 1 ]; then
      err "no address answered AND the scanner failed: this assessed NOTHING"
      dim "do not report this scope. Fix the scanner and re-run."
    else
      warn "no address answered on any port"
      dim "before reporting these as decommissioned, check from another source"
      dim "address: a filtering device in front of the estate, or egress"
      dim "filtering at your end, produces exactly this result"
    fi
    EXT_GATE_FAILED=1
  fi
  info "open ports: $(cnt "$RAW/open-ports.txt")   inferred CVEs: $(cnt "$RAW/service-cve-list.txt")"
  dim "the CVE figure is banner inference, not a tested result; the knowledge base"
  dim "entry carries that caveat into the client text rather than an appendix"
}

# ---------------------------------------------------------------------------
#  Stage E3  HTTP surface
# ---------------------------------------------------------------------------
ext_http(){
  step "Stage E3  HTTP surface"
  if is_done exthttp; then info "skipped (resume)"; else
    # Probe every open port that speaks HTTP, by name where a name resolves to
    # the address, because a virtual host answers differently by name than by
    # address and the one a client publishes is the one that matters.
    : > "$RAW/http-probe.txt"
    awk -F: '{print $1":"$2}' "$RAW/open-ports.txt" >> "$RAW/http-probe.txt"
    while read -r name ip; do
      [ -z "$name" ] && continue
      grep "^${ip}:" "$RAW/open-ports.txt" | cut -d: -f2 \
        | while read -r p; do printf '%s:%s\n' "$name" "$p"; done
    done < "$RAW/resolved.txt" >> "$RAW/http-probe.txt"
    sort -u -o "$RAW/http-probe.txt" "$RAW/http-probe.txt"

    if have httpx; then
      # 2>&1 to /dev/null threw away the one thing needed to act on a
      # failure here. On a real engagement httpx exited non-zero against a
      # two-port perimeter and the run reported "HTTP endpoints answering: 0"
      # -- which reads as no web service, on a scope whose only interesting
      # asset was a TLS service. The stage is the whole web assessment; its
      # stderr is not noise.
      if ! httpx -l "$RAW/http-probe.txt" -silent -json -o "$RAW/httpx.json" \
            -status-code -title -tech-detect -web-server -tls-grab -cdn \
            -follow-redirects -rate-limit "$EXT_HTTP_RATE" -timeout 10 \
            -retries 1 ${EXT_HTTP_AUTH:+-H "$EXT_HTTP_AUTH"} \
            </dev/null 2>"$RAW/httpx.err" >/dev/null; then
        ext_note "httpx exited non-zero: $(tr '\n' ' ' < "$RAW/httpx.err" | cut -c1-200)"
        say_err "$(tail -8 "$RAW/httpx.err" 2>/dev/null)" \
                "httpx printed nothing; the HTTP surface is NOT enumerated"
        ext_state http scope not-assessed "httpx exited non-zero, so no endpoint was fingerprinted"
      fi
      python3 - "$RAW" <<'PY' 2>/dev/null || ext_note "httpx json parse failed"
import json, os, sys
raw = sys.argv[1]
rows, hdr = [], []
p = os.path.join(raw, 'httpx.json')
if os.path.exists(p):
    for line in open(p, encoding='utf-8', errors='replace'):
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        rows.append('\t'.join(str(d.get(k, '')) for k in
                    ('url', 'status_code', 'title', 'webserver', 'cdn_name',
                     'content_length')))
        for h in ('strict-transport-security', 'content-security-policy',
                  'x-frame-options', 'x-content-type-options'):
            hdr.append('%s\t%s\t%s' % (d.get('url', ''), h,
                       'present' if h in (d.get('header') or {}) else 'absent'))
open(os.path.join(raw, 'http-surface.txt'), 'w').write('\n'.join(rows) + '\n')
open(os.path.join(raw, 'http-headers.txt'), 'w').write('\n'.join(hdr) + '\n')
PY
    else
      warn "httpx absent: the HTTP surface is not enumerated"
      ext_state http scope not-assessed "httpx absent"
    fi

    # Crawl and historical endpoints. Both are discovery, not assessment: they
    # tell the nuclei and content stages where to look.
    : > "$RAW/endpoints.txt"
    if have katana && [ -s "$RAW/http-surface.txt" ]; then
      cut -f1 "$RAW/http-surface.txt" > "$RAW/http-urls.txt"
      katana -list "$RAW/http-urls.txt" -silent -depth "$EXT_CRAWL_DEPTH" \
             -rate-limit "$EXT_HTTP_RATE" -timeout 10 -jc -kf all \
             </dev/null >> "$RAW/endpoints.txt" 2>/dev/null || ext_note "katana exited non-zero"
    fi
    if have gau && [ -s "$RAW/scope-domains.txt" ] && [ "${EXT_HISTORICAL:-1}" -eq 1 ]; then
      gau --threads 5 --subs < "$RAW/scope-domains.txt" >> "$RAW/endpoints.txt" 2>/dev/null || true
    fi
    sort -u -o "$RAW/endpoints.txt" "$RAW/endpoints.txt"

    if have gowitness && [ -s "$RAW/http-urls.txt" ] && [ "${EXT_SCREENSHOTS:-1}" -eq 1 ]; then
      mkdir -p "$RAW/screenshots"
      gowitness scan file -f "$RAW/http-urls.txt" --screenshot-path "$RAW/screenshots" \
        --write-db=false </dev/null >/dev/null 2>"$RAW/gowitness.err" \
        || ext_note "gowitness exited non-zero: $(tr '\n' ' ' < "$RAW/gowitness.err" | cut -c1-200)"
    fi
    mark_done exthttp
  fi
  # Does the origin answer directly, bypassing the edge? This is the highest
  # value finding an external assessment produces, and it cannot be inferred:
  # it needs the edge response and the origin response for the SAME name, side
  # by side. An origin answering port 443 with a default page proves only that
  # a web server is listening, so the comparison is on the body, and the result
  # is recorded as same, different, or unevaluated -- never assumed.
  : > "$RAW/origin-compare.txt"
  if [ -s "$RAW/cdn-fronted.txt" ] && [ "${EXT_ORIGIN_PROBE:-1}" -eq 1 ]; then
    while read -r ip provider; do
      [ -z "$ip" ] && continue
      names=$(awk -F'\t' -v a="$ip" '$2==a{print $1}' "$RAW/resolved.txt")
      for n in $names; do
        [ -z "$n" ] && continue
        edge=$(curl -s --max-time 12 "https://$n/" 2>/dev/null | cksum | cut -d' ' -f1)
        orig=$(curl -s --max-time 12 --resolve "$n:443:$ip" "https://$n/" 2>/dev/null \
               | cksum | cut -d' ' -f1)
        if [ -z "$edge" ] || [ -z "$orig" ] || [ "$orig" = "4294967295 0" ]; then
          printf '%s\t%s\t%s\tunevaluated\t%s\n' "$n" "$ip" "$provider" "one side did not answer" \
            >> "$RAW/origin-compare.txt"
          ext_state origin "$n" not-assessed "origin or edge did not answer"
        elif [ "$edge" = "$orig" ]; then
          printf '%s\t%s\t%s\tsame\tidentical response body\n' "$n" "$ip" "$provider" \
            >> "$RAW/origin-compare.txt"
          ext_state origin "$n" done "origin returns the same application"
        else
          printf '%s\t%s\t%s\tdifferent\tbodies differ\n' "$n" "$ip" "$provider" \
            >> "$RAW/origin-compare.txt"
          ext_state origin "$n" done "origin answers but with a different body"
        fi
      done
    done < "$RAW/cdn-fronted.txt"
    SAME=$(awk -F'\t' '$4=="same"' "$RAW/origin-compare.txt" 2>/dev/null | grep -c . | tr -d ' ')
    [ "${SAME:-0}" -gt 0 ] && warn "origin reachable directly for ${SAME} fronted name(s)"
  fi

  # Which endpoints were probed with which authentication scheme, and which with
  # none. A report showing authenticated findings must be able to say where
  # authentication was actually applied: without this file, "nothing found" on
  # an endpoint probed anonymously is indistinguishable from "nothing found" on
  # one probed as a user. The SCHEME is recorded. The credential never is.
  : > "$RAW/endpoint-auth.txt"
  if [ -s "$RAW/http-urls.txt" ]; then
    scheme=none
    case "${EXT_HTTP_AUTH:-}" in
      '')                       scheme=none ;;
      *[Bb]asic*)               scheme=basic ;;
      *[Bb]earer*)              scheme=bearer ;;
      *NTLM*|*ntlm*)            scheme=ntlm ;;
      *)                        scheme=custom-header ;;
    esac
    while read -r u; do
      [ -n "$u" ] && printf '%s\t%s\n' "$u" "$scheme" >> "$RAW/endpoint-auth.txt"
    done < "$RAW/http-urls.txt"
    if [ "$scheme" = none ]; then
      dim "every endpoint probed anonymously; pass --http-auth to probe as a user"
    else
      info "endpoint authentication: $scheme on $(cnt "$RAW/endpoint-auth.txt") endpoint(s)"
    fi
  fi
  info "HTTP endpoints answering: $(cnt "$RAW/http-surface.txt")   crawled URLs: $(cnt "$RAW/endpoints.txt")"
}
