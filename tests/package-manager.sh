#!/usr/bin/env bash
# The installer must work somewhere other than Debian.
#
# cmd_install hardcoded apt-get and dpkg. On a RHEL-family host -- which is
# what a PCI cardholder-data environment is often built on -- it ran apt-get,
# failed with "command not found", and reported a degraded install without
# naming the reason. An operator handed a Rocky jump box could not install the
# tool at all.
#
# These tests drive pkg_mgr through a PATH containing only one manager, so the
# detection, the package names and the command shapes are all exercised
# without installing anything.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  PASS  %-44s %s\n' "$1" "${2:-}"; }
no(){ FAIL=$((FAIL+1)); printf '  FAIL  %-44s expected %s, got %s\n' "$1" "$2" "$3"; }
eq(){ [ "$2" = "$3" ] && ok "$1" "$3" || no "$1" "$2" "$3"; }

eval "$(sed -n '/^pkg_mgr()/,/^}$/p'   kameki.sh)"
eval "$(sed -n '/^pkg_names()/,/^}$/p' kameki.sh)"

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"

# pkg_mgr asks command -v, so a stub on PATH is enough to stand in for a
# distribution. Nothing is executed.
as_distro(){ # manager-binary -> what pkg_mgr reports with only that present
  local bin="$1"
  rm -f "$T/bin"/*
  printf '#!/bin/sh\nexit 0\n' > "$T/bin/$bin"
  chmod +x "$T/bin/$bin"
  PATH="$T/bin" pkg_mgr
}

echo
echo "detection: one manager on PATH"
eq "debian and ubuntu"   apt    "$(as_distro apt-get)"
eq "fedora, rhel 8+"     dnf    "$(as_distro dnf)"
eq "centos 7, rhel 7"    yum    "$(as_distro yum)"
eq "suse"                zypper "$(as_distro zypper)"
eq "arch"                pacman "$(as_distro pacman)"
eq "alpine"              apk    "$(as_distro apk)"
rm -f "$T/bin"/*
eq "a host with none of them" none "$(PATH="$T/bin" pkg_mgr)"

echo
echo "every supported manager names its own packages"
for m in apt dnf yum zypper pacman apk; do
  names=$(pkg_names "$m")
  [ -n "$names" ] && ok "$m has a package set" "$(echo "$names" | wc -w | tr -d ' ') pkgs" \
                  || no "$m has a package set" "non-empty" "empty"
done
eq "an unknown manager yields nothing" "" "$(pkg_names weird)"

echo
echo "the four core tools are present in every set"
# nmap, jq and gawk carry the same name everywhere; python pip does not, which
# is the reason the set is per-manager rather than one shared list.
for m in apt dnf yum zypper pacman apk; do
  missing=""
  for core in nmap jq gawk curl; do
    case " $(pkg_names "$m") " in
      *" $core "*) ;;
      *) missing="$missing $core" ;;
    esac
  done
  [ -z "$missing" ] && ok "$m covers nmap jq gawk curl" \
                    || no "$m covers nmap jq gawk curl" "all four" "missing$missing"
done

echo
echo "pip is named per distribution, which is why one list would not do"
case " $(pkg_names apt) "    in *" python3-pip "*) ok "apt uses python3-pip" ;;    *) no "apt uses python3-pip" python3-pip "?" ;; esac
case " $(pkg_names pacman) " in *" python-pip "*)  ok "arch uses python-pip" ;;    *) no "arch uses python-pip" python-pip "?" ;; esac
case " $(pkg_names apk) "    in *" py3-pip "*)     ok "alpine uses py3-pip" ;;     *) no "alpine uses py3-pip" py3-pip "?" ;; esac

echo
echo "no apt-only assumption survives outside the bundle path"
# The offline bundle is Debian packages by construction, so dpkg there is
# correct. Everywhere else an apt call would be a bug.
ONLINE=$(sed -n '/local PM; PM=\$(pkg_mgr)/,/installing python tools/p' kameki.sh)
if printf '%s' "$ONLINE" | grep -qE '\bapt-get |^\s*dpkg '; then
  no "the online install path calls no apt-get directly" "none" "found one"
else
  ok "the online install path calls no apt-get directly"
fi

printf '\n  %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
