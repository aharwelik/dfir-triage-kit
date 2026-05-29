#!/usr/bin/env bash
# ioc-sweep.sh - Sweep a filesystem for indicators of compromise.
#
# Reads an IOC list and flags files whose SHA-256 matches a known-bad hash,
# whose name matches a known-bad filename, or whose contents contain a known
# IOC string (IP, domain, mutex, etc). Read-only. Runs on bash 3.2+ (macOS/Linux).
#
# IOC file format (one per line, '#' comments allowed):
#   sha256:<64-hex>
#   name:<filename>
#   str:<substring>
# A bare 64-hex line is treated as sha256; anything else as a str IOC.
#
# Author : Anthony Harwelik <aharwelik@gmail.com>  https://github.com/aharwelik
# License: MIT
set -euo pipefail

VERSION="1.0.0"; FORMAT="text"; IOCFILE=""
usage() { cat <<'EOF'
ioc-sweep.sh - scan a path for IOCs
USAGE: ioc-sweep.sh -i <iocfile> [-f text|json] <target-path>
  -i  IOC list file (required)
  -f  output format (default text)
Exit: 0 no matches, 1 matches found, 2 usage error
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -i|--iocs) IOCFILE="${2:-}"; shift 2;;
    -f|--format) FORMAT="${2:-}"; shift 2;;
    -h|--help) usage; exit 0;;
    -V|--version) echo "$VERSION"; exit 0;;
    -*) echo "unknown option: $1" >&2; usage; exit 2;;
    *) break;;
  esac
done
[ -n "$IOCFILE" ] && [ -f "$IOCFILE" ] || { echo "IOC file required (-i)" >&2; exit 2; }
[ $# -ge 1 ] && [ -e "$1" ] || { echo "target path required" >&2; exit 2; }
TARGET="$1"

if command -v sha256sum >/dev/null 2>&1; then SHA() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then SHA() { shasum -a 256 "$1" | awk '{print $1}'; }
else echo "need sha256sum or shasum" >&2; exit 2; fi

HASH_IOCS=(); NAME_IOCS=(); STR_IOCS=()
while IFS= read -r line; do
  line="${line%%#*}"; line="$(printf '%s' "$line" | sed -E 's/^[[:space:]]+//;s/[[:space:]]+$//')"
  [ -n "$line" ] || continue
  case "$line" in
    sha256:*) HASH_IOCS+=("$(printf '%s' "${line#sha256:}" | tr 'A-F' 'a-f')");;
    name:*)   NAME_IOCS+=("${line#name:}");;
    str:*)    STR_IOCS+=("${line#str:}");;
    *) if printf '%s' "$line" | grep -Eiq '^[0-9a-f]{64}$'; then HASH_IOCS+=("$(printf '%s' "$line" | tr 'A-F' 'a-f')"); else STR_IOCS+=("$line"); fi;;
  esac
done < "$IOCFILE"

FOUND=0; JSON_ITEMS=()
hit() { # type ioc file
  FOUND=1
  if [ "$FORMAT" = json ]; then
    local f=${3//\\/\\\\}; f=${f//\"/\\\"}
    JSON_ITEMS+=("{\"type\":\"$1\",\"ioc\":\"$2\",\"file\":\"$f\"}")
  else printf '%-7s %-20s %s\n' "$1" "$2" "$3"; fi
}

FILES=()
while IFS= read -r _f; do FILES+=("$_f"); done < <(find "$TARGET" -type f -not -path '*/.git/*' 2>/dev/null)

for f in "${FILES[@]+"${FILES[@]}"}"; do
  base="$(basename "$f")"
  for n in "${NAME_IOCS[@]+"${NAME_IOCS[@]}"}"; do [ "$base" = "$n" ] && hit name "$n" "$f"; done
  if [ "${#HASH_IOCS[@]}" -gt 0 ]; then
    h="$(SHA "$f" 2>/dev/null || echo '')"
    for ih in "${HASH_IOCS[@]}"; do [ -n "$h" ] && [ "$h" = "$ih" ] && hit sha256 "${ih:0:12}..." "$f"; done
  fi
  for s in "${STR_IOCS[@]+"${STR_IOCS[@]}"}"; do
    grep -Iqs -- "$s" "$f" && hit str "$s" "$f"
  done
done

if [ "$FORMAT" = json ]; then
  if [ "${#JSON_ITEMS[@]}" -gt 0 ]; then items=$(IFS=,; echo "${JSON_ITEMS[*]}"); else items=""; fi
  printf '{"version":"%s","target":"%s","matches":[%s]}\n' "$VERSION" "$TARGET" "$items"
fi
exit "$FOUND"
