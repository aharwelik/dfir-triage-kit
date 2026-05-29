#!/usr/bin/env bash
# collect-triage.sh - Read-only volatile-data collector for first-response triage.
#
# Captures the volatile state an analyst wants in the first five minutes of an
# incident: host facts, logged-in users, processes, network connections,
# listening sockets, scheduled jobs, startup items, and recently modified files.
# Writes one file per artifact into an output directory. Reads only -- it never
# changes the host. OS-aware (macOS + Linux), bash 3.2+.
#
# Author : Anthony Harwelik <aharwelik@gmail.com>  https://github.com/aharwelik
# License: MIT
set -uo pipefail

VERSION="1.0.0"
OUTDIR=""
ROOT_SCAN="/"
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--out) OUTDIR="${2:-}"; shift 2;;
    -r|--root) ROOT_SCAN="${2:-}"; shift 2;;
    -h|--help) echo "usage: collect-triage.sh [-o outdir] [-r scan-root]"; exit 0;;
    -V|--version) echo "$VERSION"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done
[ -n "$OUTDIR" ] || OUTDIR="triage-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUTDIR"
OS="$(uname -s)"

run() { # file "cmd..."
  local out="$OUTDIR/$1"; shift
  { echo "## $* "; eval "$*" 2>&1 || echo "(command unavailable)"; } > "$out" 2>&1
}

echo "collect-triage v$VERSION  os=$OS  out=$OUTDIR"
run hostinfo.txt   "uname -a; date -u"
run users.txt      "who; last 2>/dev/null | head -50"
run processes.txt  "ps aux"
if [ "$OS" = Darwin ]; then
  run network.txt   "netstat -an -p tcp 2>/dev/null | head -200"
  run listening.txt "lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null"
  run startup.txt   "ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null"
  run cron.txt      "crontab -l 2>/dev/null"
  run recent.txt    "find \"$ROOT_SCAN\" -xdev -type f -mtime -1 2>/dev/null | head -200"
else
  run network.txt   "ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null | head -200"
  run listening.txt "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null"
  run startup.txt   "ls -la /etc/init.d /etc/systemd/system 2>/dev/null; systemctl list-unit-files --state=enabled 2>/dev/null | head -100"
  run cron.txt      "crontab -l 2>/dev/null; ls -la /etc/cron* 2>/dev/null"
  run recent.txt    "find \"$ROOT_SCAN\" -xdev -type f -mmin -1440 2>/dev/null | head -200"
fi
run suid.txt "find \"$ROOT_SCAN\" -xdev -perm -4000 -type f 2>/dev/null | head -200"

# manifest
{
  echo "collected_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "os=$OS"
  echo "artifacts:"
  for f in "$OUTDIR"/*.txt; do [ "$f" = "$OUTDIR/manifest.txt" ] && continue; echo "  - $(basename "$f")"; done
} > "$OUTDIR/manifest.txt"

echo "done -> $OUTDIR ($(ls "$OUTDIR" | wc -l | tr -d ' ') files)"
exit 0
