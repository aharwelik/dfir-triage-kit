#!/usr/bin/env bash
# Reproducible test harness for dfir-triage-kit.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
PASS=0; FAIL=0
ok()  { printf '  PASS  %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf '  FAIL  %s\n' "$1"; FAIL=$((FAIL+1)); }
FIX="$(mktemp -d)"; trap 'rm -rf "$FIX"' EXIT

echo "== bash syntax =="
for f in bash/*.sh tests/run-tests.sh; do bash -n "$f" && ok "bash -n $f" || bad "bash -n $f"; done

echo "== ioc-sweep =="
printf 'EVILSTRING-payload' > "$FIX/malware.bin"
printf 'has EVILSTRING inside\n' > "$FIX/notes.log"
: > "$FIX/evil.txt"
printf 'totally benign\n' > "$FIX/ok.txt"
if command -v sha256sum >/dev/null 2>&1; then H=$(sha256sum "$FIX/malware.bin"|awk '{print $1}'); else H=$(shasum -a 256 "$FIX/malware.bin"|awk '{print $1}'); fi
printf 'sha256:%s\nname:evil.txt\nstr:EVILSTRING\n' "$H" > "$FIX/iocs.txt"
bash bash/ioc-sweep.sh -i "$FIX/iocs.txt" "$FIX" >/dev/null; rc=$?
[ "$rc" -eq 1 ] && ok "detects IOC matches (exit 1)" || bad "expected 1 got $rc"
out=$(bash bash/ioc-sweep.sh -i "$FIX/iocs.txt" -f json "$FIX" 2>/dev/null || true)
n=$(printf '%s\n' "$out" | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["matches"]))' 2>/dev/null || echo 0)
[ "${n:-0}" -ge 3 ] && ok "json matches >=3 ($n)" || bad "json matches=$n"
printf 'sha256:%064d\n' 0 > "$FIX/clean-iocs.txt"
mkdir -p "$FIX/cleandir"; printf 'nothing here\n' > "$FIX/cleandir/a.txt"
bash bash/ioc-sweep.sh -i "$FIX/clean-iocs.txt" "$FIX/cleandir" >/dev/null; rc=$?
[ "$rc" -eq 0 ] && ok "no matches -> exit 0" || bad "expected 0 got $rc"

echo "== collect-triage =="
bash bash/collect-triage.sh -o "$FIX/triage" -r "$FIX" >/dev/null 2>&1; rc=$?
{ [ "$rc" -eq 0 ] && [ -f "$FIX/triage/manifest.txt" ] && [ -f "$FIX/triage/processes.txt" ]; } \
  && ok "collects artifacts read-only" || bad "collect-triage artifacts/exit"

echo "== powershell =="
if command -v pwsh >/dev/null 2>&1; then
  for f in powershell/*.ps1; do
    pwsh -NoProfile -Command "\$e=\$null;[void][System.Management.Automation.Language.Parser]::ParseFile('$ROOT/$f',[ref]\$null,[ref]\$e);exit([int][bool]\$e)" \
      && ok "parse $f" || bad "parse $f"
  done
  mkdir -p "$FIX/tl"; printf 'a' > "$FIX/tl/one.txt"; printf 'bb' > "$FIX/tl/two.txt"
  c=$(pwsh -NoProfile -File powershell/Build-Timeline.ps1 -Path "$FIX/tl" -Format json 2>/dev/null | python3 -c 'import sys,json;print(json.load(sys.stdin)["count"])' 2>/dev/null || echo 0)
  [ "${c:-0}" -ge 2 ] && ok "Build-Timeline json ($c entries)" || bad "Build-Timeline json=$c"
  pwsh -NoProfile -File powershell/Get-PersistenceAudit.ps1 -AsJson 2>/dev/null | python3 -c 'import sys,json;d=json.load(sys.stdin);assert "items" in d;print("ok")' >/dev/null 2>&1 \
    && ok "Get-PersistenceAudit json valid" || bad "Get-PersistenceAudit json"
else
  echo "  SKIP  pwsh not installed"
fi

echo; echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
