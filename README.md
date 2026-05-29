<p align="center">
  <img src="assets/banner.svg" alt="dfir-triage-kit" width="100%">
</p>

<p align="center">
  <img src="https://github.com/aharwelik/dfir-triage-kit/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/bash-3.2%2B-1f6feb" alt="bash 3.2+">
  <img src="https://img.shields.io/badge/PowerShell-7%2B-0078d4" alt="PowerShell 7+">
  <img src="https://img.shields.io/badge/read--only-✓-22c55e" alt="read-only">
  <img src="https://img.shields.io/badge/license-MIT-22c55e" alt="MIT">
</p>

# dfir-triage-kit

The first five minutes of an incident, scripted. A small, **read-only** digital-forensics & incident-response toolkit that grabs volatile state, sweeps for indicators of compromise, audits persistence, and builds a filesystem timeline — on macOS, Linux, and Windows. No agents, no installers, nothing written to the host under investigation.

> Every tool here only **reads**. The kit never modifies the system it's run against — important when evidence integrity matters.

---

## Tools

| Tool | Lang | What it does |
|------|------|--------------|
| `bash/ioc-sweep.sh` | Bash | Sweeps a path for IOCs: SHA-256 hash matches, known-bad filenames, and content strings (IPs, domains, mutexes). `text`/`json`. |
| `bash/collect-triage.sh` | Bash | Captures volatile state — host facts, users, processes, network, listening sockets, cron/launchd/systemd, startup, recent files, SUID — one artifact per file. `--root` scopes the scan. |
| `powershell/Get-PersistenceAudit.ps1` | PowerShell | Enumerates persistence/autostart locations, adapting to the OS (registry Run keys + scheduled tasks + services on Windows; LaunchAgents/cron on macOS; systemd/cron on Linux). |
| `powershell/Build-Timeline.ps1` | PowerShell | Builds a MAC-time (modify/access/create) filesystem timeline, sorted newest-first, as CSV (Timeline Explorer-ready) or JSON. |

## Usage

```bash
# Sweep a mounted image / directory for known IOCs
./bash/ioc-sweep.sh -i iocs.txt /mnt/evidence
./bash/ioc-sweep.sh -i iocs.txt -f json / > matches.json

# Snapshot volatile state into a case folder (scope the FS scan to be fast)
./bash/collect-triage.sh -o case-001 --root /
```

```powershell
# What persists across reboot?
./powershell/Get-PersistenceAudit.ps1 -AsJson > persistence.json

# What changed around the incident window?
./powershell/Build-Timeline.ps1 -Path /var/www -Top 500 -Format csv > timeline.csv
```

### IOC file format

```
# one indicator per line; '#' starts a comment
sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
name:beacon.exe
str:185.220.101.0
3a7bd3e2360a... (bare 64-hex is treated as sha256)
```

## Requirements

- **Bash 3.2+** with `find`, `grep`, `awk`, and `sha256sum` *or* `shasum` (present on macOS/Linux).
- **PowerShell 7+** (`pwsh`) — cross-platform.

## Testing

```bash
bash tests/run-tests.sh    # 11 passed, 0 failed
```

CI runs the harness on every push. IOC sweep, drift, timeline, and persistence enumeration are all exercised against fixtures.

## Scope & ethics

For **authorized** incident response and forensics only. Read-only by design — but always follow your evidence-handling and chain-of-custody procedures. IOC matching is exact/substring based; correlate hits with context before drawing conclusions.

## Author

**Anthony Harwelik** — security & AI engineering
📧 [aharwelik@gmail.com](mailto:aharwelik@gmail.com) · 🐙 [github.com/aharwelik](https://github.com/aharwelik)

<sub>© 2026 Anthony Harwelik · MIT License · Reads everything, changes nothing.</sub>
