<p align="center">
  <img src="assets/logo.png" alt="PyEvtxSentinel Logo" width="160" />
</p>

# PyEvtxSentinel

Live Windows Event Log and offline `.evtx` forensic security analyzer (`Python 3.10+`, `Tkinter` GUI + CLI).
Reads directly from real Windows Event Log channels (`Security`, `System`, `Application`, Windows Defender, PowerShell, and Sysmon) as well as exported `.evtx`, `.json`, and `.jsonl` files, maps detections to **MITRE ATT&CK**, and eliminates common Windows false positives with channel-aware rules, time-window correlation, wildcard exclusions, and a local allowlist.

## Screenshots

Live capture of the **PyEvtxSentinel** dark-theme desktop workstation scanning real Windows `Security` events on Windows 11:

<p align="center">
  <img src="assets/dashboard_preview.png" alt="PyEvtxSentinel Desktop GUI" width="100%" />
</p>

## Detection Coverage

| Channel | Event ID(s) | Detection | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| `Security` | `4625` | Brute-Force Burst (5+ in 5 min) & Single Failed Logon | `HIGH` / `LOW` | `T1110` |
| `Security` | `4624` | Interactive (Type 2) & Network Lateral Movement (Type 3) Logons | `LOW` / `MEDIUM` | `T1078`, `T1021` |
| `Security` | `4648` | Explicit Credential Logon (`RunAs`) | `HIGH` | `T1078`, `T1021` |
| `Security` | `4720` | New User Account Created | `HIGH` | `T1136` |
| `Security` | `4728`, `4732`, `4756` | Member Added to High-Privilege Security Group | `CRITICAL` | `T1098` |
| `Security` | `4769` | Kerberoasting Indicators (including RC4 `0x17` Weak Tickets) | `CRITICAL` / `HIGH` | `T1558.003` |
| `Security` | `4698` | Scheduled Task Created (Non-System) | `MEDIUM` | `T1053.005` |
| `Security` | `1102` | Security Audit Log Cleared (`<UserData>` supported) | `CRITICAL` | `T1070.001` |
| `System` | `7045` | Suspicious Service Installed (Temp / AppData / LOLBin Path) | `HIGH` | `T1543.003` |
| `Windows Defender/Operational` | `1116`, `1117`, `5001` | Malware Detected, Remediation Action, Real-Time Protection Disabled | `CRITICAL` / `HIGH` | `T1204`, `T1562.001` |
| `PowerShell/Operational` | `4104` | AMSI/Defender Tampering & Encoded / Download Cradle Script Blocks | `CRITICAL` / `HIGH` | `T1562.001`, `T1059.001` |

## Installation & Dependencies

```bash
git clone https://github.com/vxt90s/PyEvtxSentinel.git
cd PyEvtxSentinel
pip install -r requirements.txt
```

- **Core engine, Desktop GUI, & live Windows scanning:** `Python 3.10+` + `PyYAML` (uses built-in `tkinter` and Windows `wevtutil`).
- **Offline `.evtx` binary parsing (optional):** `python-evtx`.
- **Automated tests (dev):** `pytest`.

## GUI Usage (Windows Desktop)

```bash
python gui.py
```

1. Click **Relaunch as Admin** (top-right) if you want to read the live Windows `Security` channel.
2. Click **Scan Live Channel** or **Scan All Live Channels** to analyze real events directly from your machine, or click **Browse...** to analyze an offline `.evtx` / `.json` file.
3. Switch between **Security Findings** (alerts) and **All Scanned Events** (raw live event inspector), filter by severity or keyword, and export branded **HTML**, **Markdown**, or **JSON** reports.

## CLI Usage

```bash
# Scan live Windows Security log (run PowerShell as Administrator)
python main.py --live-channel Security --max-events 500 --min-severity MEDIUM

# Analyze an exported .evtx file with a local allowlist and export an HTML report
python main.py --logs export.evtx --rules rules/rules.yaml --allowlist rules/allowlist.yaml --min-severity MEDIUM --format html --output report.html
```

Exit codes (CI-friendly): `0` = clean, `2` = findings detected, `1` = load/parse error.

## Project Structure

```text
PyEvtxSentinel/
├── assets/
│   ├── dashboard_preview.png  # Live Windows Desktop GUI screenshot
│   ├── logo.ico               # Multi-size Windows taskbar & titlebar icon
│   ├── logo.png               # Project logo (256x256)
│   └── logo_header.png        # GUI & HTML report header icon (40x40)
├── rules/
│   ├── rules.yaml             # Channel-aware MITRE ATT&CK detection ruleset
│   └── allowlist.yaml         # Local allowlist (trusted users, IPs, services, hosts)
├── tests/
│   └── test_analyzer.py       # 22 unit & regression tests
├── analyzer.py                # Core rule engine, allowlist, & threshold correlation
├── gui.py                     # Dark-theme Tkinter desktop application
├── loaders.py                 # Live Windows (wevtutil), .evtx, JSON, & JSONL loaders
├── main.py                    # CLI entrypoint
├── reporters.py               # Console, JSON, Markdown, & branded HTML reporters
├── LICENSE                    # MIT License
└── requirements.txt
```

## Testing

```bash
python -m pytest tests/ -v
```

## Safety & Ethics

- Read-only event log inspection: PyEvtxSentinel never modifies or clears Windows Event Logs.
- Only analyze systems and log exports you own or are explicitly authorized to inspect.

## Author

Created by **vxt90s** (GitHub: https://github.com/vxt90s)
